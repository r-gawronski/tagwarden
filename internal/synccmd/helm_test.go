/*
Copyright 2026 The Tagwarden Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package synccmd

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/google/go-containerregistry/pkg/name"

	"github.com/r-gawronski/tagwarden/internal/syncspec"
)

// helmServer is a TLS Helm repository with one signed chart, behind basic
// auth, that records the Authorization header of every request.
func helmServer(t *testing.T, signer *openpgp.Entity, pass string) (*httptest.Server, string) {
	t.Helper()
	var tgz bytes.Buffer
	zw := gzip.NewWriter(&tgz)
	tw := tar.NewWriter(zw)
	body := "apiVersion: v2\nname: app\nversion: 1.0.0\n"
	_ = tw.WriteHeader(&tar.Header{Name: "app/Chart.yaml", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte(body))
	_ = tw.Close()
	_ = zw.Close()
	sum := sha256.Sum256(tgz.Bytes())
	digest := hex.EncodeToString(sum[:])
	index := fmt.Sprintf("apiVersion: v1\nentries:\n  app:\n  - name: app\n    version: 1.0.0\n    digest: %s\n    urls:\n    - app-1.0.0.tgz\n", digest)
	var prov bytes.Buffer
	w, err := clearsign.Encode(&prov, signer.PrivateKey, &packet.Config{Time: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(w, "apiVersion: v2\nname: app\nversion: 1.0.0\n\n...\nfiles:\n  app-1.0.0.tgz: sha256:%s\n", digest)
	_ = w.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != user || p != pass {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/charts/index.yaml":
			_, _ = w.Write([]byte(index))
		case "/charts/app-1.0.0.tgz":
			_, _ = w.Write(tgz.Bytes())
		case "/charts/app-1.0.0.tgz.prov":
			_, _ = w.Write(prov.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, digest
}

func TestRunHelmRepo(t *testing.T) {
	signer, err := openpgp.NewEntity("Signer", "", "signer@example.internal", nil)
	if err != nil {
		t.Fatal(err)
	}
	srv, digest := helmServer(t, signer, sourcePass)
	host := strings.TrimPrefix(srv.URL, "https://")
	dst := newRegistry(t, true)
	src, err := name.NewRepository(host+"/charts/app", name.StrictValidation)
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, src, dst, password)
	e.writeSpec(t, src.String(), `"type":"HelmRepo","provenance":true,"allowedSources":[`+fmt.Sprintf("%q", host)+`]`)
	e.opts.sourceCA = filepath.Join(e.dir, "source-ca.crt")
	e.write(t, e.opts.sourceCA, string(pem.EncodeToMemory(&pem.Block{Type: certPEM, Bytes: srv.Certificate().Raw})))

	var pub bytes.Buffer
	if err := signer.Serialize(&pub); err != nil {
		t.Fatal(err)
	}
	e.opts.sourceKeyring = filepath.Join(e.dir, "pubring.gpg")
	e.write(t, e.opts.sourceKeyring, pub.String())

	// Without credentials the repository answers 401.
	code, out, msg := e.run(t)
	if code != syncspec.ExitSyncFailed || !strings.Contains(msg, "status 401") {
		t.Fatalf("anonymous: exit %d: %s\n%s", code, msg, out)
	}

	e.opts.sourceAuth = filepath.Join(e.dir, "source.json")
	auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + sourcePass))
	e.write(t, e.opts.sourceAuth, fmt.Sprintf(`{"auths":{"https://%s/v1/":{"auth":%q}}}`, host, auth))

	// A keyring is required when the spec asks for provenance.
	e.opts.sourceKeyring = filepath.Join(e.dir, "missing-keyring")
	if code, _, msg = e.run(t); code != syncspec.ExitConfig || !strings.Contains(msg, "provenance keyring") {
		t.Fatalf("no keyring: exit %d: %s", code, msg)
	}
	e.opts.sourceKeyring = filepath.Join(e.dir, "pubring.gpg")

	code, out, msg = e.run(t)
	if code != syncspec.ExitOK || !strings.Contains(msg, `"copied":1`) {
		t.Fatalf("exit %d: %s\n%s", code, msg, out)
	}
	assertNoSecrets(t, out, msg)
	lines := auditLines(t, out)
	if len(lines) != 1 || lines[0].ChartDigest != digest || lines[0].Provenance != "verified" || lines[0].Action != "copied" ||
		!strings.HasPrefix(lines[0].Source, src.String()+":1.0.0") || strings.Contains(lines[0].Source, "@") {
		t.Errorf("audit %+v", lines)
	}
}

func TestRunHelmRepoRefusesTokenCredentials(t *testing.T) {
	signer, err := openpgp.NewEntity("Signer", "", "signer@example.internal", nil)
	if err != nil {
		t.Fatal(err)
	}
	srv, _ := helmServer(t, signer, sourcePass)
	host := strings.TrimPrefix(srv.URL, "https://")
	src, _ := name.NewRepository(host+"/charts/app", name.StrictValidation)
	e := newEnv(t, src, newRegistry(t, true), password)
	e.writeSpec(t, src.String(), `"type":"HelmRepo","allowedSources":[`+fmt.Sprintf("%q", host)+`]`)
	e.opts.sourceAuth = filepath.Join(e.dir, "source.json")
	e.write(t, e.opts.sourceAuth, fmt.Sprintf(`{"auths":{%q:{"identitytoken":"tok"}}}`, host))
	if code, _, msg := e.run(t); code != syncspec.ExitConfig || !strings.Contains(msg, "not a token") {
		t.Fatalf("exit %d: %s", code, msg)
	}
}
