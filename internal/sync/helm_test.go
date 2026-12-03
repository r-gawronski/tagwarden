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

package sync

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	stdsync "sync"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	mirrorv1 "github.com/r-gawronski/tagwarden/api/v1"
	"github.com/r-gawronski/tagwarden/internal/helmrepo"
	"github.com/r-gawronski/tagwarden/internal/tags"
)

const (
	hrBuildTag = "1.1.0_build.1"
	hrChart    = "app"
	hrRange    = ">=1.0.0"
	hrV1       = "1.0.0"
)

func hrTGZ(t *testing.T, version string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	body := fmt.Sprintf("apiVersion: v2\nname: %s\nversion: %s\n", hrChart, version)
	must(0, tw.WriteHeader(&tar.Header{Name: hrChart + "/Chart.yaml", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}))
	must(tw.Write([]byte(body)))
	must(0, tw.Close())
	must(0, zw.Close())
	return buf.Bytes()
}

func hrSum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// hrServer is a TLS classic Helm repository with a chart per version.
type hrServer struct {
	*httptest.Server
	mu       stdsync.Mutex
	files    map[string][]byte
	versions map[string][]byte
	gets     map[string]int
}

func newHRServer(t *testing.T, versions ...string) *hrServer {
	t.Helper()
	h := &hrServer{files: map[string][]byte{}, versions: map[string][]byte{}, gets: map[string]int{}}
	h.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.gets[r.URL.Path]++
		b, ok := h.files[r.URL.Path]
		h.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(h.Close)
	for _, v := range versions {
		h.add(t, v)
	}
	return h
}

func (h *hrServer) add(t *testing.T, version string) {
	t.Helper()
	tgz := hrTGZ(t, version)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.versions[version] = tgz
	h.files["/app-"+version+".tgz"] = tgz
	var idx strings.Builder
	idx.WriteString("apiVersion: v1\nentries:\n  " + hrChart + ":\n")
	for v, b := range h.versions {
		fmt.Fprintf(&idx, "  - name: %s\n    version: %s\n    digest: %s\n    urls:\n    - app-%s.tgz\n", hrChart, v, hrSum(b), v)
	}
	h.files["/index.yaml"] = []byte(idx.String())
}

func (h *hrServer) count(path string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.gets[path]
}

func (h *hrServer) repo(t *testing.T) *helmrepo.Repo {
	t.Helper()
	r, err := helmrepo.New(strings.TrimPrefix(h.URL, "https://"), hrChart, h.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func hrRequest(t *testing.T, h *hrServer, dst *testRegistry, p tags.Policy) Request {
	t.Helper()
	return Request{Helm: h.repo(t), Source: dst.repo, Target: dst.repo, Policy: p}
}

func chartLayers(t *testing.T, ref string, r *testRegistry) []v1.Descriptor {
	t.Helper()
	desc, err := remote.Get(r.repo.Tag(ref))
	if err != nil {
		t.Fatal(err)
	}
	m, err := v1.ParseManifest(bytes.NewReader(desc.Manifest))
	if err != nil {
		t.Fatal(err)
	}
	if m.Config.MediaType != helmrepo.ConfigMediaType {
		t.Fatalf("config media type %s", m.Config.MediaType)
	}
	return m.Layers
}

func TestHelmRepoCopiesAndSkips(t *testing.T) {
	h := newHRServer(t, hrV1, "1.1.0+build.1", "2.0.0-rc.1")
	dst := newRegistry(t, regOpts{})
	req := hrRequest(t, h, dst, tags.Policy{SemverRange: hrRange})
	res, err := Run(context.Background(), req)
	if err != nil {
		t.Fatalf("%v (%+v)", err, res)
	}
	want := []string{hrV1, hrBuildTag}
	if got := tagsOf(res.Copied); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("copied %v, want %v", got, want)
	}
	if got := list(t, dst.repo); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("target tags %v", got)
	}
	layers := chartLayers(t, hrV1, dst)
	if len(layers) != 1 || layers[0].MediaType != helmrepo.ChartMediaType || layers[0].Digest.Hex != hrSum(h.versions[hrV1]) {
		t.Errorf("layers %+v", layers)
	}
	a := res.Copied[1]
	if a.ChartDigest == "" || a.Provenance != helmrepo.ProvenanceUnsigned || a.Digest == "" {
		t.Errorf("audit fields %+v", a)
	}

	// The second run needs no chart download and writes nothing.
	gets, writes := h.count("/app-1.0.0.tgz"), dst.writes.Load()
	res, err = Run(context.Background(), req)
	if err != nil || len(res.Skipped) != 2 || len(res.Copied) != 0 {
		t.Fatalf("second run: %v (%+v)", err, res)
	}
	if h.count("/app-1.0.0.tgz") != gets || dst.writes.Load() != writes {
		t.Error("an up-to-date run downloaded or wrote")
	}
	if h.count("/index.yaml") != 2 {
		t.Errorf("index fetched %d times for two runs", h.count("/index.yaml"))
	}
}

func TestHelmRepoDigestIsStableAcrossRuns(t *testing.T) {
	h := newHRServer(t, hrV1)
	digests := map[string]bool{}
	for range 2 {
		dst := newRegistry(t, regOpts{})
		if res, err := Run(context.Background(), hrRequest(t, h, dst, tags.Policy{Tags: []string{hrV1}})); err != nil {
			t.Fatalf("%v (%+v)", err, res)
		}
		d, _ := headDigest(t, dst.repo.Tag(hrV1))
		digests[d] = true
	}
	if len(digests) != 1 {
		t.Errorf("two runs gave %d digests", len(digests))
	}
}

func TestHelmRepoExplicitTagWithUnderscore(t *testing.T) {
	h := newHRServer(t, hrV1, "1.1.0+build.1")
	dst := newRegistry(t, regOpts{})
	res, err := Run(context.Background(), hrRequest(t, h, dst, tags.Policy{Tags: []string{hrBuildTag, "9.9.9"}}))
	if err != nil || strings.Join(tagsOf(res.Copied), ",") != hrBuildTag {
		t.Fatalf("%v (%+v)", err, res)
	}
	if res.Stats == nil || strings.Join(res.Stats.Missing, ",") != "9.9.9" {
		t.Errorf("missing %+v", res.Stats)
	}
}

func TestHelmRepoTagMutation(t *testing.T) {
	h := newHRServer(t, hrV1)
	for _, tc := range []struct {
		policy   mirrorv1.OnTagMutation
		mutated  bool
		wantErr  bool
		keeps    bool
		recopied bool
	}{
		{mirrorv1.OnTagMutationFail, true, true, true, false},
		{mirrorv1.OnTagMutationIgnore, false, false, true, false},
		{mirrorv1.OnTagMutationOverwrite, true, false, false, true},
	} {
		dst := newRegistry(t, regOpts{})
		other := image(t)
		before := push(t, dst.repo, hrV1, other)
		req := hrRequest(t, h, dst, tags.Policy{Tags: []string{hrV1}})
		req.OnTagMutation = tc.policy
		res, err := Run(context.Background(), req)
		if (err != nil) != tc.wantErr || (len(res.Mutated) > 0) != tc.mutated || (len(res.Copied) > 0) != tc.recopied {
			t.Errorf("%s: err %v, %+v", tc.policy, err, res)
		}
		if tc.wantErr && !errors.Is(err, ErrTagMutated) {
			t.Errorf("%s: %v", tc.policy, err)
		}
		d, _ := headDigest(t, dst.repo.Tag(hrV1))
		if (d == before.String()) != tc.keeps {
			t.Errorf("%s: target digest changed %v", tc.policy, d != before.String())
		}
	}
}

func TestHelmRepoPrune(t *testing.T) {
	h := newHRServer(t, "0.9.0", hrV1, "1.1.0")
	dst := newRegistry(t, regOpts{})
	if res, err := Run(context.Background(), hrRequest(t, h, dst, tags.Policy{SemverRange: ">=0.9.0"})); err != nil {
		t.Fatalf("%v (%+v)", err, res)
	}
	d, _ := headDigest(t, dst.repo.Tag("0.9.0"))
	req := hrRequest(t, h, dst, tags.Policy{KeepLatest: 2})
	req.Prunable = []Artifact{{Tag: "0.9.0", Digest: d}}
	res, err := Run(context.Background(), req)
	if err != nil || len(res.Pruned) != 1 || res.Pruned[0].Tag != "0.9.0" {
		t.Fatalf("%v (%+v)", err, res)
	}
}

func hrSigned(t *testing.T, h *hrServer, version string, e *openpgp.Entity) {
	t.Helper()
	msg := fmt.Sprintf("apiVersion: v2\nname: app\nversion: %s\n\n...\nfiles:\n  app-%s.tgz: sha256:%s\n", version, version, hrSum(h.versions[version]))
	var out bytes.Buffer
	w := must(clearsign.Encode(&out, e.PrivateKey, &packet.Config{Time: time.Now}))
	must(w.Write([]byte(msg)))
	must(0, w.Close())
	h.mu.Lock()
	h.files["/app-"+version+".tgz.prov"] = out.Bytes()
	h.mu.Unlock()
}

func TestHelmRepoProvenance(t *testing.T) {
	signer := must(openpgp.NewEntity("Signer", "", "signer@example.internal", nil))
	var pub bytes.Buffer
	must(0, signer.Serialize(&pub))
	ring := must(helmrepo.ParseKeyring(pub.Bytes()))

	h := newHRServer(t, hrV1, "1.1.0")
	hrSigned(t, h, "1.1.0", signer)
	dst := newRegistry(t, regOpts{})
	req := hrRequest(t, h, dst, tags.Policy{SemverRange: hrRange})
	req.Helm.Keyring = ring
	res, err := Run(context.Background(), req)
	if err == nil || len(res.Failed) != 1 || res.Failed[0].Tag != hrV1 || !strings.Contains(strings.Join(res.Errors, ";"), "ProvenanceMissing") {
		t.Fatalf("unsigned version under a keyring: %v (%+v)", err, res)
	}
	if strings.Join(tagsOf(res.Copied), ",") != "1.1.0" || strings.Join(list(t, dst.repo), ",") != "1.1.0" {
		t.Errorf("only the signed version is mirrored: %+v, %v", res.Copied, list(t, dst.repo))
	}
	if res.Copied[0].Provenance != helmrepo.ProvenanceVerified {
		t.Errorf("provenance %q", res.Copied[0].Provenance)
	}
	layers := chartLayers(t, "1.1.0", dst)
	if len(layers) != 2 || layers[1].MediaType != helmrepo.ProvMediaType {
		t.Errorf("the .prov is no layer: %+v", layers)
	}

	// Without a keyring the .prov is pushed unchecked and the unsigned
	// version is copied.
	dst = newRegistry(t, regOpts{})
	res, err = Run(context.Background(), hrRequest(t, h, dst, tags.Policy{SemverRange: hrRange}))
	if err != nil || len(res.Copied) != 2 {
		t.Fatalf("%v (%+v)", err, res)
	}
}

func TestHelmRepoRefusesImageFeatures(t *testing.T) {
	h := newHRServer(t, hrV1)
	dst := newRegistry(t, regOpts{})
	req := hrRequest(t, h, dst, tags.Policy{KeepLatest: 1})
	req.RequiredPlatforms = []string{"linux/amd64"}
	if _, err := Run(context.Background(), req); err == nil {
		t.Error("required platforms accepted for a Helm repository")
	}
}

func TestHelmRepoIndexFailureIsARunError(t *testing.T) {
	h := newHRServer(t)
	dst := newRegistry(t, regOpts{})
	h.mu.Lock()
	delete(h.files, "/index.yaml")
	h.mu.Unlock()
	res, err := Run(context.Background(), hrRequest(t, h, dst, tags.Policy{KeepLatest: 1}))
	if err == nil || len(res.Selected) != 0 {
		t.Errorf("%v (%+v)", err, res)
	}
}
