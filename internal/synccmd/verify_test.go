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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"

	"github.com/r-gawronski/tagwarden/internal/syncspec"
)

// signedImage pushes an image tagged v1.0.0 and its cosign .sig tag, made
// with a fresh key. It returns the public key as PEM.
func signedImage(t *testing.T, repo name.Repository) string {
	t.Helper()
	img, err := random.Image(64, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(repo.Tag(v100), img); err != nil {
		t.Fatal(err)
	}
	d, _ := img.Digest()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pl := []byte(`{"critical":{"identity":{"docker-reference":"example.internal/app"},"image":{"docker-manifest-digest":"` +
		d.String() + `"},"type":"cosign container image signature"},"optional":null}`)
	sum := sha256.Sum256(pl)
	sig, err := ecdsa.SignASN1(rand.Reader, k, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	si, err := mutate.Append(empty.Image, mutate.Addendum{
		Layer:       static.NewLayer(pl, "application/vnd.dev.cosign.simplesigning.v1+json"),
		Annotations: map[string]string{"dev.cosignproject.cosign/signature": base64.StdEncoding.EncodeToString(sig)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(repo.Tag(d.Algorithm+"-"+d.Hex+".sig"), si); err != nil {
		t.Fatal(err)
	}
	return pubPEM(t, k)
}

func pubPEM(t *testing.T, k *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func verificationSpec(src name.Repository, action, extra string) string {
	return `"allowedSources":[` + strconv.Quote(src.RegistryStr()) + `],"tags":{"tags":["v1.0.0"]},"verification":{"action":"` + action + `"` + extra + `}`
}

func keysJSON(pubs ...string) string {
	b, _ := json.Marshal(pubs)
	return `,"keys":` + string(b)
}

func TestRunVerifiesSignatures(t *testing.T) {
	src, dst := newRegistry(t, false), newRegistry(t, true)
	pub := signedImage(t, src)
	e := newEnv(t, src, dst, password)
	e.writeSpecWith(t, src, verificationSpec(src, "Block", keysJSON(pub)))

	code, out, msg := e.run(t)
	if code != syncspec.ExitOK {
		t.Fatalf("exit %d: %s\n%s", code, msg, out)
	}
	lines := auditLines(t, out)
	if len(lines) != 1 || lines[0].Action != actionCopied || lines[0].Signature == nil ||
		lines[0].Signature.Result != "verified" || !strings.HasPrefix(lines[0].Signature.Signer, "key sha256:") {
		t.Fatalf("audit %s", out)
	}
}

func TestRunBlocksUnverifiedTags(t *testing.T) {
	src, dst := newRegistry(t, false), newRegistry(t, true)
	signedImage(t, src)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	e := newEnv(t, src, dst, password)
	e.writeSpecWith(t, src, verificationSpec(src, "Block", keysJSON(pubPEM(t, other))))

	code, out, msg := e.run(t)
	if code != syncspec.ExitSyncFailed {
		t.Fatalf("exit %d: %s\n%s", code, msg, out)
	}
	lines := auditLines(t, out)
	if len(lines) != 1 || lines[0].Action != "unverified" || lines[0].Signature == nil ||
		lines[0].Signature.Result != "unverified" || lines[0].Signature.Reason != "InvalidSignature" {
		t.Fatalf("audit %s", out)
	}
	if !strings.Contains(msg, "signature not verified: InvalidSignature") {
		t.Fatalf("termination %s", msg)
	}
	var rep report
	if err := json.Unmarshal([]byte(msg), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.V != syncspec.ReportVersionGate || rep.Verification == nil || rep.Verification.Action != "Block" ||
		rep.Verification.Unverified != 1 || rep.Verification.Verified != 0 ||
		len(rep.Verification.Tags) != 1 || rep.Verification.Tags[0].Reason != "InvalidSignature" {
		t.Fatalf("report %s", msg)
	}
	if ts, err := remote.List(dst, remote.WithAuth(&authn.Basic{Username: user, Password: password})); err == nil && len(ts) != 0 {
		t.Fatalf("target has %v", ts)
	}

	e.writeSpecWith(t, src, verificationSpec(src, "Report", keysJSON(pubPEM(t, other))))
	code, out, msg = e.run(t)
	lines = auditLines(t, out)
	if code != syncspec.ExitOK || len(lines) != 1 || lines[0].Action != actionCopied || lines[0].Signature.Result != "reported" {
		t.Fatalf("report mode: exit %d %s\n%s", code, msg, out)
	}
}

func TestRunVerificationConfigErrors(t *testing.T) {
	src, dst := newRegistry(t, false), newRegistry(t, true)
	pub := signedImage(t, src)
	keyless := `,"keyless":[{"issuer":"https://issuer.example.com","subject":"ci@example.com"}]`
	root := `,"trustedRoot":{"notAfter":"2099-01-01T00:00:00Z"}`
	for label, extra := range map[string]string{
		"keyless without trustedRoot": keyless,
		"trusted root file missing":   keyless + root,
		"bad key":                     keysJSON("not a key"),
		"bad action":                  "",
		"no identity and no key":      "",
	} {
		t.Run(label, func(t *testing.T) {
			e := newEnv(t, src, dst, password)
			e.opts.trustedRoot = filepath.Join(e.dir, "missing", "trusted_root.json")
			action := "Block"
			if label == "bad action" {
				action = "Warn"
				extra = keysJSON(pub)
			}
			e.writeSpecWith(t, src, verificationSpec(src, action, extra))
			code, out, msg := e.run(t)
			if code != syncspec.ExitConfig || out != "" {
				t.Fatalf("exit %d: %s\n%s", code, msg, out)
			}
		})
	}
}
