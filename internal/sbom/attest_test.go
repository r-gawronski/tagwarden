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

package sbom

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/partial"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/secure-systems-lab/go-securesystemslib/encrypted"

	"github.com/r-gawronski/tagwarden/internal/verify"
)

// secretPassword and the key PEMs must never appear in an error.
const secretPassword = "hunter2-correct-horse"

func pkcs8(t *testing.T, k any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func plainPEM(t *testing.T, k any) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, k)})
}

func encryptedPEM(t *testing.T, k any, pw string) []byte {
	t.Helper()
	b, err := encrypted.Encrypt(pkcs8(t, k), []byte(pw))
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED SIGSTORE PRIVATE KEY", Bytes: b})
}

func p256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestLoadSigner(t *testing.T) {
	k := p256(t)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	two := append(plainPEM(t, k), plainPEM(t, k)...)
	for _, tc := range []struct {
		name    string
		pem, pw []byte
		want    error // nil: loads
	}{
		{"PKCS#8 P-256", plainPEM(t, k), nil, nil},
		{"PKCS#8 ignores a password", plainPEM(t, k), []byte("x"), nil},
		{"cosign encrypted with password", encryptedPEM(t, k, secretPassword), []byte(secretPassword), nil},
		{"cosign encrypted with empty password", encryptedPEM(t, k, ""), nil, nil},
		{"wrong password", encryptedPEM(t, k, secretPassword), []byte("nope"), ErrPassword},
		{"missing password", encryptedPEM(t, k, secretPassword), nil, ErrPassword},
		{"RSA refused", plainPEM(t, rsaKey), nil, ErrKey},
		{"P-384 refused", plainPEM(t, p384), nil, ErrKey},
		{"encrypted RSA refused", encryptedPEM(t, rsaKey, "pw"), []byte("pw"), ErrKey},
		{"public key refused", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("x")}), nil, ErrKey},
		{"garbage", []byte("not pem"), nil, ErrKey},
		{"empty", nil, nil, ErrKey},
		{"bad DER", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("junk")}), nil, ErrKey},
		{"two blocks", two, nil, ErrKey},
	} {
		s, err := LoadSigner(tc.pem, tc.pw)
		switch {
		case tc.want == nil && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case tc.want != nil && !errors.Is(err, tc.want):
			t.Errorf("%s: err %v, want %v", tc.name, err, tc.want)
		case tc.want == nil && !strings.HasPrefix(s.Fingerprint(), "sha256:"):
			t.Errorf("%s: fingerprint %q", tc.name, s.Fingerprint())
		}
		if err != nil && (strings.Contains(err.Error(), secretPassword) || strings.Contains(err.Error(), string(tc.pem)) && len(tc.pem) > 0) {
			t.Errorf("%s: error leaks key material: %v", tc.name, err)
		}
	}
}

func TestSignerFingerprintMatchesVerify(t *testing.T) {
	k := p256(t)
	s, err := LoadSigner(plainPEM(t, k), nil)
	if err != nil {
		t.Fatal(err)
	}
	d := child.Digest
	b, err := s.Bundle(Attestation{Format: CycloneDX, Document: []byte(cdxDoc), Subject: child, Created: created})
	if err != nil {
		t.Fatal(err)
	}
	p, err := verify.New(verify.Config{Keys: []string{s.PublicKeyPEM()}})
	if err != nil {
		t.Fatal(err)
	}
	r := p.VerifyAttestation(d, []verify.Candidate{{Bundle: b}}, PredicateType(CycloneDX), created)
	if r.Reason != "" || r.Signer != "key "+s.Fingerprint() {
		t.Fatalf("%+v, want signer key %s", r, s.Fingerprint())
	}
}

func TestAttestationRoundTrip(t *testing.T) {
	k, other := p256(t), p256(t)
	s, _ := LoadSigner(plainPEM(t, k), nil)
	os, _ := LoadSigner(plainPEM(t, other), nil)
	pol := func(sg *Signer) *verify.Policy {
		p, err := verify.New(verify.Config{Keys: []string{sg.PublicKeyPEM()}})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, tc := range []struct {
		f    Format
		doc  string
		pred string
	}{
		{CycloneDX, cdxDoc, "https://cyclonedx.org/bom"},
		{SPDX, spdxDoc, "https://spdx.dev/Document"},
	} {
		t.Run(string(tc.f), func(t *testing.T) {
			b, err := s.Bundle(Attestation{Format: tc.f, Document: []byte(tc.doc), Subject: child, Created: created})
			if err != nil {
				t.Fatal(err)
			}
			// The statement: subject, predicate type, predicate (the test documents are compact and need no escaping).
			var env struct {
				DSSE struct {
					Payload     []byte `json:"payload"`
					PayloadType string `json:"payloadType"`
				} `json:"dsseEnvelope"`
				VM struct {
					Key struct {
						Hint string `json:"hint"`
					} `json:"publicKey"`
					Cert, Chain, Tlog json.RawMessage
				} `json:"verificationMaterial"`
				MediaType string `json:"mediaType"`
			}
			if err := json.Unmarshal(b, &env); err != nil {
				t.Fatal(err)
			}
			if env.MediaType != string(BundleMediaType) || env.DSSE.PayloadType != "application/vnd.in-toto+json" || env.VM.Key.Hint == "" {
				t.Fatalf("bundle %s", b)
			}
			if strings.Contains(string(b), "certificate") || strings.Contains(string(b), "tlogEntries") {
				t.Fatalf("bundle has certificate or log entries: %s", b)
			}
			var st struct {
				Type    string `json:"_type"`
				Subject []struct {
					Digest map[string]string `json:"digest"`
				} `json:"subject"`
				PredicateType string          `json:"predicateType"`
				Predicate     json.RawMessage `json:"predicate"`
			}
			if err := json.Unmarshal(env.DSSE.Payload, &st); err != nil {
				t.Fatal(err)
			}
			if st.Type != "https://in-toto.io/Statement/v1" || st.PredicateType != tc.pred ||
				len(st.Subject) != 1 || st.Subject[0].Digest["sha256"] != child.Digest.Hex || string(st.Predicate) != tc.doc {
				t.Fatalf("statement %s", env.DSSE.Payload)
			}
			c := []verify.Candidate{{Bundle: b}}
			if r := pol(s).VerifyAttestation(child.Digest, c, tc.pred, created); r.Reason != "" {
				t.Fatalf("own key: %+v", r)
			}
			if r := pol(os).VerifyAttestation(child.Digest, c, tc.pred, created); r.Reason == "" {
				t.Fatal("another key verified")
			}
			if r := pol(s).VerifyAttestation(child.Digest, c, "https://slsa.dev/provenance/v1", created); r.Reason == "" {
				t.Fatal("another predicate type verified")
			}
			if r := pol(s).Verify(child.Digest, c, created); r.Reason == "" {
				t.Fatal("an attestation passed as a signature")
			}
			wrong := v1.Hash{Algorithm: "sha256", Hex: strings.Repeat("b", 64)}
			if r := pol(s).VerifyAttestation(wrong, c, tc.pred, created); r.Reason == "" {
				t.Fatal("verified for another digest")
			}
			// Tampering with the signed payload breaks the signature.
			if r := pol(s).VerifyAttestation(child.Digest, []verify.Candidate{{Bundle: []byte(strings.Replace(string(b), `"payload":"`, `"payload":"AAAA`, 1))}}, tc.pred, created); r.Reason == "" {
				t.Fatal("tampered bundle verified")
			}
		})
	}
}

func TestAttestationRefusesBadInput(t *testing.T) {
	s, _ := LoadSigner(plainPEM(t, p256(t)), nil)
	ok := Attestation{Format: CycloneDX, Document: []byte(cdxDoc), Subject: child, Created: created}
	for what, mut := range map[string]func(*Attestation){
		"unknown format":  func(a *Attestation) { a.Format = "x" },
		"empty document":  func(a *Attestation) { a.Document = nil },
		"not JSON":        func(a *Attestation) { a.Document = []byte("{") },
		"bad subject":     func(a *Attestation) { a.Subject.Digest.Hex = "zz" },
		"bad platform":    func(a *Attestation) { a.Platform = "///" },
		"no created time": func(a *Attestation) { a.Created = time.Time{} },
	} {
		a := ok
		mut(&a)
		if _, err := s.Image(a); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	if _, err := s.Image(ok); err != nil {
		t.Fatal(err)
	}
}

func TestAttestationReferrerRoundTrip(t *testing.T) {
	s, _ := LoadSigner(plainPEM(t, p256(t)), nil)
	other, _ := LoadSigner(plainPEM(t, p256(t)), nil)
	for _, referrers := range []bool{true, false} {
		t.Run(fmt.Sprintf("referrers API %v", referrers), func(t *testing.T) {
			srv := httptest.NewServer(registry.New(registry.WithReferrersSupport(referrers), registry.Logger(log.New(io.Discard, "", 0))))
			defer srv.Close()
			repo, _ := name.NewRepository(strings.TrimPrefix(srv.URL, "http://") + "/platform/app")
			img, _ := random.Image(64, 1)
			subject, _ := partial.Descriptor(img)
			if err := remote.Write(repo.Digest(subject.Digest.String()), img); err != nil {
				t.Fatal(err)
			}
			push := func(sg *Signer, platform string) v1.Hash {
				a, err := sg.Image(Attestation{Format: CycloneDX, Document: []byte(cdxDoc), Subject: *subject, Platform: platform, Created: created})
				if err != nil {
					t.Fatal(err)
				}
				d, _ := a.Digest()
				if err := remote.Write(repo.Digest(d.String()), a); err != nil {
					t.Fatal(err)
				}
				return d
			}
			child1, idx1, old := push(s, ""), push(s, amd64), push(other, "")
			// An SBOM referrer next to them is not an attestation.
			sb, _ := Referrer{Format: CycloneDX, Document: []byte(cdxDoc), Subject: *subject, Generator: gen, Created: created}.Image()
			sd, _ := sb.Digest()
			if err := remote.Write(repo.Digest(sd.String()), sb); err != nil {
				t.Fatal(err)
			}
			idx, err := remote.Referrers(repo.Digest(subject.Digest.String()))
			if err != nil {
				t.Fatal(err)
			}
			im, _ := idx.IndexManifest()
			count := func(fp, platform string) (n int, hit v1.Hash) {
				for _, m := range im.Manifests {
					if Attested(m, fp, platform) {
						n, hit = n+1, m.Digest
					}
				}
				return
			}
			if n, h := count(s.Fingerprint(), ""); n != 1 || h != child1 {
				t.Errorf("child-level attestation: %d %s, want %s", n, h, child1)
			}
			if n, h := count(s.Fingerprint(), amd64); n != 1 || h != idx1 {
				t.Errorf("index-level attestation: %d %s, want %s", n, h, idx1)
			}
			if n, h := count(other.Fingerprint(), ""); n != 1 || h != old {
				t.Errorf("other key: %d %s, want %s", n, h, old)
			}
			if n, _ := count(s.Fingerprint(), "linux/arm64"); n != 0 {
				t.Error("matched another platform")
			}
			for _, m := range im.Manifests {
				if Generated(m, CycloneDX, "") && Attested(m, s.Fingerprint(), "") {
					t.Error("an SBOM is not an attestation")
				}
				if m.Digest != sd && Generated(m, CycloneDX, "") {
					t.Errorf("attestation %s took for a generated SBOM", m.Digest)
				}
			}
		})
	}
}
