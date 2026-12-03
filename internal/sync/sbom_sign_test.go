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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/partial"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	mirrorv1 "github.com/r-gawronski/tagwarden/api/v1"
	"github.com/r-gawronski/tagwarden/internal/sbom"
	"github.com/r-gawronski/tagwarden/internal/syncspec"
	"github.com/r-gawronski/tagwarden/internal/verify"
)

// testSigner is a signer with a fresh key; privatePEM is what must never
// show up in an output.
func testSigner(t *testing.T) (*sbom.Signer, string) {
	t.Helper()
	k := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	der := must(x509.MarshalPKCS8PrivateKey(k))
	p := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	return must(sbom.LoadSigner([]byte(p), nil)), p
}

// attestations lists the SBOM attestations of the key fp on subject d.
func attestations(t *testing.T, repo name.Repository, d v1.Hash, fp, platform string) []v1.Descriptor {
	t.Helper()
	return slices.DeleteFunc(referrersOf(t, repo, d), func(m v1.Descriptor) bool { return !sbom.Attested(m, fp, platform) })
}

// verified checks the attestation m of subject d against the key of s and
// returns the SBOM document in its predicate.
func verified(t *testing.T, repo name.Repository, m v1.Descriptor, d v1.Hash, s *sbom.Signer) string {
	t.Helper()
	img := must(remote.Image(repo.Digest(m.Digest.String())))
	ls := must(img.Layers())
	if len(ls) != 1 {
		t.Fatalf("attestation %s has %d layers", m.Digest, len(ls))
	}
	bundle := must(io.ReadAll(must(ls[0].Compressed())))
	pol := must(verify.New(verify.Config{Keys: []string{s.PublicKeyPEM()}}))
	if r := pol.VerifyAttestation(d, []verify.Candidate{{Bundle: bundle}}, sbom.PredicateType(sbom.CycloneDX), time.Now()); r.Reason != "" {
		t.Fatalf("attestation %s does not verify for %s: %+v", m.Digest, d, r)
	}
	var env struct {
		DSSE struct {
			Payload []byte `json:"payload"`
		} `json:"dsseEnvelope"`
	}
	if err := json.Unmarshal(bundle, &env); err != nil {
		t.Fatal(err)
	}
	var st struct {
		Predicate json.RawMessage `json:"predicate"`
	}
	if err := json.Unmarshal(env.DSSE.Payload, &st); err != nil {
		t.Fatal(err)
	}
	return string(st.Predicate)
}

func signedSBOM(t *testing.T, s *sbom.Signer, answer func(string, string) (string, string)) (*SBOM, *fakeGenerator) {
	t.Helper()
	b, g := newSBOM(t, answer)
	b.Signer = s
	return b, g
}

// TestSBOMAttestMultiArch signs each generated SBOM for its child and for
// its index-level copy, with and without the referrers API.
func TestSBOMAttestMultiArch(t *testing.T) {
	for _, referrers := range []bool{true, false} {
		t.Run(fmt.Sprintf("referrers API %v", referrers), func(t *testing.T) {
			src, dst := newRegistry(t, regOpts{}), newRegistry(t, regOpts{referrers: referrers})
			idx, amd64, arm64 := multiArch(t)
			d := push(t, src.repo, v100, idx)
			s, _ := testSigner(t)
			b, g := signedSBOM(t, s, canned(cdxDoc, "0"))

			res, err := Run(context.Background(), sbomRequest(src, dst, b))
			if err != nil {
				t.Fatal(err)
			}
			a := res.Copied[0]
			if a.SBOM.Reason != "" || a.SBOM.Signed != 4 || a.SBOM.SigningKey != s.Fingerprint() {
				t.Fatalf("SBOM %+v", a.SBOM)
			}
			fp := s.Fingerprint()
			for i, c := range []v1.Image{amd64, arm64} {
				cd := digestOf(t, c)
				if !a.SBOM.Platforms[i].Attested {
					t.Errorf("platform %d not attested: %+v", i, a.SBOM.Platforms[i])
				}
				// The child attestation is about the child digest.
				atts := attestations(t, dst.repo, cd, fp, "")
				if len(atts) != 1 || verified(t, dst.repo, atts[0], cd, s) != cdxDoc {
					t.Fatalf("child %d attestations %+v", i, atts)
				}
				// The index copy is about the index digest and names the platform.
				plat := a.SBOM.Platforms[i].Platform
				copies := attestations(t, dst.repo, d, fp, plat)
				if len(copies) != 1 || verified(t, dst.repo, copies[0], d, s) != cdxDoc {
					t.Fatalf("index attestations for %s: %+v", plat, copies)
				}
				// Never a key's attestation for another subject.
				if got := attestations(t, dst.repo, cd, fp, plat); len(got) != 0 {
					t.Fatalf("index-level attestation on the child: %+v", got)
				}
			}
			// The index holds two SBOM copies and two attestations, nothing else.
			if n := len(referrersOf(t, dst.repo, d)); n != 4 {
				t.Fatalf("index referrers %+v", referrersOf(t, dst.repo, d))
			}
			// The attestation manifest is not signed for.
			if len(g.requests()) != 2 {
				t.Fatalf("requests %v", g.requests())
			}

			// A second run signs nothing again.
			res, err = Run(context.Background(), sbomRequest(src, dst, b))
			if err != nil {
				t.Fatal(err)
			}
			if sk := res.Skipped[0].SBOM; sk.Reason != "" || sk.Signed != 0 || !sk.Platforms[0].Attested ||
				len(attestations(t, dst.repo, d, fp, linuxAMD64)) != 1 {
				t.Fatalf("second run %+v", sk)
			}
		})
	}
}

// TestSBOMAttestSingleImage: one image has one SBOM and one attestation, no
// index-level copies.
func TestSBOMAttestSingleImage(t *testing.T) {
	src, dst := newRegistry(t, regOpts{}), newRegistry(t, regOpts{})
	d := push(t, src.repo, v100, image(t))
	s, _ := testSigner(t)
	b, _ := signedSBOM(t, s, canned(cdxDoc, "0"))
	res, err := Run(context.Background(), sbomRequest(src, dst, b))
	if err != nil || res.Copied[0].SBOM.Signed != 1 {
		t.Fatalf("err %v, result %+v", err, res.Copied)
	}
	if atts := attestations(t, dst.repo, d, s.Fingerprint(), ""); len(atts) != 1 || len(referrersOf(t, dst.repo, d)) != 2 {
		t.Fatalf("referrers %+v", referrersOf(t, dst.repo, d))
	}
}

// TestSBOMAttestBackfillAndRotation signs the SBOMs of a tag published
// without signing, and adds the attestations of a new key next to the old
// ones, without generating again.
func TestSBOMAttestBackfillAndRotation(t *testing.T) {
	for _, referrers := range []bool{true, false} {
		t.Run(fmt.Sprintf("referrers API %v", referrers), func(t *testing.T) {
			src, dst := newRegistry(t, regOpts{}), newRegistry(t, regOpts{referrers: referrers})
			idx, amd64, _ := multiArch(t)
			d := push(t, src.repo, v100, idx)
			b, g := newSBOM(t, canned(cdxDoc, "0"))
			if _, err := Run(context.Background(), sbomRequest(src, dst, b)); err != nil {
				t.Fatal(err)
			}
			if len(g.requests()) != 2 {
				t.Fatalf("requests %v", g.requests())
			}
			cd := digestOf(t, amd64)

			// Backfill: key A signs what is there.
			a, _ := testSigner(t)
			b.Signer = a
			res, err := Run(context.Background(), sbomRequest(src, dst, b))
			if err != nil || res.Skipped[0].SBOM.Reason != "" || res.Skipped[0].SBOM.Signed != 4 {
				t.Fatalf("backfill: err %v, SBOM %+v", err, res.Skipped[0].SBOM)
			}
			if len(g.requests()) != 2 {
				t.Fatalf("backfill generated again: %v", g.requests())
			}
			if len(attestations(t, dst.repo, cd, a.Fingerprint(), "")) != 1 || len(attestations(t, dst.repo, d, a.Fingerprint(), linuxAMD64)) != 1 {
				t.Fatal("backfill did not attest")
			}

			// Rotation: key B adds its own, key A's stay.
			bk, _ := testSigner(t)
			b.Signer = bk
			res, err = Run(context.Background(), sbomRequest(src, dst, b))
			if err != nil || res.Skipped[0].SBOM.Signed != 4 {
				t.Fatalf("rotation: err %v, SBOM %+v", err, res.Skipped[0].SBOM)
			}
			for _, s := range []*sbom.Signer{a, bk} {
				atts := attestations(t, dst.repo, d, s.Fingerprint(), linuxAMD64)
				if len(atts) != 1 || verified(t, dst.repo, atts[0], d, s) != cdxDoc {
					t.Fatalf("key %s: attestations %+v", s.Fingerprint(), atts)
				}
			}
			// Each key's attestation verifies only for its own key.
			old := attestations(t, dst.repo, d, a.Fingerprint(), linuxAMD64)[0]
			bundle := must(io.ReadAll(must(must(must(remote.Image(dst.repo.Digest(old.Digest.String()))).Layers())[0].Compressed())))
			pol := must(verify.New(verify.Config{Keys: []string{bk.PublicKeyPEM()}}))
			if r := pol.VerifyAttestation(d, []verify.Candidate{{Bundle: bundle}}, sbom.PredicateType(sbom.CycloneDX), time.Now()); r.Reason == "" {
				t.Fatal("the old attestation verifies with the new key")
			}

			// Another run changes nothing.
			res, err = Run(context.Background(), sbomRequest(src, dst, b))
			if err != nil || res.Skipped[0].SBOM.Signed != 0 {
				t.Fatalf("steady state: err %v, SBOM %+v", err, res.Skipped[0].SBOM)
			}
		})
	}
}

// TestSBOMAttestUpstreamNotSigned: an upstream SBOM is the publisher's word,
// Tagwarden does not attest it.
func TestSBOMAttestUpstreamNotSigned(t *testing.T) {
	src, dst := newRegistry(t, regOpts{referrers: true}), newRegistry(t, regOpts{referrers: true})
	img := image(t)
	d := push(t, src.repo, v100, img)
	upstreamSBOM(t, src.repo, *must(partial.Descriptor(img)), cdxDoc, nil)
	s, _ := testSigner(t)
	b, g := signedSBOM(t, s, canned(cdxDoc, "0"))
	b.Mode = mirrorv1.SBOMModePreferUpstream
	for range 2 {
		res, err := Run(context.Background(), sbomRequest(src, dst, b))
		if err != nil {
			t.Fatal(err)
		}
		a := res.Copied
		if len(a) == 0 {
			a = res.Skipped
		}
		if sb := a[0].SBOM; sb.Signed != 0 || sb.Platforms[0].Source == SBOMSourceGenerated || sb.Platforms[0].Attested {
			t.Fatalf("SBOM %+v", sb)
		}
	}
	if len(g.requests()) != 0 || len(attestations(t, dst.repo, d, s.Fingerprint(), "")) != 0 {
		t.Fatal("an upstream SBOM was generated or attested")
	}
}

// TestSBOMAttestFailure: a signing or push failure is an SBOM failure
// (SigningFailed). Required keeps the tag off, otherwise it moves.
func TestSBOMAttestFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*SBOM, *testRegistry)
	}{
		{"push refused", func(_ *SBOM, dst *testRegistry) { dst.refuseAttestations.Store(true) }},
		{"key could not be loaded", func(b *SBOM, _ *testRegistry) { b.Signer, b.SigningError = nil, "SBOM signing key: unusable" }},
	} {
		for _, required := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s required %v", tc.name, required), func(t *testing.T) {
				src, dst := newRegistry(t, regOpts{}), newRegistry(t, regOpts{})
				d := push(t, src.repo, v100, image(t))
				s, _ := testSigner(t)
				b, _ := signedSBOM(t, s, canned(cdxDoc, "0"))
				b.Required = required
				tc.set(b, dst)

				res, err := Run(context.Background(), sbomRequest(src, dst, b))
				_, onTarget := headDigest(t, dst.repo.Tag(v100))
				if required {
					if err == nil || len(res.Failed) != 1 || res.Failed[0].SBOM.Reason != syncspec.SBOMSigningFailed {
						t.Fatalf("err %v, result %+v", err, res)
					}
					if onTarget {
						t.Fatal("the tag moved although the attestation failed")
					}
					if _, ok := headDigest(t, dst.repo.Digest(d.String())); !ok {
						t.Fatal("digest not on the target")
					}
					return
				}
				if err != nil || len(res.Copied) != 1 || res.Copied[0].SBOM.Reason != syncspec.SBOMSigningFailed || !onTarget {
					t.Fatalf("err %v, result %+v, tag on target %v", err, res, onTarget)
				}
			})
		}
	}
}

// TestSBOMAttestKeyNeverInOutputs: nothing a run returns holds key material.
func TestSBOMAttestKeyNeverInOutputs(t *testing.T) {
	src, dst := newRegistry(t, regOpts{}), newRegistry(t, regOpts{})
	push(t, src.repo, v100, image(t))
	s, priv := testSigner(t)
	b, _ := signedSBOM(t, s, canned(cdxDoc, "0"))
	dst.refuseAttestations.Store(true)
	res, err := Run(context.Background(), sbomRequest(src, dst, b))
	out, _ := json.Marshal(res)
	text := string(out) + fmt.Sprint(err)
	body := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(priv, "-----BEGIN PRIVATE KEY-----"), "-----END PRIVATE KEY-----"))
	for _, secret := range []string{priv, body, strings.ReplaceAll(body, "\n", "")} {
		if strings.Contains(text, secret) {
			t.Fatalf("output holds key material: %s", text)
		}
	}
	// And the referrers on the target hold the public side only.
	dst.refuseAttestations.Store(false)
	if _, err := Run(context.Background(), sbomRequest(src, dst, b)); err != nil {
		t.Fatal(err)
	}
}

// TestSBOMAttestUpstreamClaimNotCopied: an upstream referrer that claims to
// be a Tagwarden attestation is never copied, so a publisher cannot plant
// one for a consumer that trusts the annotation.
func TestSBOMAttestUpstreamClaimNotCopied(t *testing.T) {
	src, dst := newRegistry(t, regOpts{referrers: true}), newRegistry(t, regOpts{referrers: true})
	img := image(t)
	d := push(t, src.repo, v100, img)
	s, _ := testSigner(t)
	forged := upstreamSBOM(t, src.repo, *must(partial.Descriptor(img)), cdxDoc,
		map[string]string{sbom.AnnotationAttestation: sbom.AttestationSBOM, sbom.AnnotationSigningKey: s.Fingerprint()})
	b, _ := signedSBOM(t, s, canned(cdxDoc, "0"))
	res, err := Run(context.Background(), sbomRequest(src, dst, b))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Copied[0].SkippedReferrers, []string{forged.String()}) {
		t.Fatalf("skipped %v", res.Copied[0].SkippedReferrers)
	}
	if _, ok := headDigest(t, dst.repo.Digest(forged.String())); ok {
		t.Fatal("forged attestation copied")
	}
	// The only attestation by the key is Tagwarden's own.
	if n := len(attestations(t, dst.repo, d, s.Fingerprint(), "")); n != 1 {
		t.Fatalf("%d attestations", n)
	}
}
