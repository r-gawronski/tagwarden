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

package verify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/sigstore/sigstore-go/pkg/tlog"
	sgverify "github.com/sigstore/sigstore-go/pkg/verify"
)

// Real public data. None of it expires: the trusted root windows and the
// integrated times are in the past.
const pemPublicKey = "PUBLIC KEY"

const (
	pauseDigest     = "sha256:ee6521f290b2168b6e0935a181d4cff9be1ac3f505666ef0e3c98fae8199917a"
	pauseIssuer     = "https://accounts.google.com"
	pauseSubject    = "krel-trust@k8s-releng-prod.iam.gserviceaccount.com"
	cosignDigest    = "sha256:0f06154836d2de34f887a5c273506d52ca43edaa1d9e53e6510fa78a48f69c2d"
	cosignSubject   = "keyless@projectsigstore.iam.gserviceaccount.com"
	cosignKeyDigest = "sha256:b03690aa52bfe94054187142fba24dc54137650682810633901767d8a3e15b31"
)

var (
	longAfter = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	someTime  = time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
)

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name)) //nolint:gosec // fixed test fixture names
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hash(t *testing.T, s string) v1.Hash {
	t.Helper()
	h, err := v1.NewHash(s)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func mustNew(t *testing.T, c Config) *Policy {
	t.Helper()
	p, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func legacyKeyless(t *testing.T) Candidate {
	t.Helper()
	var ann map[string]string
	if err := json.Unmarshal(read(t, "legacy-keyless.annotations.json"), &ann); err != nil {
		t.Fatal(err)
	}
	return Candidate{Payload: read(t, "legacy-keyless.payload.json"), Annotations: ann}
}

func legacyKey(t *testing.T) Candidate {
	t.Helper()
	var ann map[string]string
	if err := json.Unmarshal(read(t, "legacy-key.annotations.json"), &ann); err != nil {
		t.Fatal(err)
	}
	return Candidate{Payload: read(t, "legacy-key.payload.json"), Annotations: ann}
}

func publicGood(t *testing.T, ids ...Identity) *Policy {
	t.Helper()
	return mustNew(t, Config{Keyless: ids, TrustedRoot: read(t, "public-good-trusted-root.json"), NotAfter: longAfter})
}

func TestLegacyKeylessSignature(t *testing.T) {
	d := hash(t, pauseDigest)
	ok := Identity{Issuer: pauseIssuer, Subject: pauseSubject}
	re := Identity{Issuer: pauseIssuer, SubjectRegExp: `^krel-trust@k8s-releng-prod\.iam\.gserviceaccount\.com$`}
	for _, tc := range []struct {
		name string
		id   Identity
		want Reason
	}{
		{"exact subject", ok, ""},
		{"subject expression", re, ""},
		{"other subject", Identity{Issuer: pauseIssuer, Subject: "evil@example.com"}, IdentityMismatch},
		{"other issuer", Identity{Issuer: "https://token.actions.githubusercontent.com", Subject: pauseSubject}, IdentityMismatch},
		{"expression that does not match", Identity{Issuer: pauseIssuer, SubjectRegExp: `^evil@`}, IdentityMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := publicGood(t, tc.id).Verify(d, []Candidate{legacyKeyless(t)}, someTime)
			if r.Reason != tc.want {
				t.Fatalf("reason %q, want %q", r.Reason, tc.want)
			}
			if tc.want == "" && !strings.Contains(r.Signer, pauseSubject) {
				t.Fatalf("signer %q", r.Signer)
			}
		})
	}
}

func TestLegacyPayloadOfAnotherDigest(t *testing.T) {
	p := publicGood(t, Identity{Issuer: pauseIssuer, Subject: pauseSubject})
	other := hash(t, "sha256:"+strings.Repeat("a", 64))
	if r := p.Verify(other, []Candidate{legacyKeyless(t)}, someTime); r.Reason != InvalidSignature {
		t.Fatalf("keyless: reason %q", r.Reason)
	}
	k := mustNew(t, Config{Keys: []string{string(read(t, "legacy-key.pub"))}})
	if r := k.Verify(other, []Candidate{legacyKey(t)}, someTime); r.Reason != InvalidSignature {
		t.Fatalf("key: reason %q", r.Reason)
	}
}

func TestLegacyTamperedPayload(t *testing.T) {
	c := legacyKeyless(t)
	c.Payload = []byte(strings.Replace(string(c.Payload), "ee6521f2", "00000000", 1))
	p := publicGood(t, Identity{Issuer: pauseIssuer, Subject: pauseSubject})
	if r := p.Verify(hash(t, "sha256:00000000"+pauseDigest[15:]), []Candidate{c}, someTime); r.Reason != InvalidSignature {
		t.Fatalf("reason %q", r.Reason)
	}
}

func TestLegacyKeySignature(t *testing.T) {
	d := hash(t, cosignKeyDigest)
	k := mustNew(t, Config{Keys: []string{string(read(t, "legacy-key.pub"))}})
	r := k.Verify(d, []Candidate{legacyKey(t)}, someTime)
	if r.Reason != "" || !strings.HasPrefix(r.Signer, "key sha256:") {
		t.Fatalf("result %+v", r)
	}
	// A key policy needs no trusted root and ignores its expiry.
	if r := k.Verify(d, []Candidate{legacyKey(t)}, longAfter.Add(time.Hour)); r.Reason != "" {
		t.Fatalf("expired clock: %+v", r)
	}
	other := mustNew(t, Config{Keys: []string{ecKeyPEM(t)}})
	if r := other.Verify(d, []Candidate{legacyKey(t)}, someTime); r.Reason != InvalidSignature {
		t.Fatalf("wrong key: reason %q", r.Reason)
	}
}

func TestKeyAndCertificateNeverCrossMatch(t *testing.T) {
	keyOnly := mustNew(t, Config{Keys: []string{string(read(t, "legacy-key.pub"))}})
	if r := keyOnly.Verify(hash(t, pauseDigest), []Candidate{legacyKeyless(t)}, someTime); r.Reason != IdentityMismatch {
		t.Fatalf("certificate against a key policy: %q", r.Reason)
	}
	idOnly := publicGood(t, Identity{Issuer: pauseIssuer, Subject: pauseSubject})
	if r := idOnly.Verify(hash(t, cosignKeyDigest), []Candidate{legacyKey(t)}, someTime); r.Reason != IdentityMismatch {
		t.Fatalf("key signature against an identity policy: %q", r.Reason)
	}
}

func TestBundleReferrers(t *testing.T) {
	d := hash(t, cosignDigest)
	keyless := Candidate{Bundle: read(t, "v3-keyless.bundle.json")}
	key := Candidate{Bundle: read(t, "v3-key.bundle.json")}
	p := mustNew(t, Config{
		Keyless:     []Identity{{Issuer: pauseIssuer, Subject: cosignSubject}},
		Keys:        []string{string(read(t, "legacy-key.pub"))},
		TrustedRoot: read(t, "public-good-trusted-root.json"), NotAfter: longAfter,
	})
	for name, c := range map[string]Candidate{"keyless": keyless, "key": key} {
		if r := p.Verify(d, []Candidate{c}, someTime); r.Reason != "" {
			t.Fatalf("%s: %+v", name, r)
		}
	}
	// The statement subject is the signed digest: another digest fails.
	other := hash(t, "sha256:"+strings.Repeat("b", 64))
	for name, c := range map[string]Candidate{"keyless": keyless, "key": key} {
		if r := p.Verify(other, []Candidate{c}, someTime); r.Reason != InvalidSignature {
			t.Fatalf("%s: other digest: %+v", name, r)
		}
	}
	wrong := publicGood(t, Identity{Issuer: pauseIssuer, Subject: "evil@example.com"})
	if r := wrong.Verify(d, []Candidate{keyless}, someTime); r.Reason != IdentityMismatch {
		t.Fatalf("wrong identity: %+v", r)
	}
}

func TestSecondCandidateMayVerify(t *testing.T) {
	p := mustNew(t, Config{Keys: []string{string(read(t, "legacy-key.pub"))}})
	junk := Candidate{Payload: []byte("{}"), Annotations: map[string]string{}}
	r := p.Verify(hash(t, cosignKeyDigest), []Candidate{junk, legacyKey(t)}, someTime)
	if r.Reason != "" {
		t.Fatalf("%+v", r)
	}
}

func TestNoCandidatesAndMalformed(t *testing.T) {
	p := mustNew(t, Config{Keys: []string{string(read(t, "legacy-key.pub"))}})
	d := hash(t, cosignKeyDigest)
	if r := p.Verify(d, nil, someTime); r.Reason != NoSignature {
		t.Fatalf("none: %q", r.Reason)
	}
	for name, c := range map[string]Candidate{
		"not json bundle":  {Bundle: []byte("nope")},
		"empty payload":    {Payload: nil, Annotations: map[string]string{}},
		"payload not json": {Payload: []byte("nope"), Annotations: legacyKey(t).Annotations},
		"no signature":     {Payload: legacyKey(t).Payload, Annotations: map[string]string{}},
		"oversize layer":   {Payload: make([]byte, MaxLayerSize+1), Annotations: legacyKey(t).Annotations},
	} {
		if r := p.Verify(d, []Candidate{c}, someTime); r.Reason != InvalidSignature {
			t.Fatalf("%s: %q", name, r.Reason)
		}
	}
}

func TestCandidateCap(t *testing.T) {
	p := mustNew(t, Config{Keys: []string{string(read(t, "legacy-key.pub"))}})
	junk := Candidate{Payload: []byte("{}"), Annotations: map[string]string{}}
	cands := make([]Candidate, 0, MaxCandidates+1)
	for range MaxCandidates {
		cands = append(cands, junk)
	}
	cands = append(cands, legacyKey(t))
	if r := p.Verify(hash(t, cosignKeyDigest), cands, someTime); r.Reason != InvalidSignature {
		t.Fatalf("a signature past the cap must not count: %+v", r)
	}
}

func TestTrustedRootPastNotAfter(t *testing.T) {
	d := hash(t, pauseDigest)
	p := mustNew(t, Config{
		Keyless:     []Identity{{Issuer: pauseIssuer, Subject: pauseSubject}},
		TrustedRoot: read(t, "public-good-trusted-root.json"), NotAfter: someTime,
	})
	if r := p.Verify(d, []Candidate{legacyKeyless(t)}, someTime.Add(-time.Hour)); r.Reason != "" {
		t.Fatalf("before notAfter: %+v", r)
	}
	if r := p.Verify(d, []Candidate{legacyKeyless(t)}, someTime.Add(time.Second)); r.Reason != TrustedRootExpired {
		t.Fatalf("after notAfter: %+v", r)
	}
}

func TestNewRefusesBadConfig(t *testing.T) {
	rootJSON := read(t, "public-good-trusted-root.json")
	id := Identity{Issuer: pauseIssuer, Subject: pauseSubject}
	small := rsaKeyPEM(t, 1024)
	for name, c := range map[string]Config{
		"empty":                       {},
		"keyless without root":        {Keyless: []Identity{id}},
		"bad root":                    {Keyless: []Identity{id}, TrustedRoot: []byte("{}")},
		"no subject":                  {Keyless: []Identity{{Issuer: pauseIssuer}}, TrustedRoot: rootJSON},
		"both subjects":               {Keyless: []Identity{{Issuer: pauseIssuer, Subject: "a", SubjectRegExp: "a"}}, TrustedRoot: rootJSON},
		"bad expression":              {Keyless: []Identity{{Issuer: pauseIssuer, SubjectRegExp: "("}}, TrustedRoot: rootJSON},
		"expression over cap":         {Keyless: []Identity{{Issuer: pauseIssuer, SubjectRegExp: strings.Repeat("a", MaxRegExpSize+1)}}, TrustedRoot: rootJSON},
		"not PEM":                     {Keys: []string{"nope"}},
		"RSA under 2048":              {Keys: []string{small}},
		"too many identities":         {Keyless: manyIdentities(MaxIdentities + 1), TrustedRoot: rootJSON},
		"too many keys":               {Keys: manyKeys(t, MaxKeys+1)},
		"EC key on an unlisted curve": {Keys: []string{ecKeyPEMCurve(t, elliptic.P521())}},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if _, err := New(Config{Keys: []string{ecKeyPEMCurve(t, elliptic.P384())}}); err != nil {
		t.Errorf("P-384: %v", err)
	}
}

func manyIdentities(n int) []Identity {
	ids := make([]Identity, n)
	for i := range ids {
		ids[i] = Identity{Issuer: pauseIssuer, Subject: pauseSubject}
	}
	return ids
}

func manyKeys(t *testing.T, n int) []string {
	ks := make([]string, n)
	for i := range ks {
		ks[i] = ecKeyPEM(t)
	}
	return ks
}

func ecKeyPEM(t *testing.T) string { return ecKeyPEMCurve(t, elliptic.P256()) }

func ecKeyPEMCurve(t *testing.T, c elliptic.Curve) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return string(pem.EncodeToMemory(&pem.Block{Type: pemPublicKey, Bytes: der}))
}

// VirtualSigstore signs in memory with a trusted root of its own. Its log
// windows are one hour either side of now, so it only serves run-time cases.

type virtual struct {
	vs *ca.VirtualSigstore
	p  *Policy
}

func newVirtual(t *testing.T, ids ...Identity) virtual {
	t.Helper()
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	tr, err := root.NewTrustedRoot(root.TrustedRootMediaType01, vs.FulcioCertificateAuthorities(), rawIDs(t, vs.CTLogs()), vs.TimestampingAuthorities(), rawIDs(t, vs.RekorLogs()))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := tr.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	p := mustNew(t, Config{Keyless: ids, TrustedRoot: raw, NotAfter: time.Now().Add(time.Hour)})
	p.skipSCT = true
	return virtual{vs, p}
}

// rawIDs turns the hex text VirtualSigstore keeps as log ID into the raw
// bytes the trusted root JSON expects.
func rawIDs(t *testing.T, logs map[string]*root.TransparencyLog) map[string]*root.TransparencyLog {
	t.Helper()
	for _, l := range logs {
		id, err := hex.DecodeString(string(l.ID))
		if err != nil {
			t.Fatal(err)
		}
		l.ID = id
	}
	return logs
}

func TestVirtualSigstoreKeyless(t *testing.T) {
	const issuer, subject = "https://issuer.example.com", "ci@example.com"
	v := newVirtual(t, Identity{Issuer: issuer, Subject: subject})
	art := []byte("payload")
	good, err := v.vs.Sign(subject, issuer, art)
	if err != nil {
		t.Fatal(err)
	}
	artifact := func() sgverify.ArtifactPolicyOption { return sgverify.WithArtifact(strings.NewReader(string(art))) }
	if signer, r := v.p.check(good, artifact, "", time.Now()); r != "" || signer != issuer+" "+subject {
		t.Fatalf("good: %q %q", signer, r)
	}
	for name, tc := range map[string]struct {
		issuer, subject string
		want            Reason
	}{
		"wrong issuer":  {"https://other.example.com", subject, IdentityMismatch},
		"wrong subject": {issuer, "other@example.com", IdentityMismatch},
	} {
		e, err := v.vs.Sign(tc.subject, tc.issuer, art)
		if err != nil {
			t.Fatal(err)
		}
		if _, r := v.p.check(e, artifact, "", time.Now()); r != tc.want {
			t.Errorf("%s: %q", name, r)
		}
	}
	// A signature over other bytes does not verify.
	if _, r := v.p.check(good, func() sgverify.ArtifactPolicyOption { return sgverify.WithArtifact(strings.NewReader("tampered")) }, "", time.Now()); r != InvalidSignature {
		t.Errorf("tampered: %q", r)
	}
	// A root that belongs to another Sigstore does not trust this entity.
	foreign := newVirtual(t, Identity{Issuer: issuer, Subject: subject})
	if _, r := foreign.p.check(good, artifact, "", time.Now()); r == "" {
		t.Error("an entity of another Sigstore must not verify")
	}
}

// stripped hides the log entries and timestamps of an entity.
type stripped struct{ *ca.TestEntity }

func (stripped) Timestamps() ([][]byte, error) { return nil, nil }

func (stripped) TlogEntries() ([]*tlog.Entry, error) { return nil, nil }

func TestVirtualSigstoreWithoutObserverTimestamp(t *testing.T) {
	const issuer, subject = "https://issuer.example.com", "ci@example.com"
	v := newVirtual(t, Identity{Issuer: issuer, Subject: subject})
	art := []byte("payload")
	e, err := v.vs.Sign(subject, issuer, art)
	if err != nil {
		t.Fatal(err)
	}
	if _, r := v.p.check(stripped{e}, func() sgverify.ArtifactPolicyOption { return sgverify.WithArtifact(strings.NewReader(string(art))) }, "", time.Now()); r != NoTimestamp {
		t.Fatalf("reason %q", r)
	}
}

// signLegacy signs a simplesigning payload for digest d the way cosign
// does with a key: ECDSA over SHA-256, base64 in the layer annotation.
func signLegacy(t *testing.T, k *ecdsa.PrivateKey, d string) Candidate {
	t.Helper()
	pl := []byte(`{"critical":{"identity":{"docker-reference":"registry.example.internal/app"},"image":{"docker-manifest-digest":"` + d + `"},"type":"cosign container image signature"},"optional":null}`)
	sum := sha256.Sum256(pl)
	sig, err := ecdsa.SignASN1(rand.Reader, k, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return Candidate{Payload: pl, Annotations: map[string]string{"dev.cosignproject.cosign/signature": base64.StdEncoding.EncodeToString(sig)}}
}

func pubPEM(t *testing.T, k *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: pemPublicKey, Bytes: der}))
}

func TestOwnKeySignatureAndFingerprint(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	d := "sha256:" + strings.Repeat("c", 64)
	p := mustNew(t, Config{Keys: []string{pubPEM(t, k)}})
	r := p.Verify(hash(t, d), []Candidate{signLegacy(t, k, d)}, someTime)
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	sum := sha256.Sum256(der)
	if r.Reason != "" || r.Signer != "key sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatalf("%+v", r)
	}
	// A listed second key does not hide the first one.
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p2 := mustNew(t, Config{Keys: []string{pubPEM(t, k2), pubPEM(t, k)}})
	if r := p2.Verify(hash(t, d), []Candidate{signLegacy(t, k, d)}, someTime); r.Reason != "" {
		t.Fatalf("second key: %+v", r)
	}
	// A key that signed another digest does not vouch for this one.
	if r := p.Verify(hash(t, d), []Candidate{signLegacy(t, k, "sha256:"+strings.Repeat("d", 64))}, someTime); r.Reason != InvalidSignature {
		t.Fatalf("other digest: %+v", r)
	}
}

func rsaKeyPEM(t *testing.T, bits int) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return string(pem.EncodeToMemory(&pem.Block{Type: pemPublicKey, Bytes: der}))
}

// dsseBundle is a key-signed sigstore bundle with an in-toto statement
// about d, as "cosign sign" (predicate sign/v1) or "cosign attest" write it.
func dsseBundle(t *testing.T, k *ecdsa.PrivateKey, d, predicateType string) []byte {
	t.Helper()
	stmt, err := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []map[string]any{{"digest": map[string]string{"sha256": strings.TrimPrefix(d, "sha256:")}}},
		"predicateType": predicateType,
		"predicate":     map[string]any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	const payloadType = "application/vnd.in-toto+json"
	pae := fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(stmt), stmt)
	sum := sha256.Sum256([]byte(pae))
	sig, err := ecdsa.SignASN1(rand.Reader, k, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(map[string]any{
		"mediaType":            "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{"publicKey": map[string]string{"hint": "k"}},
		"dsseEnvelope": map[string]any{
			"payload": base64.StdEncoding.EncodeToString(stmt), "payloadType": payloadType,
			"signatures": []map[string]string{{"sig": base64.StdEncoding.EncodeToString(sig)}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// messageBundle is a key-signed bundle with a message signature over the
// SHA-256 digest bytes of d.
func messageBundle(t *testing.T, k *ecdsa.PrivateKey, d string) []byte {
	t.Helper()
	sum, err := hex.DecodeString(strings.TrimPrefix(d, "sha256:"))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ecdsa.SignASN1(rand.Reader, k, sum)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{
		"mediaType":            "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{"publicKey": map[string]string{"hint": "k"}},
		"messageSignature": map[string]any{
			"messageDigest": map[string]string{"algorithm": "SHA2_256", "digest": base64.StdEncoding.EncodeToString(sum)},
			"signature":     base64.StdEncoding.EncodeToString(sig),
		},
	})
	return b
}

func TestOnlyACosignSignatureCountsNotAnAttestation(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	d := "sha256:" + strings.Repeat("e", 64)
	p := mustNew(t, Config{Keys: []string{pubPEM(t, k)}})
	for name, tc := range map[string]struct {
		bundle []byte
		want   Reason
	}{
		"cosign sign":        {dsseBundle(t, k, d, signPredicate), ""},
		"SLSA provenance":    {dsseBundle(t, k, d, "https://slsa.dev/provenance/v1"), InvalidSignature},
		"vulnerability scan": {dsseBundle(t, k, d, "https://cosign.sigstore.dev/attestation/vuln/v1"), InvalidSignature},
		"message signature":  {messageBundle(t, k, d), InvalidSignature},
	} {
		if r := p.Verify(hash(t, d), []Candidate{{Bundle: tc.bundle}}, someTime); r.Reason != tc.want {
			t.Errorf("%s: reason %q, want %q", name, r.Reason, tc.want)
		}
	}
}

func TestKeylessNeedsASignedCertificateTimestamp(t *testing.T) {
	const issuer, subject = "https://issuer.example.com", "ci@example.com"
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	// VirtualSigstore certificates carry no SCT, so the default policy must
	// refuse them.
	tr, err := root.NewTrustedRoot(root.TrustedRootMediaType01, vs.FulcioCertificateAuthorities(), rawIDs(t, vs.CTLogs()), vs.TimestampingAuthorities(), rawIDs(t, vs.RekorLogs()))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := tr.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	p := mustNew(t, Config{Keyless: []Identity{{Issuer: issuer, Subject: subject}}, TrustedRoot: raw, NotAfter: time.Now().Add(time.Hour)})
	e, err := vs.Sign(subject, issuer, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	art := func() sgverify.ArtifactPolicyOption { return sgverify.WithArtifact(strings.NewReader("payload")) }
	if signer, r := p.check(e, art, "", time.Now()); r == "" {
		t.Fatalf("a certificate without a verifiable SCT passed as %q", signer)
	}
}

func TestLegacyPayloadOfAnotherType(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	d := "sha256:" + strings.Repeat("c", 64)
	c := signLegacy(t, k, d)
	// Same key, same digest, but not a "cosign container image signature".
	pl := []byte(strings.Replace(string(c.Payload), "cosign container image signature", "cosign attestation", 1))
	sum := sha256.Sum256(pl)
	sig, err := ecdsa.SignASN1(rand.Reader, k, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	c = Candidate{Payload: pl, Annotations: map[string]string{"dev.cosignproject.cosign/signature": base64.StdEncoding.EncodeToString(sig)}}
	p := mustNew(t, Config{Keys: []string{pubPEM(t, k)}})
	if r := p.Verify(hash(t, d), []Candidate{c}, someTime); r.Reason != InvalidSignature {
		t.Fatalf("reason %q", r.Reason)
	}
}

func TestValidateRefusesAProgramOverTheCap(t *testing.T) {
	id := Identity{Issuer: pauseIssuer, SubjectRegExp: "^((((a|b){5}){5}){5}){5}$"}
	if len(id.SubjectRegExp) > MaxRegExpSize {
		t.Fatalf("test expression is %d bytes, over the byte cap already", len(id.SubjectRegExp))
	}
	if err := Validate([]Identity{id}, nil); err == nil || !strings.Contains(err.Error(), "instructions") {
		t.Fatalf("err %v", err)
	}
}

func TestVerifyAttestationAcceptsOnlyTheNamedPredicate(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	d := "sha256:" + strings.Repeat("f", 64)
	const cdx = "https://cyclonedx.org/bom"
	p := mustNew(t, Config{Keys: []string{pubPEM(t, k)}})
	for name, tc := range map[string]struct {
		cand Candidate
		want Reason
	}{
		"named predicate":     {Candidate{Bundle: dsseBundle(t, k, d, cdx)}, ""},
		"other predicate":     {Candidate{Bundle: dsseBundle(t, k, d, "https://spdx.dev/Document")}, InvalidSignature},
		"cosign sign":         {Candidate{Bundle: dsseBundle(t, k, d, signPredicate)}, InvalidSignature},
		"other key":           {Candidate{Bundle: dsseBundle(t, other, d, cdx)}, InvalidSignature},
		"other digest":        {Candidate{Bundle: dsseBundle(t, k, "sha256:"+strings.Repeat("a", 64), cdx)}, InvalidSignature},
		"message signature":   {Candidate{Bundle: messageBundle(t, k, d)}, InvalidSignature},
		"legacy .sig payload": {legacyKey(t), InvalidSignature},
	} {
		if r := p.VerifyAttestation(hash(t, d), []Candidate{tc.cand}, cdx, someTime); r.Reason != tc.want {
			t.Errorf("%s: reason %q, want %q", name, r.Reason, tc.want)
		}
	}
	// The signature path still refuses an attestation.
	if r := p.Verify(hash(t, d), []Candidate{{Bundle: dsseBundle(t, k, d, cdx)}}, someTime); r.Reason != InvalidSignature {
		t.Fatalf("Verify accepted an attestation: %+v", r)
	}
	if r := p.VerifyAttestation(hash(t, d), nil, cdx, someTime); r.Reason != NoSignature {
		t.Fatalf("no candidates: %+v", r)
	}
}
