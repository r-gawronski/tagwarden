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

// Package verify checks cosign signatures offline. It accepts the two
// layouts cosign writes: the legacy sha256-<hex>.sig tag, one signature
// per layer, and the sigstore bundle as an OCI referrer. All cryptographic
// checks are sigstore-go's. Nothing here reaches the network: the trusted
// root is passed in, and a root past its notAfter is refused.
package verify

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	sgverify "github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"

	"github.com/r-gawronski/tagwarden/internal/tags"
)

// Reason says why no candidate verified.
type Reason string

const (
	// NoSignature means the source has no signature for the digest.
	NoSignature Reason = "NoSignature"
	// IdentityMismatch means a signature is valid but its signer is not
	// listed: another issuer or subject, a key that is not listed, or a
	// signature kind (key or certificate) the policy has no entry for.
	IdentityMismatch Reason = "IdentityMismatch"
	// InvalidSignature means a signature does not verify, or signs another
	// digest, or is malformed.
	InvalidSignature Reason = "InvalidSignature"
	// NoTimestamp means a certificate signature has no verifiable log
	// entry or signed timestamp.
	NoTimestamp Reason = "NoTimestamp"
	// TrustedRootExpired means a certificate signature needs the trusted
	// root and it is past its notAfter.
	TrustedRootExpired Reason = "TrustedRootExpired"
)

// Limits on what one candidate and one policy may hold.
const (
	// MaxCandidates caps the signatures tried for one digest.
	MaxCandidates = 20
	// MaxLayerSize caps one signature layer.
	MaxLayerSize = 1 << 20
	// MaxRegExpSize caps a subject expression.
	MaxRegExpSize = 512
	// MaxIdentities and MaxKeys cap one policy.
	MaxIdentities = 10
	MaxKeys       = 10
)

// Identity is one accepted certificate identity.
type Identity struct {
	Issuer string
	// Subject is matched exactly; SubjectRegExp, when set, instead.
	Subject, SubjectRegExp string
}

// Config is an unparsed policy.
type Config struct {
	Keyless []Identity
	// Keys are PEM public keys.
	Keys []string
	// TrustedRoot is a Sigstore trusted_root.json; required with Keyless.
	TrustedRoot []byte
	// NotAfter is when TrustedRoot stops being accepted.
	NotAfter time.Time
}

type key struct {
	v           signature.Verifier
	fingerprint string
}

// Policy is a compiled Config.
type Policy struct {
	identities []sgverify.CertificateIdentity
	keys       []key
	root       root.TrustedMaterial
	notAfter   time.Time
	// skipSCT is set by tests only: VirtualSigstore certificates carry no
	// SCT.
	skipSCT bool
}

// Validate checks a policy without a trusted root: the entry counts, each
// identity, each key (type and size), and each expression against RE2 and
// the program cap of tag patterns (threat model T7).
func Validate(keyless []Identity, keys []string) error {
	_, _, err := compile(keyless, keys)
	return err
}

func compile(keyless []Identity, keys []string) ([]sgverify.CertificateIdentity, []key, error) {
	if len(keyless) == 0 && len(keys) == 0 {
		return nil, nil, errors.New("verify: no identity and no key")
	}
	if len(keyless) > MaxIdentities || len(keys) > MaxKeys {
		return nil, nil, fmt.Errorf("verify: more than %d identities or %d keys", MaxIdentities, MaxKeys)
	}
	var ids []sgverify.CertificateIdentity
	for _, id := range keyless {
		if id.Issuer == "" || (id.Subject == "") == (id.SubjectRegExp == "") {
			return nil, nil, errors.New("verify: an identity needs an issuer and exactly one of subject or subjectRegExp")
		}
		if id.SubjectRegExp != "" {
			if err := checkRegExp(id.SubjectRegExp); err != nil {
				return nil, nil, fmt.Errorf("verify: subjectRegExp: %w", err)
			}
		}
		ci, err := sgverify.NewShortCertificateIdentity(id.Issuer, "", id.Subject, id.SubjectRegExp)
		if err != nil {
			return nil, nil, fmt.Errorf("verify: %w", err)
		}
		ids = append(ids, ci)
	}
	var ks []key
	for i, pemKey := range keys {
		k, err := parseKey(pemKey)
		if err != nil {
			return nil, nil, fmt.Errorf("verify: keys[%d]: %w", i, err)
		}
		ks = append(ks, k)
	}
	return ids, ks, nil
}

func checkRegExp(expr string) error {
	if len(expr) > MaxRegExpSize {
		return fmt.Errorf("longer than %d bytes", MaxRegExpSize)
	}
	if _, err := regexp.Compile(expr); err != nil {
		return err
	}
	parsed, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return err
	}
	prog, err := syntax.Compile(parsed.Simplify())
	if err != nil {
		return err
	}
	if len(prog.Inst) > tags.MaxProgramInsts {
		return fmt.Errorf("compiled program exceeds %d instructions", tags.MaxProgramInsts)
	}
	return nil
}

// New compiles c. It refuses what Validate refuses and keyless identities
// without a usable trusted root.
func New(c Config) (*Policy, error) {
	ids, ks, err := compile(c.Keyless, c.Keys)
	if err != nil {
		return nil, err
	}
	p := &Policy{identities: ids, keys: ks, notAfter: c.NotAfter}
	if len(ids) > 0 {
		if len(c.TrustedRoot) == 0 {
			return nil, errors.New("verify: keyless identities need a trusted root")
		}
		tr, err := root.NewTrustedRootFromJSON(c.TrustedRoot)
		if err != nil {
			return nil, fmt.Errorf("verify: trusted root: %w", err)
		}
		p.root = tr
	}
	return p, nil
}

// Valid reports whether r is one of the reasons Verify returns.
func (r Reason) Valid() bool {
	switch r {
	case NoSignature, IdentityMismatch, InvalidSignature, NoTimestamp, TrustedRootExpired:
		return true
	}
	return false
}

// parseKey accepts ECDSA P-256 and P-384, Ed25519 and RSA of at least 2048
// bits.
func parseKey(pemKey string) (key, error) {
	pub, err := cryptoutils.UnmarshalPEMToPublicKey([]byte(pemKey))
	if err != nil {
		return key{}, fmt.Errorf("public key: %w", err)
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return key{}, errors.New("only ECDSA P-256 and P-384 keys are accepted")
		}
	case ed25519.PublicKey:
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return key{}, errors.New("RSA keys must have at least 2048 bits")
		}
	default:
		return key{}, fmt.Errorf("unsupported key type %T", pub)
	}
	v, err := signature.LoadVerifier(pub, crypto.SHA256)
	if err != nil {
		return key{}, err
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return key{}, err
	}
	sum := sha256.Sum256(der)
	return key{v: v, fingerprint: "sha256:" + hex.EncodeToString(sum[:])}, nil
}

// NeedsRoot reports whether the policy has keyless identities.
func (p *Policy) NeedsRoot() bool { return len(p.identities) > 0 }

// Candidate is one signature found next to an artifact: a legacy .sig
// layer (Payload and Annotations) or a sigstore bundle (Bundle).
type Candidate struct {
	Bundle      []byte
	Payload     []byte
	Annotations map[string]string
}

// Result is the outcome for one digest.
type Result struct {
	// Reason is empty when a candidate verified.
	Reason Reason
	// Signer names who signed: "<issuer> <subject>" or the key
	// fingerprint. Empty on failure.
	Signer string
}

// Verify tries the candidates in order and returns at the first that
// verifies for d. now decides whether the trusted root is still accepted.
// Candidates beyond MaxCandidates are not tried.
func (p *Policy) Verify(d v1.Hash, cands []Candidate, now time.Time) Result {
	return p.verify(d, cands, signPredicate, now)
}

// VerifyAttestation is Verify for an in-toto attestation: a sigstore bundle
// whose DSSE statement is about d and has predicateType. Signatures
// (predicate sign/v1) and legacy .sig layers never pass. Only the bundle
// layout is read: an attestation is never a legacy layer.
func (p *Policy) VerifyAttestation(d v1.Hash, cands []Candidate, predicateType string, now time.Time) Result {
	if predicateType == "" || predicateType == signPredicate {
		return Result{Reason: InvalidSignature}
	}
	return p.verify(d, cands, predicateType, now)
}

func (p *Policy) verify(d v1.Hash, cands []Candidate, pred string, now time.Time) Result {
	if len(cands) == 0 {
		return Result{Reason: NoSignature}
	}
	worst := Reason("")
	for _, c := range cands[:min(len(cands), MaxCandidates)] {
		signer, r := p.verifyCandidate(d, c, pred, now)
		if r == "" {
			return Result{Signer: signer}
		}
		if rank(r) > rank(worst) {
			worst = r
		}
	}
	return Result{Reason: worst}
}

// rank orders reasons by how much they help the operator: the most
// specific one wins when several candidates fail differently.
func rank(r Reason) int {
	switch r {
	case TrustedRootExpired:
		return 4
	case IdentityMismatch:
		return 3
	case NoTimestamp:
		return 2
	case InvalidSignature:
		return 1
	}
	return 0
}

func (p *Policy) verifyCandidate(d v1.Hash, c Candidate, pred string, now time.Time) (string, Reason) {
	if len(c.Bundle) > 0 {
		var b bundle.Bundle
		if err := b.UnmarshalJSON(c.Bundle); err != nil {
			return "", InvalidSignature
		}
		hb, err := hex.DecodeString(d.Hex)
		if err != nil || d.Algorithm != "sha256" {
			return "", InvalidSignature
		}
		return p.check(&b, func() sgverify.ArtifactPolicyOption { return sgverify.WithArtifactDigest("sha256", hb) }, pred, now)
	}
	if pred != signPredicate {
		return "", InvalidSignature
	}
	return p.verifyLegacy(d, c, now)
}

// payload is the part of the cosign simplesigning payload that matters.
// docker-reference is the repository at signing time, which changes when
// an image moves and which cosign does not check either.
type payload struct {
	Critical struct {
		Type  string `json:"type"`
		Image struct {
			Digest string `json:"docker-manifest-digest"`
		} `json:"image"`
	} `json:"critical"`
}

// verifyLegacy checks the signature over the payload bytes, then that the
// payload names d.
func (p *Policy) verifyLegacy(d v1.Hash, c Candidate, now time.Time) (string, Reason) {
	if len(c.Payload) == 0 || len(c.Payload) > MaxLayerSize {
		return "", InvalidSignature
	}
	b, err := legacyBundle(c.Payload, c.Annotations)
	if err != nil {
		return "", InvalidSignature
	}
	signer, r := p.check(b, func() sgverify.ArtifactPolicyOption { return sgverify.WithArtifact(bytes.NewReader(c.Payload)) }, "", now)
	if r != "" {
		return "", r
	}
	var pl payload
	if err := json.Unmarshal(c.Payload, &pl); err != nil {
		return "", InvalidSignature
	}
	got, err := v1.NewHash(pl.Critical.Image.Digest)
	if pl.Critical.Type != "cosign container image signature" || err != nil || got != d {
		return "", InvalidSignature
	}
	return signer, ""
}

// legacyBundle wraps a .sig layer in a v0.1 sigstore bundle, the one
// version that carries a Rekor inclusion promise without a proof. A layer
// with a certificate annotation is a keyless signature; without, a key
// signature with the placeholder key hint.
func legacyBundle(payload []byte, ann map[string]string) (*bundle.Bundle, error) {
	sig, err := base64.StdEncoding.DecodeString(ann["dev.cosignproject.cosign/signature"])
	if err != nil || len(sig) == 0 {
		return nil, errors.New("no signature")
	}
	h := sha256.Sum256(payload)
	pb := &protobundle.Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.1",
		Content: &protobundle.Bundle_MessageSignature{MessageSignature: &protocommon.MessageSignature{
			MessageDigest: &protocommon.HashOutput{Algorithm: protocommon.HashAlgorithm_SHA2_256, Digest: h[:]},
			Signature:     sig,
		}},
		VerificationMaterial: &protobundle.VerificationMaterial{},
	}
	if certPEM := ann["dev.sigstore.cosign/certificate"]; certPEM != "" {
		blk, _ := pem.Decode([]byte(certPEM))
		if blk == nil || blk.Type != "CERTIFICATE" {
			return nil, errors.New("bad certificate")
		}
		pb.VerificationMaterial.Content = &protobundle.VerificationMaterial_X509CertificateChain{
			X509CertificateChain: &protocommon.X509CertificateChain{Certificates: []*protocommon.X509Certificate{{RawBytes: blk.Bytes}}}}
		if err := addRekor(pb, ann["dev.sigstore.cosign/bundle"]); err != nil {
			return nil, err
		}
	} else {
		pb.VerificationMaterial.Content = &protobundle.VerificationMaterial_PublicKey{PublicKey: &protocommon.PublicKeyIdentifier{Hint: keyHint}}
	}
	return bundle.NewBundle(pb)
}

// keyHint is the hint every key bundle carries; keys are tried one by one.
const keyHint = "k"

// addRekor converts the dev.sigstore.cosign/bundle annotation, a legacy
// Rekor bundle, to a transparency log entry. A missing annotation leaves
// the bundle without one: the signature then fails for want of a timestamp.
func addRekor(pb *protobundle.Bundle, raw string) error {
	if raw == "" {
		return nil
	}
	var r struct {
		SignedEntryTimestamp string
		Payload              struct {
			Body           string
			IntegratedTime int64
			LogIndex       int64
			LogID          string
		}
	}
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return fmt.Errorf("rekor bundle: %w", err)
	}
	set, err1 := base64.StdEncoding.DecodeString(r.SignedEntryTimestamp)
	body, err2 := base64.StdEncoding.DecodeString(r.Payload.Body)
	lid, err3 := hex.DecodeString(r.Payload.LogID)
	if err := errors.Join(err1, err2, err3); err != nil {
		return fmt.Errorf("rekor bundle: %w", err)
	}
	pb.VerificationMaterial.TlogEntries = []*protorekor.TransparencyLogEntry{{
		LogIndex: r.Payload.LogIndex, LogId: &protocommon.LogId{KeyId: lid},
		KindVersion:       &protorekor.KindVersion{Kind: "hashedrekord", Version: "0.0.1"},
		IntegratedTime:    r.Payload.IntegratedTime,
		InclusionPromise:  &protorekor.InclusionPromise{SignedEntryTimestamp: set},
		CanonicalizedBody: body,
	}}
	return nil
}

// artifact makes a fresh artifact option: WithArtifact reads its reader
// once, and every pass needs its own.
type artifact func() sgverify.ArtifactPolicyOption

// check runs the key pass for an entity without a certificate and the
// identity pass for one with, each only against its own list. A
// certificate entity never matches a key and the reverse.
func (p *Policy) check(e sgverify.SignedEntity, art artifact, pred string, now time.Time) (string, Reason) {
	vc, err := e.VerificationContent()
	if err != nil {
		return "", InvalidSignature
	}
	if vc.Certificate() == nil {
		return p.keyPass(e, art, pred)
	}
	return p.identityPass(e, art, pred, now)
}

func (p *Policy) keyPass(e sgverify.SignedEntity, art artifact, pred string) (string, Reason) {
	if len(p.keys) == 0 {
		return "", IdentityMismatch
	}
	for _, k := range p.keys {
		tm := root.NewTrustedPublicKeyMaterial(func(string) (root.TimeConstrainedVerifier, error) {
			return root.NewExpiringKey(k.v, time.Time{}, time.Time{}), nil
		})
		vr, err := sgverify.NewVerifier(tm, sgverify.WithNoObserverTimestamps())
		if err != nil {
			return "", InvalidSignature
		}
		res, err := vr.Verify(e, sgverify.NewPolicy(art(), sgverify.WithKey()))
		if err == nil && signStatement(res, pred) {
			return "key " + k.fingerprint, ""
		}
	}
	return "", InvalidSignature
}

func (p *Policy) identityPass(e sgverify.SignedEntity, art artifact, pred string, now time.Time) (string, Reason) {
	if len(p.identities) == 0 {
		return "", IdentityMismatch
	}
	if p.root == nil || now.After(p.notAfter) {
		return "", TrustedRootExpired
	}
	vopts := []sgverify.VerifierOption{sgverify.WithTransparencyLog(1), sgverify.WithObserverTimestamps(1)}
	if !p.skipSCT {
		// As cosign verify does by default: the CT log vouches that Fulcio
		// issued the certificate.
		vopts = append(vopts, sgverify.WithSignedCertificateTimestamps(1))
	}
	vr, err := sgverify.NewVerifier(p.root, vopts...)
	if err != nil {
		return "", InvalidSignature
	}
	opts := make([]sgverify.PolicyOption, 0, len(p.identities))
	for _, id := range p.identities {
		opts = append(opts, sgverify.WithCertificateIdentity(id))
	}
	res, err := vr.Verify(e, sgverify.NewPolicy(art(), opts...))
	if err != nil {
		return "", classify(err)
	}
	if !signStatement(res, pred) {
		return "", InvalidSignature
	}
	signer := "unknown"
	if c := res.Signature; c != nil && c.Certificate != nil {
		signer = c.Certificate.Issuer + " " + c.Certificate.SubjectAlternativeName
	}
	return signer, ""
}

// signPredicate is the predicate type of the statement cosign v3 signs for
// "cosign sign". An attestation (SLSA provenance, a scan, an SBOM) uses the
// same bundle layout with the same subject digest, so it must not pass as a
// signature.
const signPredicate = "https://sigstore.dev/cosign/sign/v1"

// signStatement reports whether a verified bundle carries a statement with
// predicate type pred. Only a DSSE bundle counts; a bare message signature
// over the digest bytes does not. An empty pred (legacy .sig layers, which
// carry no statement) is not checked.
func signStatement(res *sgverify.VerificationResult, pred string) bool {
	if pred == "" {
		return true
	}
	return res != nil && res.Statement != nil && res.Statement.PredicateType == pred
}

// classify maps a sigstore-go error to a reason by the step that failed.
func classify(err error) Reason {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "failed to verify certificate identity"):
		return IdentityMismatch
	case strings.Contains(msg, "failed to verify timestamps"), strings.Contains(msg, "not enough verified log entries"):
		return NoTimestamp
	}
	return InvalidSignature
}
