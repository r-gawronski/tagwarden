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
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/secure-systems-lab/go-securesystemslib/encrypted"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	"google.golang.org/protobuf/encoding/protojson"
)

// Signed SBOM attestations (docs/design/sbom.md, step 8): an in-toto
// Statement v1 about a manifest digest, with the SBOM as its predicate,
// signed with a key as a DSSE envelope and stored as a sigstore bundle v0.3
// in an OCI 1.1 referrer. This is the layout "cosign attest" v3 writes
// without a transparency log, so cosign and Kyverno read it.
const (
	// BundleMediaType is the artifactType and layer media type of the
	// referrer.
	BundleMediaType types.MediaType = "application/vnd.dev.sigstore.bundle.v0.3+json"
	// AnnotationAttestation marks a referrer as a Tagwarden attestation;
	// its value names what it attests.
	AnnotationAttestation = AnnotationPrefix + "attestation"
	// AttestationSBOM is the value of AnnotationAttestation.
	AttestationSBOM = "sbom"
	// AnnotationSigningKey is the fingerprint of the signing key, as
	// Signer.Fingerprint returns it.
	AnnotationSigningKey = AnnotationPrefix + "signing.key"

	annotationBundleContent       = "dev.sigstore.bundle.content"
	annotationBundlePredicateType = "dev.sigstore.bundle.predicateType"

	statementType = "https://in-toto.io/Statement/v1"
	payloadType   = "application/vnd.in-toto+json"

	pemPrivateKey          = "PRIVATE KEY"
	pemEncryptedPrivateKey = "ENCRYPTED SIGSTORE PRIVATE KEY"
)

// Errors of LoadSigner.
var (
	ErrKey      = errors.New("sbom: invalid signing key")
	ErrPassword = errors.New("sbom: wrong signing key password")
)

// PredicateType is the in-toto predicate type of an SBOM of format f, or ""
// for an unknown format.
func PredicateType(f Format) string {
	switch f {
	case CycloneDX:
		return "https://cyclonedx.org/bom"
	case SPDX:
		return "https://spdx.dev/Document"
	}
	return ""
}

// Signer signs SBOM attestations with one ECDSA P-256 key.
type Signer struct {
	key         *ecdsa.PrivateKey
	fingerprint string
	hint        []byte
	publicPEM   string
}

// LoadSigner reads a private key from PEM: an unencrypted PKCS#8 ECDSA
// P-256 key (PRIVATE KEY), or the cosign encrypted format (ENCRYPTED
// SIGSTORE PRIVATE KEY, from "cosign generate-key-pair") with its password.
// The password of an unencrypted key is ignored. Errors never contain key
// material.
func LoadSigner(keyPEM, password []byte) (*Signer, error) {
	blk, rest := pem.Decode(keyPEM)
	if blk == nil || len(bytes.TrimSpace(rest)) > 0 {
		return nil, fmt.Errorf("%w: not a single PEM block", ErrKey)
	}
	der := blk.Bytes
	switch blk.Type {
	case pemPrivateKey:
	case pemEncryptedPrivateKey:
		var err error
		if der, err = encrypted.Decrypt(blk.Bytes, password); err != nil {
			return nil, ErrPassword
		}
	default:
		return nil, fmt.Errorf("%w: PEM type %q, want %q or %q", ErrKey, blk.Type, pemPrivateKey, pemEncryptedPrivateKey)
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("%w: not PKCS#8", ErrKey)
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: only ECDSA P-256 is accepted", ErrKey)
	}
	pub, err := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	if err != nil {
		return nil, ErrKey
	}
	sum := sha256.Sum256(pub)
	return &Signer{
		key:         ec,
		fingerprint: "sha256:" + hex.EncodeToString(sum[:]),
		hint:        []byte(base64.StdEncoding.EncodeToString(sum[:])),
		publicPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})),
	}, nil
}

// Fingerprint is sha256:<hex> of the DER public key, the form that
// verify.Result.Signer shows after "key ".
func (s *Signer) Fingerprint() string { return s.fingerprint }

// PublicKeyPEM is the public key in PEM, for consumers.
func (s *Signer) PublicKeyPEM() string { return s.publicPEM }

// Attestation is an SBOM to attest for Subject.
type Attestation struct {
	Format   Format
	Document []byte
	// Subject is the manifest the attestation is attached to: a platform
	// child, or the index for an index-level copy.
	Subject v1.Descriptor
	// Platform is set on an index-level copy only, as on the SBOM referrer.
	Platform string
	Created  time.Time
}

// statement is the in-toto Statement v1 of a. The SBOM document is the
// predicate: the same JSON value, which json.Marshal compacts and in which
// it escapes <, > and &.
func (a Attestation) statement() ([]byte, error) {
	if !a.Format.Valid() {
		return nil, fmt.Errorf("unknown format %q", a.Format)
	}
	if len(a.Document) == 0 || int64(len(a.Document)) > MaxSize {
		return nil, errors.New("document empty or too large")
	}
	if !json.Valid(a.Document) {
		return nil, errors.New("document is not JSON")
	}
	if err := validSubject(a.Subject); err != nil {
		return nil, err
	}
	if a.Platform != "" {
		if _, err := v1.ParsePlatform(a.Platform); err != nil {
			return nil, fmt.Errorf("platform: %w", err)
		}
	}
	if a.Created.IsZero() {
		return nil, errors.New("created is required")
	}
	return json.Marshal(struct {
		Type          string           `json:"_type"`
		Subject       []map[string]any `json:"subject"`
		PredicateType string           `json:"predicateType"`
		Predicate     json.RawMessage  `json:"predicate"`
	}{
		Type:          statementType,
		Subject:       []map[string]any{{"digest": map[string]string{"sha256": a.Subject.Digest.Hex}}},
		PredicateType: PredicateType(a.Format),
		Predicate:     a.Document,
	})
}

// Bundle returns the sigstore bundle JSON: the signed statement and the key
// hint, no certificate and no log entry.
func (s *Signer) Bundle(a Attestation) ([]byte, error) {
	stmt, err := a.statement()
	if err != nil {
		return nil, fmt.Errorf("sbom: attestation: %w", err)
	}
	// DSSE pre-authentication encoding of the statement, signed as ASN.1.
	pae := fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(stmt), stmt)
	sum := sha256.Sum256([]byte(pae))
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, sum[:])
	if err != nil {
		return nil, fmt.Errorf("sbom: sign: %w", err)
	}
	b := &protobundle.Bundle{
		MediaType: string(BundleMediaType),
		VerificationMaterial: &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_PublicKey{PublicKey: &protocommon.PublicKeyIdentifier{Hint: string(s.hint)}},
		},
		Content: &protobundle.Bundle_DsseEnvelope{DsseEnvelope: &protodsse.Envelope{
			Payload: stmt, PayloadType: payloadType, Signatures: []*protodsse.Signature{{Sig: sig}},
		}},
	}
	return protojson.Marshal(b)
}

// Image signs a and returns the OCI 1.1 referrer manifest that holds the
// bundle as its only layer, ready for remote.Write. A signature differs on
// every call, so does the digest.
func (s *Signer) Image(a Attestation) (v1.Image, error) {
	raw, err := s.Bundle(a)
	if err != nil {
		return nil, err
	}
	ann := map[string]string{
		annotationCreated:             a.Created.UTC().Format(time.RFC3339),
		AnnotationAttestation:         AttestationSBOM,
		AnnotationSigningKey:          s.fingerprint,
		annotationBundleContent:       "dsse-envelope",
		annotationBundlePredicateType: PredicateType(a.Format),
	}
	if a.Platform != "" {
		ann[AnnotationPlatform] = a.Platform
	}
	return referrerImage(BundleMediaType, raw, a.Subject, ann)
}

// Attested reports whether d, an entry of a target referrers index, is an
// SBOM attestation signed by the key with fingerprint. platform is "" for
// the attestation of a platform child and the platform for an index-level
// copy. The artifactType may be the empty config media type on registries
// that list the config media type instead.
func Attested(d v1.Descriptor, fingerprint, platform string) bool {
	return d.MediaType.IsImage() &&
		(d.ArtifactType == string(BundleMediaType) || d.ArtifactType == EmptyConfigMediaType) &&
		d.Annotations[AnnotationAttestation] == AttestationSBOM &&
		d.Annotations[AnnotationSigningKey] == fingerprint &&
		d.Annotations[AnnotationPlatform] == platform
}
