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
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/partial"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"

	mirrorv1 "github.com/r-gawronski/tagwarden/api/v1"
	"github.com/r-gawronski/tagwarden/internal/tags"
	"github.com/r-gawronski/tagwarden/internal/verify"
)

type signer struct{ k *ecdsa.PrivateKey }

func newSigner(t *testing.T) signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signer{k}
}

func (s signer) pub(t *testing.T) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&s.k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func (s signer) policy(t *testing.T) *verify.Policy {
	t.Helper()
	p, err := verify.New(verify.Config{Keys: []string{s.pub(t)}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// signLegacy pushes the cosign .sig tag of d: one simplesigning layer, the
// signature in its annotation. The payload names claim, which is d for an
// honest signature.
func (s signer) signLegacy(t *testing.T, repo name.Repository, d, claim v1.Hash) {
	t.Helper()
	pl := []byte(`{"critical":{"identity":{"docker-reference":"example.internal/app"},"image":{"docker-manifest-digest":"` +
		claim.String() + `"},"type":"cosign container image signature"},"optional":null}`)
	sum := sha256.Sum256(pl)
	sig, err := ecdsa.SignASN1(rand.Reader, s.k, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	img, err := mutate.Append(empty.Image, mutate.Addendum{
		Layer:       static.NewLayer(pl, legacySignatureType),
		Annotations: map[string]string{"dev.cosignproject.cosign/signature": base64.StdEncoding.EncodeToString(sig)},
	})
	if err != nil {
		t.Fatal(err)
	}
	push(t, repo, fallbackTag(d)+".sig", img)
}

// signBundle pushes a sigstore bundle as a referrer whose subject is
// subject: a DSSE envelope with an in-toto statement about d, signed as
// "cosign sign" does. predicate is the statement's predicate type.
func (s signer) signBundle(t *testing.T, repo name.Repository, d v1.Hash, subject v1.Descriptor, predicate string) {
	t.Helper()
	stmt, err := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []map[string]any{{"digest": map[string]string{d.Algorithm: d.Hex}}},
		"predicateType": predicate,
		"predicate":     map[string]any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	const payloadType = "application/vnd.in-toto+json"
	pae := fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(stmt), stmt)
	sum := sha256.Sum256([]byte(pae))
	sig, err := ecdsa.SignASN1(rand.Reader, s.k, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{
		"mediaType":            "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{"publicKey": map[string]string{"hint": "k"}},
		"dsseEnvelope": map[string]any{
			"payload": base64.StdEncoding.EncodeToString(stmt), "payloadType": payloadType,
			"signatures": []map[string]string{{"sig": base64.StdEncoding.EncodeToString(sig)}},
		},
	})
	layer := static.NewLayer(b, "application/vnd.dev.sigstore.bundle.v0.3+json")
	img, err := mutate.Append(mutate.MediaType(mutate.ConfigMediaType(empty.Image, "application/vnd.dev.sigstore.bundle.v0.3+json"), types.OCIManifestSchema1),
		mutate.Addendum{Layer: layer})
	if err != nil {
		t.Fatal(err)
	}
	img = mutate.Subject(img, subject).(v1.Image)
	h := digestOf(t, img)
	if err := remote.Write(repo.Digest(h.String()), img); err != nil {
		t.Fatal(err)
	}
}

const signPredicate = "https://sigstore.dev/cosign/sign/v1"

func verifyReq(src, dst *testRegistry, p *verify.Policy, action mirrorv1.VerificationAction) Request {
	return Request{
		Source: src.repo, Target: dst.repo,
		Policy: tags.Policy{Tags: []string{v100}},
		Verify: &Verification{Policy: p, Action: action},
	}
}

func TestVerifySignedTagIsCopied(t *testing.T) {
	src, dst := newRegistry(t, regOpts{referrers: true}), newRegistry(t, regOpts{referrers: true})
	s := newSigner(t)
	d := push(t, src.repo, v100, image(t))
	s.signLegacy(t, src.repo, d, d)

	res, err := Run(context.Background(), verifyReq(src, dst, s.policy(t), mirrorv1.VerificationActionBlock))
	if err != nil {
		t.Fatalf("Run: %v (%+v)", err, res)
	}
	if len(res.Copied) != 1 || len(res.Unverified) != 0 {
		t.Fatalf("%+v", res)
	}
	if sig := res.Copied[0].Signature; !sig.Verified() || !strings.HasPrefix(sig.Signer, "key sha256:") {
		t.Fatalf("signature %+v", sig)
	}
	if got, _ := headDigest(t, dst.repo.Tag(v100)); got != d.String() {
		t.Fatalf("target digest %q", got)
	}
}

func TestVerifyBlockCopiesNothingOfFailingTags(t *testing.T) {
	good, other := newSigner(t), newSigner(t)
	for label, sign := range map[string]func(t *testing.T, repo name.Repository, d v1.Hash){
		"unsigned":    func(*testing.T, name.Repository, v1.Hash) {},
		"another key": func(t *testing.T, repo name.Repository, d v1.Hash) { other.signLegacy(t, repo, d, d) },
		"payload of another image": func(t *testing.T, repo name.Repository, d v1.Hash) {
			other := push(t, repo, "other", image(t))
			good.signLegacy(t, repo, d, other)
		},
	} {
		t.Run(label, func(t *testing.T) {
			src, dst := newRegistry(t, regOpts{referrers: true}), newRegistry(t, regOpts{referrers: true})
			d := push(t, src.repo, v100, image(t))
			sign(t, src.repo, d)
			res, err := Run(context.Background(), verifyReq(src, dst, good.policy(t), mirrorv1.VerificationActionBlock))
			if ue := (*UnverifiedError)(nil); !errors.As(err, &ue) || len(ue.Tags) != 1 {
				t.Fatalf("Run: %v, want an UnverifiedError for one tag", err)
			}
			if len(res.Unverified) != 1 || len(res.Copied)+len(res.Skipped)+len(res.Failed) != 0 {
				t.Fatalf("%+v", res)
			}
			if r := res.Unverified[0].Signature.Reason; r == "" {
				t.Fatal("no reason")
			}
			if n := dst.writes.Load(); n != 0 {
				t.Fatalf("%d writes to the target", n)
			}
			if len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "signature not verified") {
				t.Fatalf("errors %v", res.Errors)
			}
		})
	}
}

func TestVerifyReasons(t *testing.T) {
	src, dst := newRegistry(t, regOpts{referrers: true}), newRegistry(t, regOpts{referrers: true})
	push(t, src.repo, v100, image(t))
	res, _ := Run(context.Background(), verifyReq(src, dst, newSigner(t).policy(t), mirrorv1.VerificationActionBlock))
	if got := res.Unverified[0].Signature.Reason; got != verify.NoSignature {
		t.Fatalf("unsigned: %q", got)
	}
}

func TestVerifyReportCopiesAndReports(t *testing.T) {
	src, dst := newRegistry(t, regOpts{referrers: true}), newRegistry(t, regOpts{referrers: true})
	d := push(t, src.repo, v100, image(t))
	res, err := Run(context.Background(), verifyReq(src, dst, newSigner(t).policy(t), mirrorv1.VerificationActionReport))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Copied) != 1 || len(res.Unverified) != 1 || res.Unverified[0].Signature.Reason != verify.NoSignature {
		t.Fatalf("%+v", res)
	}
	if len(res.Errors) != 0 {
		t.Fatalf("report mode must not list errors: %v", res.Errors)
	}
	if got, _ := headDigest(t, dst.repo.Tag(v100)); got != d.String() {
		t.Fatalf("target digest %q", got)
	}
}

func TestVerifyPresentTagIsCheckedAndNeverUntagged(t *testing.T) {
	src, dst := newRegistry(t, regOpts{referrers: true}), newRegistry(t, regOpts{referrers: true})
	d := push(t, src.repo, v100, image(t))
	req := verifyReq(src, dst, newSigner(t).policy(t), mirrorv1.VerificationActionBlock)
	plain := req
	plain.Verify = nil
	if _, err := Run(context.Background(), plain); err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), req)
	if !errors.As(err, new(*UnverifiedError)) {
		t.Fatalf("err %v, want an UnverifiedError", err)
	}
	if len(res.Unverified) != 1 || len(res.Skipped) != 0 {
		t.Fatalf("%+v", res)
	}
	if got, _ := headDigest(t, dst.repo.Tag(v100)); got != d.String() {
		t.Fatal("a present tag must stay on the target")
	}
}

func TestVerifyMutatedTagIsVerifiedBeforeItMoves(t *testing.T) {
	src, dst := newRegistry(t, regOpts{referrers: true}), newRegistry(t, regOpts{referrers: true})
	s := newSigner(t)
	old := push(t, src.repo, v100, image(t))
	s.signLegacy(t, src.repo, old, old)
	req := verifyReq(src, dst, s.policy(t), mirrorv1.VerificationActionBlock)
	req.OnTagMutation = mirrorv1.OnTagMutationOverwrite
	if _, err := Run(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	moved := push(t, src.repo, v100, image(t))
	res, err := Run(context.Background(), req)
	if !errors.As(err, new(*UnverifiedError)) {
		t.Fatalf("err %v, want an UnverifiedError", err)
	}
	if len(res.Unverified) != 1 || len(res.Mutated) != 0 {
		t.Fatalf("%+v", res)
	}
	if got, _ := headDigest(t, dst.repo.Tag(v100)); got != old.String() {
		t.Fatalf("tag moved to an unsigned digest: %s", got)
	}
	s.signLegacy(t, src.repo, moved, moved)
	if res, err = Run(context.Background(), req); err != nil || len(res.Mutated) != 1 {
		t.Fatalf("signed move: %v %+v", err, res)
	}
}

func TestVerifyIndexDigestAndBundleReferrer(t *testing.T) {
	for _, api := range []bool{true, false} {
		t.Run(fmt.Sprintf("referrers API %v", api), func(t *testing.T) { verifyIndexAndBundle(t, api) })
	}
}

func verifyIndexAndBundle(t *testing.T, api bool) {
	src, dst := newRegistry(t, regOpts{referrers: api}), newRegistry(t, regOpts{referrers: true})
	s := newSigner(t)
	idx := index(t, "linux/amd64", "linux/arm64")
	d := push(t, src.repo, v100, idx)
	desc := must(partial.Descriptor(idx))
	s.signBundle(t, src.repo, d, *desc, signPredicate)
	res, err := Run(context.Background(), verifyReq(src, dst, s.policy(t), mirrorv1.VerificationActionBlock))
	if err != nil || len(res.Copied) != 1 || !res.Copied[0].Signature.Verified() {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestVerifyIgnoresBundleOfAnotherSubject(t *testing.T) {
	src, dst := newRegistry(t, regOpts{referrers: true}), newRegistry(t, regOpts{referrers: true})
	s := newSigner(t)
	d := push(t, src.repo, v100, image(t))
	otherImg := image(t)
	od := push(t, src.repo, "other", otherImg)
	od2 := must(partial.Descriptor(otherImg))
	// A valid bundle for the other image whose subject is that image.
	s.signBundle(t, src.repo, od, *od2, signPredicate)
	// A bundle whose signature covers the other digest but whose subject
	// claims this one: the signed digest decides.
	desc := must(partial.Descriptor(must(remote.Image(src.repo.Tag(v100)))))
	s.signBundle(t, src.repo, od, *desc, signPredicate)
	res, err := Run(context.Background(), verifyReq(src, dst, s.policy(t), mirrorv1.VerificationActionBlock))
	if !errors.As(err, new(*UnverifiedError)) || len(res.Unverified) != 1 {
		t.Fatalf("%v %+v (digest %s)", err, res, d)
	}
}

// An attestation of a listed key is not a signature: it has the same
// bundle layout and the same subject digest.
func TestVerifyAttestationIsNotASignature(t *testing.T) {
	src, dst := newRegistry(t, regOpts{referrers: true}), newRegistry(t, regOpts{referrers: true})
	s := newSigner(t)
	img := image(t)
	d := push(t, src.repo, v100, img)
	s.signBundle(t, src.repo, d, *must(partial.Descriptor(img)), "https://slsa.dev/provenance/v1")
	res, err := Run(context.Background(), verifyReq(src, dst, s.policy(t), mirrorv1.VerificationActionBlock))
	if !errors.As(err, new(*UnverifiedError)) || len(res.Unverified) != 1 || len(res.Copied) != 0 {
		t.Fatalf("%v %+v", err, res)
	}
}

// A run that held a tag back for its signature must not prune.
func TestVerifyBlockedTagStopsPrune(t *testing.T) {
	_, dst, req, owned := pruneFixture(t, regOpts{})
	req.Verify = &Verification{Policy: newSigner(t).policy(t), Action: mirrorv1.VerificationActionBlock}
	req.DeleteTag = func(context.Context, string, string) error {
		t.Error("a tag was deleted by a run with unverified tags")
		return nil
	}
	res, err := Run(context.Background(), req)
	if !errors.As(err, new(*UnverifiedError)) || len(res.Pruned) != 0 {
		t.Fatalf("%v %+v", err, res)
	}
	if got, _ := headDigest(t, dst.repo.Tag(owned.Tag)); got != owned.Digest {
		t.Fatalf("the prunable tag %s is %q now", owned.Tag, got)
	}
}
