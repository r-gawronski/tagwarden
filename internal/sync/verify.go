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
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"context"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	mirrorv1 "github.com/r-gawronski/tagwarden/api/v1"
	"github.com/r-gawronski/tagwarden/internal/verify"
)

const (
	legacySignatureType = "application/vnd.dev.cosign.simplesigning.v1+json"
	bundleTypePrefix    = "application/vnd.dev.sigstore.bundle"
)

// Verification makes the run check a cosign signature on the digest of
// every selected tag before anything of the tag is copied.
type Verification struct {
	Policy *verify.Policy
	// Action is what a tag that fails does: Block (the default) copies
	// nothing of it, Report copies it and reports it.
	Action mirrorv1.VerificationAction
	// Now is the clock for the trusted root expiry. Nil means time.Now.
	Now func() time.Time
}

// Signature is the verification outcome of one tag.
type Signature struct {
	// Reason is empty for a verified tag.
	Reason verify.Reason
	// Signer is who vouched for a verified tag: issuer and subject, or a
	// key fingerprint.
	Signer string
}

// Verified reports whether a signature on the digest verified.
func (g *Signature) Verified() bool { return g != nil && g.Reason == "" }

// UnverifiedError means tags were not copied because no signature verified
// under action Block. The run fails, so the Job retries: a publisher may
// sign a few minutes after it pushes.
type UnverifiedError struct{ Tags []string }

func (e *UnverifiedError) Error() string {
	return fmt.Sprintf("sync: %d tags failed signature verification", len(e.Tags))
}

func artifactTags(as []Artifact) []string {
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, a.Tag)
	}
	return out
}

// unverifiedBlocked reports whether a tag was held back for its signature.
func (s *syncer) unverifiedBlocked(res *Result) bool {
	return s.req.Verify != nil && s.req.Verify.block() && len(res.Unverified) > 0
}

func (v *Verification) block() bool { return v.Action != mirrorv1.VerificationActionReport }

// verifyDigest looks for signatures of the source digest d and verifies
// them. A registry error is returned and fails the tag: no answer is never
// a pass.
func (s *syncer) verifyDigest(ctx context.Context, d v1.Hash) (*Signature, error) {
	cands, err := s.signatureCandidates(ctx, d)
	if err != nil {
		return nil, err
	}
	now := time.Now
	if s.req.Verify.Now != nil {
		now = s.req.Verify.Now
	}
	r := s.req.Verify.Policy.Verify(d, cands, now())
	return &Signature{Reason: r.Reason, Signer: r.Signer}, nil
}

// signatureCandidates lists the sigstore bundles that are referrers of d
// and the layers of the cosign .sig tag, at most verify.MaxCandidates. A
// candidate whose layer is too big is kept as an unverifiable one so that
// it counts against the cap and the reason; it never verifies.
func (s *syncer) signatureCandidates(ctx context.Context, d v1.Hash) ([]verify.Candidate, error) {
	var out []verify.Candidate
	opts := append(append([]remote.Option{}, s.req.SourceOpts...), remote.Reuse(s.src), remote.WithContext(ctx))
	idx, err := remote.Referrers(s.req.Source.Digest(d.String()), opts...)
	if err != nil {
		return nil, fmt.Errorf("list referrers: %w", err)
	}
	im, err := idx.IndexManifest()
	if err != nil {
		return nil, fmt.Errorf("list referrers: %w", err)
	}
	for _, m := range im.Manifests {
		if len(out) >= verify.MaxCandidates {
			return out, nil
		}
		// Fallback-tag pollution may have no artifactType.
		if !strings.HasPrefix(m.ArtifactType, bundleTypePrefix) {
			continue
		}
		desc, err := s.src.Get(ctx, s.req.Source.Digest(m.Digest.String()))
		if err != nil {
			return nil, fmt.Errorf("fetch signature referrer: %w", err)
		}
		var mf struct{ Subject *v1.Descriptor }
		if json.Unmarshal(desc.Manifest, &mf) != nil || mf.Subject == nil || mf.Subject.Digest != d {
			continue
		}
		layers, err := readLayers(desc, bundleTypePrefix)
		if err != nil {
			return nil, err
		}
		for _, l := range layers {
			out = append(out, verify.Candidate{Bundle: l.data})
		}
	}
	tag := d.Algorithm + "-" + d.Hex + ".sig"
	src, err := resolve(ctx, s.src, s.req.Source.Tag(tag))
	if notFound(err) {
		return capped(out), nil
	}
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", tag, err)
	}
	desc, err := s.src.Get(ctx, s.req.Source.Digest(src.Digest.String()))
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", tag, err)
	}
	layers, err := readLayers(desc, legacySignatureType)
	if err != nil {
		return nil, err
	}
	for _, l := range layers {
		out = append(out, verify.Candidate{Payload: l.data, Annotations: l.annotations})
	}
	return capped(out), nil
}

func capped(c []verify.Candidate) []verify.Candidate {
	return c[:min(len(c), verify.MaxCandidates)]
}

type sigLayer struct {
	data        []byte
	annotations map[string]string
}

// readLayers reads the layers of media type mt of an image manifest, each
// at most verify.MaxLayerSize bytes. A bigger layer yields an empty one,
// which fails verification without being read.
func readLayers(desc *remote.Descriptor, mt string) ([]sigLayer, error) {
	img, err := desc.Image()
	if err != nil {
		return nil, fmt.Errorf("read signature manifest: %w", err)
	}
	m, err := img.Manifest()
	if err != nil {
		return nil, fmt.Errorf("read signature manifest: %w", err)
	}
	var out []sigLayer
	for _, ld := range m.Layers {
		if !strings.HasPrefix(string(ld.MediaType), mt) {
			continue
		}
		if len(out) >= verify.MaxCandidates {
			break
		}
		l := sigLayer{annotations: ld.Annotations}
		if ld.Size <= verify.MaxLayerSize {
			layer, err := img.LayerByDigest(ld.Digest)
			if err != nil {
				return nil, fmt.Errorf("read signature layer: %w", err)
			}
			rc, err := layer.Compressed()
			if err != nil {
				return nil, fmt.Errorf("read signature layer: %w", err)
			}
			l.data, err = io.ReadAll(io.LimitReader(rc, verify.MaxLayerSize+1))
			_ = rc.Close()
			if err != nil {
				return nil, fmt.Errorf("read signature layer: %w", err)
			}
		}
		out = append(out, l)
	}
	return out, nil
}
