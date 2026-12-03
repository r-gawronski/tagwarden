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
	"bytes"
	"context"
	"fmt"
	"slices"

	v1 "github.com/google/go-containerregistry/pkg/v1"

	mirrorv1 "github.com/r-gawronski/tagwarden/api/v1"
	"github.com/r-gawronski/tagwarden/internal/helmrepo"
	"github.com/r-gawronski/tagwarden/internal/tags"
)

// explain selects from a tag listing. A classic Helm repository lists chart
// versions, whose OCI tags replace + with _; selection runs on the versions,
// so a version with build metadata is still semver, and the result is
// mapped back to tags.
func (s *syncer) explain(list []string, p tags.Policy) ([]string, tags.Stats, error) {
	if s.req.Helm == nil {
		return tags.Explain(list, p)
	}
	versions := make([]string, len(list))
	for i, t := range list {
		versions[i] = helmrepo.VersionOf(t)
	}
	p.Tags = slices.Clone(p.Tags)
	for i, t := range p.Tags {
		p.Tags[i] = helmrepo.VersionOf(t)
	}
	out, st, err := tags.Explain(versions, p)
	for i, v := range out {
		out[i] = helmrepo.TagOf(v)
	}
	for i, v := range st.Missing {
		st.Missing[i] = helmrepo.TagOf(v)
	}
	return out, st, err
}

// selectHelm lists the versions of the chart in the index, once, and
// selects among them.
func (s *syncer) selectHelm(ctx context.Context) ([]string, tags.Stats, error) {
	vs, err := s.req.Helm.Versions(ctx, s.req.MaxTags)
	if err != nil {
		return nil, tags.Stats{}, fmt.Errorf("sync: list chart versions: %w", err)
	}
	s.versions = make(map[string]helmrepo.Version, len(vs))
	s.listed = make([]string, 0, len(vs))
	for _, v := range vs {
		s.versions[v.Tag] = v
		s.listed = append(s.listed, v.Tag)
	}
	return s.explain(s.listed, s.req.Policy)
}

// helmTag syncs one chart version. The index digest of the .tgz decides
// whether the target is up to date, without a download; otherwise the chart
// is fetched, checked, built as an OCI chart and pushed, and the tag moves
// last.
func (s *syncer) helmTag(ctx context.Context, tag string, res *Result) error {
	v := s.versions[tag]
	if v.Err != nil {
		return v.Err
	}
	a := Artifact{Tag: tag, ChartDigest: v.Digest}
	overwrite := false
	dst, err := resolve(ctx, s.dst, s.req.Target.Tag(tag))
	switch {
	case notFound(err):
	case err != nil:
		return fmt.Errorf("check target tag: %w", err)
	default:
		same, err := s.holdsChart(ctx, tag, v.Digest)
		if err != nil {
			return err
		}
		a.Digest = dst.Digest.String()
		switch {
		case same || s.req.OnTagMutation == mirrorv1.OnTagMutationIgnore:
			res.Skipped = append(res.Skipped, a)
			return nil
		case s.req.OnTagMutation == mirrorv1.OnTagMutationOverwrite:
			overwrite = true
		default:
			res.Mutated = append(res.Mutated, a)
			return fmt.Errorf("%w: target %s holds another chart than the index digest %s", ErrTagMutated, dst.Digest, v.Digest)
		}
	}
	c, err := s.req.Helm.Fetch(ctx, v)
	if err != nil {
		return err
	}
	oci, err := helmrepo.BuildOCI(c)
	if err != nil {
		return err
	}
	a.Digest, a.Provenance = oci.Digest.String(), c.Provenance
	for _, b := range oci.Blobs {
		if err := s.pusher.Upload(ctx, s.req.Target, b); err != nil {
			return fmt.Errorf("upload chart blob: %w", err)
		}
	}
	ref := s.req.Target.Digest(a.Digest)
	if err := s.pusher.Put(ctx, ref, oci); err != nil {
		return fmt.Errorf("copy %s: %w", a.Digest, err)
	}
	if _, err := resolve(ctx, s.dst, ref); err != nil {
		return fmt.Errorf("verify %s: %w", a.Digest, err)
	}
	if err := s.pusher.Put(ctx, s.req.Target.Tag(tag), oci); err != nil {
		return fmt.Errorf("tag target: %w", err)
	}
	if overwrite {
		res.Mutated = append(res.Mutated, a)
	}
	res.Copied = append(res.Copied, a)
	return nil
}

// holdsChart reports whether the target tag is a Helm chart manifest whose
// chart layer has the index digest. It compares the chart bytes, not the
// manifest digest, so a change in how the manifest is built never looks
// like a mutation.
func (s *syncer) holdsChart(ctx context.Context, tag, digest string) (bool, error) {
	desc, err := s.dst.Get(ctx, s.req.Target.Tag(tag))
	if err != nil {
		return false, fmt.Errorf("check target tag: %w", err)
	}
	if desc.MediaType.IsIndex() {
		return false, nil
	}
	m, err := v1.ParseManifest(bytes.NewReader(desc.Manifest))
	if err != nil {
		return false, nil //nolint:nilerr // not a manifest we can read: another content
	}
	if m.Config.MediaType != helmrepo.ConfigMediaType {
		return false, nil
	}
	for _, l := range m.Layers {
		if l.MediaType == helmrepo.ChartMediaType && l.Digest.String() == "sha256:"+digest {
			return true, nil
		}
	}
	return false, nil
}
