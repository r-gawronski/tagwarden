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
	"fmt"
	"os"

	"github.com/r-gawronski/tagwarden/internal/sync"
	"github.com/r-gawronski/tagwarden/internal/syncspec"
	"github.com/r-gawronski/tagwarden/internal/verify"
)

// newVerification compiles the cosign policy of the spec. The trusted root
// is read from the mounted file; a missing file, a bad key or an expression
// RE2 rejects is a config error, so the run fails closed.
func newVerification(v *syncspec.Verification, p options) (*sync.Verification, error) {
	c := verify.Config{Keys: v.Keys}
	for _, id := range v.Keyless {
		c.Keyless = append(c.Keyless, verify.Identity{Issuer: id.Issuer, Subject: id.Subject, SubjectRegExp: id.SubjectRegExp})
	}
	if v.TrustedRoot != nil {
		raw, err := os.ReadFile(p.trustedRoot) //nolint:gosec // fixed in-pod path
		if err != nil {
			return nil, fmt.Errorf("verification: trusted root: %w", err)
		}
		c.TrustedRoot, c.NotAfter = raw, v.TrustedRoot.NotAfter
	}
	pol, err := verify.New(c)
	if err != nil {
		return nil, err
	}
	return &sync.Verification{Policy: pol, Action: v.Action}, nil
}

// auditSignature is who vouched for a digest, or why nobody did (T20).
type auditSignature struct {
	// Result is verified, unverified or reported: a failed tag that was
	// copied anyway under action Report.
	Result string `json:"result"`
	Reason string `json:"reason,omitempty"`
	Signer string `json:"signer,omitempty"`
}

func newAuditSignature(v *syncspec.Verification, g *sync.Signature, copied bool) *auditSignature {
	if v == nil || g == nil {
		return nil
	}
	switch {
	case g.Verified():
		return &auditSignature{Result: "verified", Signer: g.Signer}
	case copied:
		return &auditSignature{Result: "reported", Reason: string(g.Reason)}
	}
	return &auditSignature{Result: "unverified", Reason: string(g.Reason)}
}

// verifySummary adds the version 2 verification fields to r.
func verifySummary(r *report, v *syncspec.Verification, res sync.Result) {
	r.V = syncspec.ReportVersionGate
	vr := &syncspec.VerifyReport{Action: v.Action, Unverified: len(res.Unverified)}
	for _, as := range [][]sync.Artifact{res.Copied, res.Skipped} {
		for _, a := range as {
			if a.Signature.Verified() {
				vr.Verified++
			}
		}
	}
	failed := map[string]sync.Artifact{}
	for _, a := range res.Unverified {
		failed[a.Tag] = a
	}
	for _, tag := range res.Selected {
		if a, ok := failed[tag]; ok && len(vr.Tags) < syncspec.MaxUnverifiedTags {
			vr.Tags = append(vr.Tags, syncspec.UnverifiedTag{Tag: tag, Digest: a.Digest, Reason: a.Signature.Reason})
		}
	}
	r.Verification = vr
}
