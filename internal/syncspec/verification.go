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

package syncspec

import (
	"errors"
	"fmt"
	"time"

	mirrorv1 "github.com/r-gawronski/tagwarden/api/v1"
	"github.com/r-gawronski/tagwarden/internal/verify"
)

// TrustedRootFile is the Sigstore trusted_root.json of a Job with keyless
// identities, mounted from the Secret of spec.trustedRoot.
const TrustedRootFile = "/var/run/tagwarden/trusted-root/trusted_root.json"

// Caps on one verification policy, as in the CRD.
const (
	MaxVerifyIdentities = 10
	MaxVerifyKeys       = 10
	MaxSubjectRegExp    = 512
)

// Verification is the cosign policy of the source, resolved by the
// controller from the ClusterMirrorTarget. Without it the Job verifies no
// signature.
type Verification struct {
	// Action is Block or Report.
	Action  mirrorv1.VerificationAction `json:"action"`
	Keyless []VerifyIdentity            `json:"keyless,omitempty"`
	// Keys are PEM public keys. They are public, so they travel in the spec.
	Keys []string `json:"keys,omitempty"`
	// TrustedRoot is set when the root is mounted at TrustedRootFile; it
	// is required with Keyless.
	TrustedRoot *TrustedRoot `json:"trustedRoot,omitempty"`
}

// VerifyIdentity is one accepted certificate identity: an issuer and one
// of subject or subjectRegExp.
type VerifyIdentity struct {
	Issuer        string `json:"issuer"`
	Subject       string `json:"subject,omitempty"`
	SubjectRegExp string `json:"subjectRegExp,omitempty"`
}

// TrustedRoot says until when the mounted trusted root is accepted.
type TrustedRoot struct {
	NotAfter time.Time `json:"notAfter"`
}

func (v *Verification) validate() error {
	switch v.Action {
	case mirrorv1.VerificationActionBlock, mirrorv1.VerificationActionReport:
	default:
		return fmt.Errorf("action: unknown value %q", v.Action)
	}
	if len(v.Keyless)+len(v.Keys) == 0 {
		return errors.New("set keyless or keys")
	}
	if len(v.Keyless) > MaxVerifyIdentities || len(v.Keys) > MaxVerifyKeys {
		return fmt.Errorf("more than %d identities or %d keys", MaxVerifyIdentities, MaxVerifyKeys)
	}
	for _, id := range v.Keyless {
		if id.Issuer == "" || (id.Subject == "") == (id.SubjectRegExp == "") {
			return errors.New("an identity needs an issuer and exactly one of subject or subjectRegExp")
		}
		if len(id.SubjectRegExp) > MaxSubjectRegExp {
			return fmt.Errorf("subjectRegExp is longer than %d bytes", MaxSubjectRegExp)
		}
	}
	if len(v.Keyless) > 0 && (v.TrustedRoot == nil || v.TrustedRoot.NotAfter.IsZero()) {
		return errors.New("keyless identities need trustedRoot with notAfter")
	}
	return nil
}

// MaxUnverifiedTags caps VerifyReport.Tags.
const MaxUnverifiedTags = 10

// VerifyReport is the signature outcome of a run with a cosign policy.
// Verified and Unverified count the selected tags; Tags lists the first
// MaxUnverifiedTags unverified ones, newest first, and is cut before the
// synced tags when the report does not fit.
type VerifyReport struct {
	Action     mirrorv1.VerificationAction `json:"action"`
	Verified   int                         `json:"verified"`
	Unverified int                         `json:"unverified"`
	Tags       []UnverifiedTag             `json:"tags,omitempty"`
}

// UnverifiedTag is a tag whose signature did not verify and why.
type UnverifiedTag struct {
	Tag    string        `json:"tag"`
	Digest string        `json:"digest"`
	Reason verify.Reason `json:"reason"`
}

// validateVerification checks the untrusted verification fields of a
// report (threat model T12): version 2 only, known action and reasons,
// valid tags and digests, counts within bounds.
func validateVerification(r Report) error {
	v := r.Verification
	if v == nil {
		return nil
	}
	switch {
	case r.V != ReportVersionGate:
		return errors.New("report: verification fields in version 1")
	case v.Action != mirrorv1.VerificationActionBlock && v.Action != mirrorv1.VerificationActionReport:
		return errors.New("report: invalid verification action")
	case min(v.Verified, v.Unverified) < 0, len(v.Tags) > MaxUnverifiedTags, len(v.Tags) > v.Unverified:
		return errors.New("report: invalid verification counts")
	}
	for _, t := range v.Tags {
		if !tagPattern.MatchString(t.Tag) || !digestPattern.MatchString(t.Digest) || !t.Reason.Valid() {
			return errors.New("report: invalid unverified entry")
		}
	}
	return nil
}
