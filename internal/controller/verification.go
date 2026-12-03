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

package controller

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	mirrorv1alpha1 "github.com/r-gawronski/tagwarden/api/v1alpha1"
	"github.com/r-gawronski/tagwarden/internal/syncspec"
	"github.com/r-gawronski/tagwarden/internal/verify"
)

// Condition types and reasons of signature verification.
const (
	// ConditionTrustedRootReady reports on a target with keyless
	// verification whether its trusted root can be used.
	ConditionTrustedRootReady = mirrorv1alpha1.ConditionTrustedRootReady
	// ConditionSignatureVerified reports on a mirror with a matching
	// cosign policy whether the tags of its last run verified.
	ConditionSignatureVerified = mirrorv1alpha1.ConditionSignatureVerified

	ReasonInvalidVerificationPolicy = mirrorv1alpha1.ReasonInvalidVerificationPolicy
	ReasonVerificationUnsupported   = mirrorv1alpha1.ReasonVerificationUnsupported
	ReasonVerified                  = mirrorv1alpha1.ReasonVerified
	ReasonUnverified                = mirrorv1alpha1.ReasonUnverified
	// ReasonReportedUnverified is the SignatureVerified reason of tags
	// that failed under action Report and were copied.
	ReasonReportedUnverified = mirrorv1alpha1.ReasonReportedUnverified

	reasonSignatureUnverified = mirrorv1alpha1.EventReasonSignatureUnverified
	// maxSignatureEvents caps the Events of one run.
	maxSignatureEvents = 5
	// maxRootLifetime is the longest trusted root lifetime the controller
	// accepts without a warning on the condition.
	maxRootLifetime = 366 * 24 * time.Hour
)

// signatureFailures counts tags whose signature did not verify, as
// reported by sync Jobs.
var signatureFailures = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "tagwarden_signature_verification_failures_total",
	Help: "Tags whose cosign signature did not verify, as reported by sync Jobs, by target and reason (NoSignature, IdentityMismatch, InvalidSignature, NoTimestamp, TrustedRootExpired).",
}, []string{labelTarget, labelReason})

// trustedRootNotAfter is the notAfter of the trusted root of a target.
var trustedRootNotAfter = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "tagwarden_trusted_root_not_after_timestamp_seconds",
	Help: "Unix time at which the trusted root of a ClusterMirrorTarget stops being accepted (spec.trustedRoot.notAfter). Alert before it passes: keyless verification then fails.",
}, []string{labelTarget})

// verificationEntry returns the entry of sourceVerification that covers the
// source of m: the one for its registry (Docker Hub names folded) with the
// longest repositoryPrefix that matches whole path segments. Every entry
// takes part, whatever method it holds, so a longer entry without a method
// for the mirror's type is not skipped. Nil when none covers the source.
func verificationEntry(t *mirrorv1alpha1.ClusterMirrorTarget, m *mirrorv1alpha1.ArtifactMirror) *mirrorv1alpha1.SourceVerification {
	reg, repo := syncspec.CanonicalRegistry(string(m.Spec.Source.Registry)), m.Spec.Source.Repository
	var best *mirrorv1alpha1.SourceVerification
	for i := range t.Spec.SourceVerification {
		e := &t.Spec.SourceVerification[i]
		if syncspec.CanonicalRegistry(string(e.Registry)) != reg {
			continue
		}
		if p := e.RepositoryPrefix; p != "" && repo != p && !strings.HasPrefix(repo, p+"/") {
			continue
		}
		if best == nil || len(e.RepositoryPrefix) > len(best.RepositoryPrefix) {
			best = e
		}
	}
	return best
}

// helmProvenanceFor returns the provenance policy that covers the source of
// a HelmRepo mirror, nil for other types or when the covering entry has none
// (the mirror is then refused, see verificationUnsupported).
func helmProvenanceFor(t *mirrorv1alpha1.ClusterMirrorTarget, m *mirrorv1alpha1.ArtifactMirror) *mirrorv1alpha1.HelmProvenance {
	if m.Spec.Type != mirrorv1alpha1.ArtifactTypeHelmRepo {
		return nil
	}
	if e := verificationEntry(t, m); e != nil {
		return e.HelmProvenance
	}
	return nil
}

// cosignFor returns the cosign policy that covers the source of an Image or
// HelmOCI mirror, nil otherwise.
func cosignFor(t *mirrorv1alpha1.ClusterMirrorTarget, m *mirrorv1alpha1.ArtifactMirror) *mirrorv1alpha1.SourceVerification {
	if m.Spec.Type == mirrorv1alpha1.ArtifactTypeHelmRepo {
		return nil
	}
	if e := verificationEntry(t, m); e != nil && e.Cosign != nil {
		return e
	}
	return nil
}

// verificationUnsupported refuses a mirror whose covering entry has no
// method for its type: nothing would be verified, so it must not run.
func verificationUnsupported(t *mirrorv1alpha1.ClusterMirrorTarget, m *mirrorv1alpha1.ArtifactMirror) string {
	e := verificationEntry(t, m)
	switch {
	case e == nil:
		return ""
	case m.Spec.Type == mirrorv1alpha1.ArtifactTypeHelmRepo && e.HelmProvenance == nil:
		return fmt.Sprintf("sourceVerification for %s %s has no helmProvenance, the only method for type HelmRepo; add it or narrow repositoryPrefix",
			e.Registry, e.RepositoryPrefix)
	case m.Spec.Type != mirrorv1alpha1.ArtifactTypeHelmRepo && e.Cosign == nil:
		return fmt.Sprintf("sourceVerification for %s %s has no cosign policy, the only method for type %s; add it or narrow repositoryPrefix",
			e.Registry, e.RepositoryPrefix, cmpType(m))
	}
	return ""
}

func cmpType(m *mirrorv1alpha1.ArtifactMirror) mirrorv1alpha1.ArtifactType {
	if m.Spec.Type == "" {
		return mirrorv1alpha1.ArtifactTypeImage
	}
	return m.Spec.Type
}

// verificationSpec renders the cosign policy of the spec, nil when none
// covers the mirror. The trusted root is set only for keyless policies.
func verificationSpec(t *mirrorv1alpha1.ClusterMirrorTarget, m *mirrorv1alpha1.ArtifactMirror) *syncspec.Verification {
	e := cosignFor(t, m)
	if e == nil {
		return nil
	}
	v := &syncspec.Verification{Action: cmpAction(e.Action)}
	for _, id := range e.Cosign.Keyless {
		v.Keyless = append(v.Keyless, syncspec.VerifyIdentity{Issuer: id.Issuer, Subject: id.Subject, SubjectRegExp: id.SubjectRegExp})
	}
	for _, k := range e.Cosign.Keys {
		v.Keys = append(v.Keys, k.PublicKey)
	}
	if len(v.Keyless) > 0 && t.Spec.TrustedRoot != nil {
		v.TrustedRoot = &syncspec.TrustedRoot{NotAfter: t.Spec.TrustedRoot.NotAfter.UTC()}
	}
	return v
}

func cmpAction(a mirrorv1alpha1.VerificationAction) mirrorv1alpha1.VerificationAction {
	if a == "" {
		return mirrorv1alpha1.VerificationActionBlock
	}
	return a
}

// verificationPolicyProblem checks every cosign policy of the target the way
// the Job compiles it: keys parse and have an accepted type and size, each
// subjectRegExp compiles within the program cap.
func verificationPolicyProblem(t *mirrorv1alpha1.ClusterMirrorTarget) string {
	for _, e := range t.Spec.SourceVerification {
		if e.Cosign == nil {
			continue
		}
		var ids []verify.Identity
		var keys []string
		for _, id := range e.Cosign.Keyless {
			ids = append(ids, verify.Identity{Issuer: id.Issuer, Subject: id.Subject, SubjectRegExp: id.SubjectRegExp})
		}
		for _, k := range e.Cosign.Keys {
			keys = append(keys, k.PublicKey)
		}
		if err := verify.Validate(ids, keys); err != nil {
			return fmt.Sprintf("sourceVerification for %s %s: %s", e.Registry, e.RepositoryPrefix, strings.TrimPrefix(err.Error(), "verify: "))
		}
	}
	return ""
}

// usesKeyless reports whether any cosign policy of t has keyless identities.
func usesKeyless(t *mirrorv1alpha1.ClusterMirrorTarget) bool {
	for _, e := range t.Spec.SourceVerification {
		if e.Cosign != nil && len(e.Cosign.Keyless) > 0 {
			return true
		}
	}
	return false
}

// trustedRootCondition reports on the trusted root of a target with
// keyless verification: its Secret exists and parses, and notAfter is in
// the future. It returns nil without keyless policies. A root that
// does not load is a problem for the Ready condition as well, through
// verificationPolicyProblem and check; this one says why in detail.
func (r *ClusterMirrorTargetReconciler) trustedRootCondition(ctx context.Context, t *mirrorv1alpha1.ClusterMirrorTarget, now time.Time) (*metav1.Condition, string, error) {
	if !usesKeyless(t) {
		trustedRootNotAfter.DeleteLabelValues(t.Name)
		return nil, "", nil
	}
	c := &metav1.Condition{Type: ConditionTrustedRootReady, Status: metav1.ConditionFalse, ObservedGeneration: t.Generation}
	ref := t.Spec.TrustedRoot
	if ref == nil {
		c.Reason, c.Message = ReasonInvalidSpec, "keyless verification needs spec.trustedRoot"
		return c, ReasonInvalidSpec, nil
	}
	trustedRootNotAfter.WithLabelValues(t.Name).Set(float64(ref.NotAfter.Unix()))
	s, reason, msg, err := r.secret(ctx, ref.SecretRef.Name)
	switch {
	case err != nil:
		return nil, "", err
	case s == nil:
		c.Reason, c.Message = reason, msg
		return c, reason, nil
	}
	raw := s.Data[ref.SecretRef.Key]
	if _, err := verify.New(verify.Config{
		Keyless:     []verify.Identity{{Issuer: "https://issuer.example.com", Subject: "check"}},
		TrustedRoot: raw, NotAfter: ref.NotAfter.Time,
	}); err != nil {
		c.Reason = ReasonInvalidSecret
		c.Message = fmt.Sprintf("Secret %s key %s is not a Sigstore trusted root: %s", s.Name, ref.SecretRef.Key, strings.TrimPrefix(err.Error(), "verify: trusted root: "))
		return c, ReasonInvalidSecret, nil
	}
	switch {
	case !now.Before(ref.NotAfter.Time):
		c.Reason = ReasonExpired
		c.Message = fmt.Sprintf("trusted root expired at %s; keyless verification fails and key-based verification keeps working. Refresh the Secret and set spec.trustedRoot.notAfter", ref.NotAfter.UTC().Format(time.RFC3339))
	default:
		c.Status, c.Reason = metav1.ConditionTrue, ReasonReady
		c.Message = fmt.Sprintf("trusted root accepted until %s", ref.NotAfter.UTC().Format(time.RFC3339))
		if ref.NotAfter.After(now.Add(maxRootLifetime)) {
			c.Message += "; notAfter is more than a year ahead, check that it matches the validity of the root"
		}
	}
	return c, "", nil
}

// recordSignatures sets the SignatureVerified condition of a mirror from the
// report of a finished sync Job and records one Event per failing tag and
// digest, at most maxSignatureEvents per run. The report is untrusted: its
// reasons, tags and digests were checked by ParseReport (threat model T12).
// action is the mirror's current policy, not the one the report names.
func recordSignatures(m *mirrorv1alpha1.ArtifactMirror, rep syncspec.Report, action mirrorv1alpha1.VerificationAction, ev *pending) {
	v := rep.Verification
	// A run that checked no tag, for example after a registry error, says
	// nothing: keep the last verdict.
	if v == nil || action == "" || v.Verified+v.Unverified == 0 {
		return
	}
	cond := metav1.Condition{Type: ConditionSignatureVerified, ObservedGeneration: m.Generation}
	switch {
	case v.Unverified == 0:
		cond.Status, cond.Reason = metav1.ConditionTrue, ReasonVerified
		cond.Message = fmt.Sprintf("%s verified", fmt.Sprintf("%d %s", v.Verified, plural(v.Verified, "tag")))
	case action == mirrorv1alpha1.VerificationActionReport:
		cond.Status, cond.Reason = metav1.ConditionFalse, ReasonReportedUnverified
	default:
		cond.Status, cond.Reason = metav1.ConditionFalse, ReasonUnverified
	}
	if v.Unverified > 0 {
		var parts []string
		for i, t := range v.Tags {
			parts = append(parts, fmt.Sprintf("%s@%s (%s)", t.Tag, t.Digest, t.Reason))
			signatureFailures.WithLabelValues(m.Spec.TargetRef, string(t.Reason)).Inc()
			if i < maxSignatureEvents {
				ev.add(corev1.EventTypeWarning, reasonSignatureUnverified, "Sync",
					fmt.Sprintf("tag %s (%s): no valid signature, %s", t.Tag, t.Digest, t.Reason))
			}
		}
		verb := "not copied"
		if action == mirrorv1alpha1.VerificationActionReport {
			verb = "reported only, not blocked"
		}
		cond.Message = capCondition(fmt.Sprintf("%d %s unverified, %s: %s", v.Unverified, plural(v.Unverified, "tag"), verb, strings.Join(parts, ", ")))
		if more := v.Unverified - len(v.Tags); more > 0 {
			cond.Message = capCondition(cond.Message + fmt.Sprintf("; %d more, the sync Job log lists them", more))
		}
	}
	meta.SetStatusCondition(&m.Status.Conditions, cond)
}

// verificationAction returns the action of the spec's policy, empty without one.
func verificationAction(v *syncspec.Verification) mirrorv1alpha1.VerificationAction {
	if v == nil {
		return ""
	}
	return v.Action
}

// recordSignatureReport applies the verification fields of the report of a
// finished sync Job. Re-scans, an unparsable report and a mirror without a
// policy are skipped.
func recordSignatureReport(m *mirrorv1alpha1.ArtifactMirror, job *batchv1.Job, term *corev1.ContainerStateTerminated,
	action mirrorv1alpha1.VerificationAction, ev *pending) {
	if term == nil || action == "" || job.Annotations[AnnotationTrigger] == TriggerRescan {
		return
	}
	if rep, err := syncspec.ParseReport(term.Message); err == nil {
		recordSignatures(m, rep, action, ev)
	}
}
