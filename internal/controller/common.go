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
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	mirrorv1alpha1 "github.com/r-gawronski/tagwarden/api/v1alpha1"
)

// conflictRequeue is the retry delay after a status update loses an
// optimistic-concurrency race, usually to the reconciler's own previous write
// that the cache has not caught up with.
const conflictRequeue = time.Second

// statusUpdateFailed turns a status-update conflict into a quiet requeue, so
// cache lag does not show up as a Reconciler error. Other errors pass through.
func statusUpdateFailed(ctx context.Context, err error) (ctrl.Result, error) {
	if apierrors.IsConflict(err) {
		log.FromContext(ctx).V(1).Info("Status update conflict, requeueing", "error", err.Error())
		return ctrl.Result{RequeueAfter: conflictRequeue}, nil
	}
	return ctrl.Result{}, err
}

// Condition types.
const (
	// ConditionReady reports whether the resource is usable.
	ConditionReady = mirrorv1alpha1.ConditionReady
	// ConditionSynced reports the result of the last finished sync.
	ConditionSynced = mirrorv1alpha1.ConditionSynced
	// ConditionRescanned reports the result of the last finished re-scan.
	ConditionRescanned = mirrorv1alpha1.ConditionRescanned
	// ConditionVulnerabilitiesFound is True on a generated mirror when a
	// selected tag has findings.
	ConditionVulnerabilitiesFound = mirrorv1alpha1.ConditionVulnerabilitiesFound
	// ConditionVulnerabilityGate is False on a generated mirror when tags
	// could not be judged.
	ConditionVulnerabilityGate = mirrorv1alpha1.ConditionVulnerabilityGate
	// ConditionScannerReady reports on a gated target whether the Trivy
	// server is reachable and runs the client's major.minor version.
	ConditionScannerReady = mirrorv1alpha1.ConditionScannerReady
	// ConditionVulnerabilityDBReady reports on a gated target whether the
	// server DB is younger than maxDBAge.
	ConditionVulnerabilityDBReady = mirrorv1alpha1.ConditionVulnerabilityDBReady
	// ConditionSyncQueued is True on a mirror while one of its sync Jobs
	// waits for a free slot under a concurrency cap.
	ConditionSyncQueued = mirrorv1alpha1.ConditionSyncQueued
	// ConditionActive reports whether a VulnerabilityException applies.
	ConditionActive = mirrorv1alpha1.ConditionActive
)

// Condition reasons.
const (
	ReasonReady                        = mirrorv1alpha1.ReasonReady
	ReasonSecretNotFound               = mirrorv1alpha1.ReasonSecretNotFound
	ReasonInvalidSecret                = mirrorv1alpha1.ReasonInvalidSecret
	ReasonTargetNotReady               = mirrorv1alpha1.ReasonTargetNotReady
	ReasonProjectNotAllowed            = mirrorv1alpha1.ReasonProjectNotAllowed
	ReasonSourceNotAllowed             = mirrorv1alpha1.ReasonSourceNotAllowed
	ReasonInvalidSpec                  = mirrorv1alpha1.ReasonInvalidSpec
	ReasonTargetConflict               = mirrorv1alpha1.ReasonTargetConflict
	ReasonSynced                       = mirrorv1alpha1.ReasonSynced
	ReasonRescanned                    = mirrorv1alpha1.ReasonRescanned
	ReasonRescanFailed                 = mirrorv1alpha1.ReasonRescanFailed
	ReasonTruncated                    = mirrorv1alpha1.ReasonTruncated
	ReasonNoTagsSelected               = mirrorv1alpha1.ReasonNoTagsSelected
	ReasonTagNotFound                  = mirrorv1alpha1.ReasonTagNotFound
	ReasonSyncFailed                   = mirrorv1alpha1.ReasonSyncFailed
	ReasonConfigRejected               = mirrorv1alpha1.ReasonConfigRejected
	ReasonCrashed                      = mirrorv1alpha1.ReasonCrashed
	ReasonOwnershipConflict            = mirrorv1alpha1.ReasonOwnershipConflict
	ReasonRepositoryOverrideNotAllowed = mirrorv1alpha1.ReasonRepositoryOverrideNotAllowed
	ReasonAmbiguousAllowedSources      = mirrorv1alpha1.ReasonAmbiguousAllowedSources
	ReasonScheduleTooFrequent          = mirrorv1alpha1.ReasonScheduleTooFrequent
	ReasonLimitExceeded                = mirrorv1alpha1.ReasonLimitExceeded
	ReasonProjectReservedForAutoMirror = mirrorv1alpha1.ReasonProjectReservedForAutoMirror
	ReasonTagMutationPolicyNotAllowed  = mirrorv1alpha1.ReasonTagMutationPolicyNotAllowed
	// ReasonConcurrencyLimit is the reason of the SyncQueued condition;
	// ReasonSyncQueued is the Event reason.
	ReasonConcurrencyLimit = mirrorv1alpha1.ReasonConcurrencyLimit
	ReasonSyncQueued       = mirrorv1alpha1.ReasonSyncQueued

	// Vulnerability gate.
	ReasonReported           = mirrorv1alpha1.ReasonReported
	ReasonBlocked            = mirrorv1alpha1.ReasonBlocked
	ReasonClear              = mirrorv1alpha1.ReasonClear
	ReasonDBStale            = mirrorv1alpha1.ReasonDBStale
	ReasonScannerUnavailable = mirrorv1alpha1.ReasonScannerUnavailable
	// ReasonNotConfigured: the gate is enabled but has no scanner URL, or
	// no client image and version.
	ReasonNotConfigured   = mirrorv1alpha1.ReasonNotConfigured
	ReasonVersionMismatch = mirrorv1alpha1.ReasonVersionMismatch
	ReasonScanFailed      = mirrorv1alpha1.ReasonScanFailed

	// VulnerabilityException.
	ReasonActive         = mirrorv1alpha1.ReasonActive
	ReasonExpired        = mirrorv1alpha1.ReasonExpired
	ReasonTooLong        = mirrorv1alpha1.ReasonTooLong
	ReasonTargetNotFound = mirrorv1alpha1.ReasonTargetNotFound
)

// CacheOptions limits the cache for the operator namespace types to that
// namespace, so the controller never lists them cluster-wide (threat model
// T14, T15).
func CacheOptions(namespace string) cache.Options {
	only := cache.ByObject{Namespaces: map[string]cache.Config{namespace: {}}}
	return cache.Options{ByObject: map[client.Object]cache.ByObject{
		&batchv1.CronJob{}:  only,
		&batchv1.Job{}:      only,
		&corev1.Pod{}:       only,
		&corev1.ConfigMap{}: only,
		&corev1.Secret{}:    only,
	}}
}
