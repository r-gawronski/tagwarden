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

	mirrorv1 "github.com/r-gawronski/tagwarden/api/v1"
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
	ConditionReady = mirrorv1.ConditionReady
	// ConditionSynced reports the result of the last finished sync.
	ConditionSynced = mirrorv1.ConditionSynced
	// ConditionRescanned reports the result of the last finished re-scan.
	ConditionRescanned = mirrorv1.ConditionRescanned
	// ConditionVulnerabilitiesFound is True on a generated mirror when a
	// selected tag has findings.
	ConditionVulnerabilitiesFound = mirrorv1.ConditionVulnerabilitiesFound
	// ConditionVulnerabilityGate is False on a generated mirror when tags
	// could not be judged.
	ConditionVulnerabilityGate = mirrorv1.ConditionVulnerabilityGate
	// ConditionScannerReady reports on a gated target whether the Trivy
	// server is reachable and runs the client's major.minor version.
	ConditionScannerReady = mirrorv1.ConditionScannerReady
	// ConditionVulnerabilityDBReady reports on a gated target whether the
	// server DB is younger than maxDBAge.
	ConditionVulnerabilityDBReady = mirrorv1.ConditionVulnerabilityDBReady
	// ConditionSyncQueued is True on a mirror while one of its sync Jobs
	// waits for a free slot under a concurrency cap.
	ConditionSyncQueued = mirrorv1.ConditionSyncQueued
	// ConditionActive reports whether a VulnerabilityException applies.
	ConditionActive = mirrorv1.ConditionActive
)

// Condition reasons.
const (
	ReasonReady                        = mirrorv1.ReasonReady
	ReasonSecretNotFound               = mirrorv1.ReasonSecretNotFound
	ReasonInvalidSecret                = mirrorv1.ReasonInvalidSecret
	ReasonTargetNotReady               = mirrorv1.ReasonTargetNotReady
	ReasonProjectNotAllowed            = mirrorv1.ReasonProjectNotAllowed
	ReasonSourceNotAllowed             = mirrorv1.ReasonSourceNotAllowed
	ReasonInvalidSpec                  = mirrorv1.ReasonInvalidSpec
	ReasonTargetConflict               = mirrorv1.ReasonTargetConflict
	ReasonSynced                       = mirrorv1.ReasonSynced
	ReasonRescanned                    = mirrorv1.ReasonRescanned
	ReasonRescanFailed                 = mirrorv1.ReasonRescanFailed
	ReasonTruncated                    = mirrorv1.ReasonTruncated
	ReasonNoTagsSelected               = mirrorv1.ReasonNoTagsSelected
	ReasonTagNotFound                  = mirrorv1.ReasonTagNotFound
	ReasonSyncFailed                   = mirrorv1.ReasonSyncFailed
	ReasonConfigRejected               = mirrorv1.ReasonConfigRejected
	ReasonCrashed                      = mirrorv1.ReasonCrashed
	ReasonOwnershipConflict            = mirrorv1.ReasonOwnershipConflict
	ReasonRepositoryOverrideNotAllowed = mirrorv1.ReasonRepositoryOverrideNotAllowed
	ReasonAmbiguousAllowedSources      = mirrorv1.ReasonAmbiguousAllowedSources
	ReasonScheduleTooFrequent          = mirrorv1.ReasonScheduleTooFrequent
	ReasonLimitExceeded                = mirrorv1.ReasonLimitExceeded
	ReasonProjectReservedForAutoMirror = mirrorv1.ReasonProjectReservedForAutoMirror
	ReasonTagMutationPolicyNotAllowed  = mirrorv1.ReasonTagMutationPolicyNotAllowed
	// ReasonConcurrencyLimit is the reason of the SyncQueued condition;
	// ReasonSyncQueued is the Event reason.
	ReasonConcurrencyLimit = mirrorv1.ReasonConcurrencyLimit
	ReasonSyncQueued       = mirrorv1.ReasonSyncQueued

	// Vulnerability gate.
	ReasonReported           = mirrorv1.ReasonReported
	ReasonBlocked            = mirrorv1.ReasonBlocked
	ReasonClear              = mirrorv1.ReasonClear
	ReasonDBStale            = mirrorv1.ReasonDBStale
	ReasonScannerUnavailable = mirrorv1.ReasonScannerUnavailable
	// ReasonNotConfigured: the gate is enabled but has no scanner URL, or
	// no client image and version.
	ReasonNotConfigured   = mirrorv1.ReasonNotConfigured
	ReasonVersionMismatch = mirrorv1.ReasonVersionMismatch
	ReasonScanFailed      = mirrorv1.ReasonScanFailed

	// VulnerabilityException.
	ReasonActive         = mirrorv1.ReasonActive
	ReasonExpired        = mirrorv1.ReasonExpired
	ReasonTooLong        = mirrorv1.ReasonTooLong
	ReasonTargetNotFound = mirrorv1.ReasonTargetNotFound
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
