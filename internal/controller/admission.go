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

	batchv1 "k8s.io/api/batch/v1"

	mirrorv1alpha1 "github.com/r-gawronski/tagwarden/api/v1alpha1"
)

// Concurrency limits for sync Jobs (threat model T10). A mirror whose
// registry has a cap renders Jobs that start suspended; the admitter
// (admission.go) resumes them oldest first while slots are free.
// See docs/design/sync-job-admission.md.

// jobLimits are the caps on the sync Jobs of one target's registry. Zero
// means no cap.
type jobLimits struct {
	global      int32
	registry    string
	perRegistry int32
}

// capped reports whether Jobs of the registry wait for admission.
func (l jobLimits) capped() bool { return l.global > 0 || l.perRegistry > 0 }

// registryCaps returns limits.maxRunningJobs per registryKey. Targets that
// share a registry share the cap, and the smallest value wins.
func registryCaps(targets []mirrorv1alpha1.ClusterMirrorTarget) map[string]int32 {
	caps := map[string]int32{}
	for i := range targets {
		t := &targets[i]
		if l := t.Spec.Limits; l != nil && l.MaxRunningJobs != nil && t.DeletionTimestamp.IsZero() {
			k := registryKey(t.Spec.Registry)
			if c, ok := caps[k]; !ok || *l.MaxRunningJobs < c {
				caps[k] = *l.MaxRunningJobs
			}
		}
	}
	return caps
}

// jobLimitsOf returns the caps that apply to t.
func jobLimitsOf(global int32, targets []mirrorv1alpha1.ClusterMirrorTarget, t *mirrorv1alpha1.ClusterMirrorTarget) jobLimits {
	k := registryKey(t.Spec.Registry)
	return jobLimits{global: global, registry: k, perRegistry: registryCaps(targets)[k]}
}

// jobLimits lists the targets, which the cache serves, and returns the caps
// of t.
func (r *ArtifactMirrorReconciler) jobLimits(ctx context.Context, t *mirrorv1alpha1.ClusterMirrorTarget) (jobLimits, error) {
	var list mirrorv1alpha1.ClusterMirrorTargetList
	if err := r.List(ctx, &list); err != nil {
		return jobLimits{}, err
	}
	return jobLimitsOf(r.MaxRunningJobs, list.Items, t), nil
}

// jobsWaitDrift reports whether the live CronJob differs from the desired
// one in whether its Jobs start suspended. The checksum alone does not
// revert a hand edit.
func jobsWaitDrift(live, want *batchv1.CronJob) bool {
	return jobsWait(live) != jobsWait(want)
}

func jobsWait(cj *batchv1.CronJob) bool {
	s := cj.Spec.JobTemplate.Spec.Suspend
	return s != nil && *s
}
