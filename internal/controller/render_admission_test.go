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
	"encoding/json"
	"testing"

	batchv1 "k8s.io/api/batch/v1"
	"k8s.io/apimachinery/pkg/api/equality"

	mirrorv1alpha1 "github.com/r-gawronski/tagwarden/api/v1alpha1"
)

// A cap adds jobTemplate.spec.suspend and nothing else; without one the
// template has no suspend field at all.
func TestRenderCronJobWaits(t *testing.T) {
	m := validMirror("render")
	tg := validTarget(m.Spec.TargetRef)
	plain, _ := renderUngated(t, tg, m)
	if plain.Spec.JobTemplate.Spec.Suspend != nil {
		t.Fatalf("no cap: suspend = %v, want unset", *plain.Spec.JobTemplate.Spec.Suspend)
	}
	capped := plain.DeepCopy()
	renderCronJob(capped, tg, m, syncImage, mustSpec(t, tg, m), nil, nil, nil, JobRetention{}, true)
	if s := capped.Spec.JobTemplate.Spec.Suspend; s == nil || !*s {
		t.Fatalf("cap: suspend = %v, want true", s)
	}
	capped.Spec.JobTemplate.Spec.Suspend = nil
	delete(capped.Annotations, annotationCronJobChecksum)
	want := plain.DeepCopy()
	delete(want.Annotations, annotationCronJobChecksum)
	if !equality.Semantic.DeepEqual(want, capped) {
		t.Fatalf("a cap changed more than suspend:\n%+v\n%+v", want.Spec, capped.Spec)
	}
}

func TestRenderCronJobWaitsChangesChecksum(t *testing.T) {
	m := validMirror("render")
	tg := validTarget(m.Spec.TargetRef)
	cj, _ := renderUngated(t, tg, m)
	before := cj.Annotations[annotationCronJobChecksum]
	renderCronJob(cj, tg, m, syncImage, mustSpec(t, tg, m), nil, nil, nil, JobRetention{}, true)
	if cj.Annotations[annotationCronJobChecksum] == before {
		t.Fatal("checksum does not cover suspend")
	}
}

func mustSpec(t *testing.T, tg *mirrorv1alpha1.ClusterMirrorTarget, m *mirrorv1alpha1.ArtifactMirror) []byte {
	t.Helper()
	s := syncSpec(tg, m, []string{deniedCIDR})
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestJobsWaitDrift(t *testing.T) {
	on, off := new(true), new(false)
	for _, tc := range []struct {
		live, want *bool
		drift      bool
	}{
		{nil, nil, false}, {nil, off, false}, {off, nil, false}, {on, on, false},
		{nil, on, true}, {on, nil, true}, {off, on, true},
	} {
		live, want := &batchv1.CronJob{}, &batchv1.CronJob{}
		live.Spec.JobTemplate.Spec.Suspend, want.Spec.JobTemplate.Spec.Suspend = tc.live, tc.want
		if got := jobsWaitDrift(live, want); got != tc.drift {
			t.Errorf("live %v want %v: drift = %v", tc.live, tc.want, got)
		}
	}
}
