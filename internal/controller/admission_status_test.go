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
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	mirrorv1alpha1 "github.com/r-gawronski/tagwarden/api/v1alpha1"
)

func queueJob(m *mirrorv1alpha1.ArtifactMirror, name string, mutate ...func(*batchv1.Job)) batchv1.Job {
	j := batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: opsNS, Name: name, ResourceVersion: "1", Annotations: map[string]string{
		AnnotationMirrorNamespace: m.Namespace, AnnotationMirrorName: m.Name}},
		Spec: batchv1.JobSpec{Suspend: new(true)}}
	for _, f := range mutate {
		f(&j)
	}
	return j
}

func TestTrackQueue(t *testing.T) {
	m := &mirrorv1alpha1.ArtifactMirror{ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: "queued", Generation: 3}}
	lim := jobLimits{global: 20, registry: regA, perRegistry: 2}
	queued := func() *metav1.Condition { return meta.FindStatusCondition(m.Status.Conditions, ConditionSyncQueued) }
	events := func(ev pending) (n int) {
		for _, e := range ev {
			if e.reason == ReasonSyncQueued && e.typ == corev1.EventTypeNormal {
				n++
			}
		}
		return n
	}

	var ev pending
	trackQueue(m, []batchv1.Job{queueJob(m, "j1")}, lim, &ev)
	c := queued()
	if c == nil || c.Status != metav1.ConditionTrue || c.Reason != ReasonConcurrencyLimit || c.ObservedGeneration != 3 {
		t.Fatalf("condition = %+v", c)
	}
	want := "Job " + opsNS + "/j1 waits for a free slot (global limit 20, registry a.example.internal limit 2)"
	if c.Message != want {
		t.Fatalf("message = %q, want %q", c.Message, want)
	}
	if events(ev) != 1 {
		t.Fatalf("events = %+v", ev)
	}

	// Still waiting: no second Event.
	ev = nil
	trackQueue(m, []batchv1.Job{queueJob(m, "j1")}, lim, &ev)
	if queued() == nil || events(ev) != 0 {
		t.Fatalf("second pass: condition %v, events %+v", queued(), ev)
	}

	// Admitted, finished, deleting, or another mirror's Job: nothing waits.
	other := &mirrorv1alpha1.ArtifactMirror{ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: "neighbour"}}
	done := queueJob(m, "done", func(j *batchv1.Job) {
		j.Status.Conditions = []batchv1.JobCondition{{Type: batchv1.JobComplete, Status: corev1.ConditionTrue}}
	})
	going := queueJob(m, "going", func(j *batchv1.Job) { j.DeletionTimestamp = new(metav1.Now()) })
	resumed := queueJob(m, "resumed", func(j *batchv1.Job) { j.Spec.Suspend = new(false); j.Annotations[AnnotationAdmitted] = "now" })
	ev = nil
	trackQueue(m, []batchv1.Job{done, going, resumed, queueJob(other, "j2")}, lim, &ev)
	if queued() != nil || len(ev) != 0 {
		t.Fatalf("condition %v, events %+v, want none", queued(), ev)
	}

	// Waiting again after a pause is a new Event.
	trackQueue(m, []batchv1.Job{queueJob(m, "j3")}, jobLimits{perRegistry: 1, registry: regB}, &ev)
	if c := queued(); c == nil || c.Message != "Job "+opsNS+"/j3 waits for a free slot (registry b.example.internal limit 1)" || events(ev) != 1 {
		t.Fatalf("condition %+v, events %+v", c, ev)
	}
}

func TestQueueMetrics(t *testing.T) {
	jobsRunning.Reset()
	jobsWaiting.Reset()
	t.Cleanup(func() { jobsRunning.Reset(); jobsWaiting.Reset() })
	queue := []queuedJob{
		{name: "r1", registry: regA, running: true}, {name: "r2", registry: regA, running: true},
		{name: "w1", registry: regA}, {name: "w2", registry: regB}, {name: "u", registry: ""},
	}
	setQueueGauges(queue, []string{"w2"})
	for _, tc := range []struct {
		g    *prometheus.GaugeVec
		reg  string
		want float64
	}{
		{jobsRunning, regA, 2}, {jobsWaiting, regA, 1},
		{jobsRunning, regB, 1}, {jobsWaiting, regB, 0},
		{jobsRunning, "unknown", 0}, {jobsWaiting, "unknown", 1},
	} {
		if got := valueOf(tc.g.WithLabelValues(tc.reg)); got != tc.want {
			t.Errorf("gauge for %s = %v, want %v", tc.reg, got, tc.want)
		}
	}
	// A registry that left the queue loses its series.
	setQueueGauges(nil, nil)
	if n := seriesCount(jobsRunning) + seriesCount(jobsWaiting); n != 0 {
		t.Errorf("series after an empty pass = %d", n)
	}
}
