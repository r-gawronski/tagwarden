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
	"errors"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	mirrorv1alpha1 "github.com/r-gawronski/tagwarden/api/v1alpha1"
	"github.com/r-gawronski/tagwarden/internal/syncspec"
)

func seriesCount(c prometheus.Collector) int {
	ch := make(chan prometheus.Metric, 64)
	c.Collect(ch)
	close(ch)
	return len(ch)
}

func valueOf(c prometheus.Metric) float64 {
	var d dto.Metric
	if err := c.Write(&d); err != nil {
		panic(err)
	}
	if d.Counter != nil {
		return d.Counter.GetValue()
	}
	return d.Gauge.GetValue()
}

func TestSyncOutcomeMetrics(t *testing.T) {
	const ns, name = "metrics-ns", "metrics-m"
	t.Cleanup(func() { forgetMirror(ns, name) })
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	m := &mirrorv1alpha1.ArtifactMirror{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}}

	run := func(trigger string, code int32, rep *syncspec.Report) {
		job := finishedJobAt("j", trigger, t0)
		before := seriesCount(syncRuns)
		start := metav1.NewTime(t0.Add(-30 * time.Second))
		job.Status.StartTime = &start
		var ev pending
		term := termination(t, code, rep)
		recordJob(m, job, finished(job), term, false, &ev)
		hook := syncMetrics(m, job, finished(job), term)
		if trigger == TriggerRescan {
			if hook != nil {
				t.Fatal("a re-scan must not be counted")
			}
			return
		}
		if seriesCount(syncRuns) != before {
			t.Fatal("counted before the status was saved")
		}
		hook()
	}
	run("", syncspec.ExitOK, &syncspec.Report{V: syncspec.ReportVersion, Copied: 3})
	run("", syncspec.ExitOK, &syncspec.Report{V: syncspec.ReportVersion, Copied: 2})
	run("", syncspec.ExitSyncFailed, &syncspec.Report{V: syncspec.ReportVersion})
	run(TriggerRescan, syncspec.ExitOK, &syncspec.Report{V: syncspec.ReportVersion, Copied: 9})

	for result, want := range map[string]float64{ReasonSynced: 2, ReasonSyncFailed: 1} {
		if got := valueOf(syncRuns.WithLabelValues(ns, name, result)); got != want {
			t.Errorf("runs %s = %v, want %v", result, got, want)
		}
	}
	if got := valueOf(syncTagsCopied.WithLabelValues(ns, name)); got != 5 {
		t.Errorf("tags copied %v, want 5 (a re-scan copies nothing)", got)
	}
	if got := valueOf(lastDuration.WithLabelValues(ns, name)); got != 30 {
		t.Errorf("last duration %v, want 30", got)
	}

	forgetMirror(ns, name)
	all := func() int {
		return seriesCount(syncRuns) + seriesCount(lastDuration) + seriesCount(syncTagsCopied) +
			seriesCount(lastSuccess) + seriesCount(scheduleMaxGap) + seriesCount(lastResult)
	}
	base := all()

	ts := metav1.NewTime(t0)
	m.Spec.Schedule = "0 3 * * 1-5"
	m.Status.LastSuccessfulSyncTime = &ts
	trackMirror(m)
	// 8 run series at 0, last result, last success, max gap.
	if got := all(); got != base+11 {
		t.Errorf("%d series after trackMirror, want %d", got, base+11)
	}
	if got := valueOf(scheduleMaxGap.WithLabelValues(ns, name)); got != 72*3600 {
		t.Errorf("interval %v", got)
	}
	if got := valueOf(syncRuns.WithLabelValues(ns, name, ReasonCrashed)); got != 0 {
		t.Errorf("crashed %v, want 0", got)
	}

	m.Spec.Suspend = true
	trackMirror(m)
	if got := all(); got != base+8 {
		t.Errorf("%d series for a suspended mirror, want %d", got, base+8)
	}

	forgetMirror(ns, name)
	if got := all(); got != base {
		t.Errorf("%d series after forgetMirror, want %d", got, base)
	}
}

// A Job whose "applied" patch fails, or is not yet visible in the cache, is
// applied again by the next reconcile. It is counted only once.
func TestSyncMetricsCountOnceWhenJobIsReapplied(t *testing.T) {
	const ns, name = "dedupe-ns", "dedupe-m"
	t.Cleanup(func() { forgetMirror(ns, name) })
	m := &mirrorv1alpha1.ArtifactMirror{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}}
	s := goldenScheme(t)
	for _, add := range []func(*runtime.Scheme) error{batchv1.AddToScheme, corev1.AddToScheme} {
		if err := add(s); err != nil {
			t.Fatal(err)
		}
	}
	job := finishedJobAt("j", "", time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	job.Annotations[AnnotationMirrorNamespace], job.Annotations[AnnotationMirrorName] = ns, name
	job.Namespace, job.UID = opsNS, "j"
	job.Labels = map[string]string{LabelMirror: mirrorHash(ns, name)}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: opsNS, Name: "j-pod",
		Labels:          map[string]string{batchv1.JobNameLabel: "j"},
		OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(job, batchv1.SchemeGroupVersion.WithKind("Job"))}},
		Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{Name: syncContainer, State: corev1.ContainerState{
			Terminated: termination(t, syncspec.ExitOK, &syncspec.Report{V: syncspec.ReportVersion, Copied: 4})}}}}}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(job, pod).WithInterceptorFuncs(interceptor.Funcs{
		Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
			return errors.New("patch failed")
		},
	}).Build()
	r := &ArtifactMirrorReconciler{Client: c, Namespace: opsNS}

	for range 3 {
		var ev pending
		var applied []appliedJob
		if err := r.syncStatus(context.Background(), m, false, false, "", jobLimits{}, &ev, &applied); err != nil {
			t.Fatal(err)
		}
		if len(applied) != 1 {
			t.Fatalf("applied %d Jobs", len(applied))
		}
		r.markApplied(context.Background(), applied)
	}
	if got := valueOf(syncRuns.WithLabelValues(ns, name, ReasonSynced)); got != 1 {
		t.Errorf("runs %v, want 1", got)
	}
	if got := valueOf(syncTagsCopied.WithLabelValues(ns, name)); got != 4 {
		t.Errorf("tags copied %v, want 4", got)
	}
}

func TestMaxGap(t *testing.T) {
	from := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	for schedule, want := range map[string]time.Duration{
		"0 3 * * 1-5": 72 * time.Hour,
		"0 3 * * 1,2": 144 * time.Hour,
		"@hourly":     time.Hour,
		"0 0 1 * *":   31 * 24 * time.Hour,
		"0 0 29 2 *":  0,
	} {
		got, err := maxGap(schedule, from)
		if err != nil || got != want {
			t.Errorf("%q: %v, %v, want %v", schedule, got, err, want)
		}
	}
	if _, err := maxGap("61 * * * *", from); err == nil {
		t.Error("invalid schedule accepted")
	}
}

func TestTargetDeleteDropsDurationSeries(t *testing.T) {
	syncDuration.WithLabelValues("gone-target").Observe(1)
	n := seriesCount(syncDuration)
	r := &ClusterMirrorTargetReconciler{Client: fake.NewClientBuilder().WithScheme(goldenScheme(t)).Build()}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "gone-target"}}); err != nil {
		t.Fatal(err)
	}
	if got := seriesCount(syncDuration); got != n-1 {
		t.Errorf("%d duration series after the target was deleted, want %d", got, n-1)
	}
}

func TestLastResultSeries(t *testing.T) {
	const ns, name = "result-ns", "result-m"
	t.Cleanup(func() { forgetMirror(ns, name) })
	m := &mirrorv1alpha1.ArtifactMirror{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}}
	m.Spec.Schedule = "0 6 * * *"
	set := func(reason string) {
		meta.SetStatusCondition(&m.Status.Conditions, metav1.Condition{Type: ConditionSynced, Status: metav1.ConditionFalse, Reason: reason})
	}
	has := func(reason string) bool {
		ch := make(chan prometheus.Metric, 64)
		lastResult.Collect(ch)
		close(ch)
		for mt := range ch {
			var d dto.Metric
			_ = mt.Write(&d)
			l := map[string]string{}
			for _, p := range d.Label {
				l[p.GetName()] = p.GetValue()
			}
			if l["namespace"] == ns && l["mirror"] == name && l["result"] == reason {
				return d.Gauge.GetValue() == 1
			}
		}
		return false
	}
	count := func() int {
		n := 0
		for _, r := range append(syncResults, "x") {
			if has(r) {
				n++
			}
		}
		return n
	}

	trackMirror(m)
	if count() != 0 {
		t.Fatal("series before the first sync")
	}
	set(ReasonSyncFailed)
	trackMirror(m)
	set(ReasonSynced)
	trackMirror(m)
	if !has(ReasonSynced) || has(ReasonSyncFailed) || count() != 1 {
		t.Errorf("a changed result must replace the series: synced %v failed %v", has(ReasonSynced), has(ReasonSyncFailed))
	}
	set("NotInTheSet")
	trackMirror(m)
	if has("NotInTheSet") {
		t.Error("exported a reason outside the closed set")
	}
	set(ReasonSynced)
	// Failover: a new process starts with no series and reads the status.
	lastResult.Reset()
	trackMirror(m)
	if !has(ReasonSynced) {
		t.Error("series not repopulated from status")
	}
	m.Spec.Suspend = true
	trackMirror(m)
	if count() != 0 {
		t.Error("series kept for a suspended mirror")
	}
	m.Spec.Suspend = false
	trackMirror(m)
	forgetMirror(ns, name)
	if count() != 0 {
		t.Error("series kept after delete")
	}
}

func TestReadySeries(t *testing.T) {
	const ns, name = "ready-ns", "ready-m"
	t.Cleanup(func() { forgetMirror(ns, name) })
	m := &mirrorv1alpha1.ArtifactMirror{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}}
	m.Spec.Schedule = "0 6 * * *"
	set := func(s metav1.ConditionStatus, reason string) {
		meta.SetStatusCondition(&m.Status.Conditions, metav1.Condition{Type: ConditionReady, Status: s, Reason: reason})
		trackMirror(m)
	}
	// series returns reason->value of this mirror's series.
	series := func() map[string]float64 {
		ch := make(chan prometheus.Metric, 64)
		readyGauge.Collect(ch)
		close(ch)
		out := map[string]float64{}
		for mt := range ch {
			var d dto.Metric
			_ = mt.Write(&d)
			l := map[string]string{}
			for _, p := range d.Label {
				l[p.GetName()] = p.GetValue()
			}
			if l["namespace"] == ns && l["mirror"] == name {
				out[l["reason"]] = d.Gauge.GetValue()
			}
		}
		return out
	}
	one := func(reason string, v float64) {
		t.Helper()
		if got := series(); len(got) != 1 || got[reason] != v {
			t.Errorf("series %v, want only %s=%v", got, reason, v)
		}
	}

	trackMirror(m)
	if len(series()) != 0 {
		t.Fatal("series before any Ready condition")
	}
	set(metav1.ConditionFalse, ReasonLimitExceeded)
	one(ReasonLimitExceeded, 0)
	set(metav1.ConditionFalse, ReasonTargetConflict)
	one(ReasonTargetConflict, 0)
	set(metav1.ConditionTrue, ReasonReady)
	one(ReasonReady, 1)
	m.Spec.Suspend = true
	trackMirror(m)
	one(ReasonReady, 1)
	forgetMirror(ns, name)
	if len(series()) != 0 {
		t.Error("series kept after delete")
	}
	// A forgotten mirror must not leave a stale reason behind.
	set(metav1.ConditionFalse, ReasonInvalidSpec)
	one(ReasonInvalidSpec, 0)
}
