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
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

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
	if got := seriesCount(syncDuration); got != 1 {
		t.Errorf("duration series %d", got)
	}

	lastSuccess.WithLabelValues(ns, name).Set(1)
	all := func() int {
		return seriesCount(syncRuns) + seriesCount(syncDuration) + seriesCount(syncTagsCopied) + seriesCount(lastSuccess)
	}
	n := all()
	forgetMirror(ns, name)
	if got := all(); got != n-5 { // 2 runs, duration, tags copied, last success
		t.Errorf("%d series after forgetMirror, want %d", got, n-5)
	}
}
