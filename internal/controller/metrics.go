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
	"slices"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	mirrorv1alpha1 "github.com/r-gawronski/tagwarden/api/v1alpha1"
)

// labelTarget is the ClusterMirrorTarget label of the target metrics.
const labelTarget = "target"

// gateUnscanned is 1 for a target whose vulnerability gate is enabled
// without a usable scanner configuration, so an alert can fire. The label
// is removed otherwise.
var gateUnscanned = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "tagwarden_vulnerability_gate_unscanned",
	Help: "1 while a ClusterMirrorTarget has the vulnerability gate enabled but no usable scanner configuration; its generated mirrors are copied unscanned (onScanError Report) or not at all (Block).",
}, []string{labelTarget})

// sbomNotConfigured is 1 for a target whose SBOM policy is on without a
// generator image, so an alert can fire. The label is removed otherwise.
var sbomNotConfigured = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "tagwarden_sbom_not_configured",
	Help: "1 while a ClusterMirrorTarget has an SBOM policy (mode PreferUpstream or Generate) but no generator image and version, from spec.sbom.generator or the chart's trivy.image.",
}, []string{labelTarget})

// scannerStartFailures counts sync Jobs deleted because their scanner
// sidecar did not start, by the waiting reason of the sidecar.
var scannerStartFailures = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "tagwarden_scanner_start_failures_total",
	Help: "Gated sync Jobs deleted because the scanner sidecar did not start (image pull failure, bad config, crash loop), by target and waiting reason. Nothing is copied by such a run.",
}, []string{labelTarget, labelReason})

// sbomFailures counts the SBOM failures that sync Jobs report, by target,
// failure reason and whether the tag was published.
var sbomFailures = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "tagwarden_sbom_failures_total",
	Help: "Tags whose SBOM could not be generated, attached or found, as reported by sync Jobs, by target, reason (GenerationFailed, TooLarge, AttachFailed, SigningFailed, Missing) and published (false: the tag was not published because the policy requires SBOMs).",
}, []string{labelTarget, labelReason, "published"})

// selectedTags is the number of tags the last sync of a mirror selected.
var selectedTags = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "tagwarden_mirror_selected_tags",
	Help: "Tags the last sync of an ArtifactMirror selected; 0 means the filters matched nothing (condition Synced, reason NoTagsSelected).",
}, mirrorLabels)

const (
	labelNamespace = "namespace"
	labelMirror    = "mirror"
	labelReason    = "reason"
)

var mirrorLabels = []string{labelNamespace, labelMirror}

// syncResults is the closed set of Synced reasons a sync Job can end with
// (applyResult; gate reasons are validated by syncspec). SyncFailed,
// Crashed, ConfigRejected, DBStale and VersionMismatch are failures.
// Every one is created at 0 per mirror, so increase() sees the first
// failure, also after a restart or leader change.
var syncResults = []string{ReasonSynced, ReasonTruncated, ReasonNoTagsSelected, ReasonSyncFailed,
	ReasonConfigRejected, ReasonCrashed, ReasonDBStale, ReasonVersionMismatch}

// Sync outcome metrics. Series per mirror: 8 runs, tags copied, last
// success, last duration, last result, schedule max gap (13). The duration histogram is
// per target, not per mirror, to keep the series count down.
var (
	syncRuns = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "tagwarden_sync_runs_total",
		Help: "Finished sync Jobs of an ArtifactMirror by result: Synced, Truncated, NoTagsSelected, SyncFailed, ConfigRejected, Crashed, DBStale or VersionMismatch. The last five are failures. Re-scans are not counted.",
	}, []string{labelNamespace, labelMirror, "result"})
	syncDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "tagwarden_sync_duration_seconds",
		Help:    "Seconds from start to finish of sync Jobs that started, by ClusterMirrorTarget. The Job deadline is 3600.",
		Buckets: []float64{10, 30, 60, 120, 300, 600, 1200, 1800, 2700, 3600},
	}, []string{"target"})
	lastDuration = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "tagwarden_sync_last_duration_seconds",
		Help: "Seconds the last sync Job of an ArtifactMirror took from start to finish.",
	}, mirrorLabels)
	syncTagsCopied = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "tagwarden_sync_tags_copied_total",
		Help: "Tags a sync Job copied to the target, from its report (tags that were already current are not counted).",
	}, mirrorLabels)
	lastSuccess = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "tagwarden_mirror_last_success_timestamp_seconds",
		Help: "Unix time the last successful sync Job of an ArtifactMirror finished (status.lastSuccessfulSyncTime). Absent until the first success. Alert on time() - this > N.",
	}, mirrorLabels)
	lastResult = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "tagwarden_mirror_last_result",
		Help: "1 on the series whose result label is the Synced condition reason of the last sync of an ArtifactMirror; one series per mirror. Absent before the first sync and while suspended. Failures: SyncFailed, Crashed, ConfigRejected, DBStale, VersionMismatch.",
	}, []string{labelNamespace, labelMirror, "result"})
	scheduleMaxGap = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "tagwarden_mirror_schedule_max_gap_seconds",
		Help: "Longest gap in seconds between two runs of the schedule of an ArtifactMirror within the next 400 days. Absent while the mirror is suspended or runs fewer than twice in that time. Alert on time() - tagwarden_mirror_last_success_timestamp_seconds > N * this.",
	}, mirrorLabels)
)

// readyGauge (tagwarden_mirror_ready) is 1 while the Ready condition of an ArtifactMirror is True and
// 0 otherwise, labelled with its reason. It exists from the first reconcile,
// so a mirror that is NotReady from the start (no sync series) can alert.
var readyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "tagwarden_mirror_ready",
	Help: "1 while the Ready condition of an ArtifactMirror is True, 0 otherwise; the reason label is the reason of that condition. One series per mirror, from its first reconcile; also while suspended.",
}, []string{labelNamespace, labelMirror, labelReason})

// readyReasons holds the reason of each mirror's current readyGauge series.
// Reasons are an open set, so the old series is found here, not by a list.
var (
	readyReasonsMu sync.Mutex
	readyReasons   = map[types.NamespacedName]string{}
)

// setReadySeries sets the series for the new reason, then drops the old one.
func setReadySeries(m *mirrorv1alpha1.ArtifactMirror) {
	c := meta.FindStatusCondition(m.Status.Conditions, ConditionReady)
	if c == nil {
		return
	}
	v := 0.0
	if c.Status == metav1.ConditionTrue {
		v = 1
	}
	k := client.ObjectKeyFromObject(m)
	readyReasonsMu.Lock()
	defer readyReasonsMu.Unlock()
	readyGauge.WithLabelValues(m.Namespace, m.Name, c.Reason).Set(v)
	if old, ok := readyReasons[k]; ok && old != c.Reason {
		readyGauge.DeleteLabelValues(m.Namespace, m.Name, old)
	}
	readyReasons[k] = c.Reason
}

// Admission metrics, set by the admitter on the leader (threat model T10).
var (
	jobsRunning = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "tagwarden_sync_jobs_running",
		Help: "Sync Jobs that hold a slot (not finished, not suspended) per target registry; unknown for a Job whose target is gone. Set by the leader only: aggregate with max.",
	}, []string{labelRegistry})
	jobsWaiting = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "tagwarden_sync_jobs_waiting",
		Help: "Sync Jobs that wait for a free slot under a concurrency cap (--max-running-jobs or limits.maxRunningJobs) per target registry. Set by the leader only: aggregate with max.",
	}, []string{labelRegistry})
	queueWait = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "tagwarden_sync_queue_wait_seconds",
		Help:    "Seconds a sync Job waited from its creation to its admission, per target registry. Observed by the leader that admits it.",
		Buckets: []float64{1, 10, 30, 60, 300, 900, 1800, 3600, 7200, 21600},
	}, []string{labelRegistry})
)

// labelRegistry is the target registry label of the admission metrics.
const labelRegistry = "registry"

// registryLabel is the registry label value of a queued Job.
func registryLabel(registry string) string {
	if registry == "" {
		return "unknown"
	}
	return registry
}

// setQueueGauges sets the running and waiting gauges from one admission
// pass. admitted are the waiting Jobs the pass resumed: they run now. A
// registry with no Job loses its series.
func setQueueGauges(queue []queuedJob, admitted []string) {
	running, waiting := map[string]float64{}, map[string]float64{}
	for _, j := range queue {
		k := registryLabel(j.registry)
		running[k] += 0
		waiting[k] += 0
		if j.running || slices.Contains(admitted, j.name) {
			running[k]++
		} else {
			waiting[k]++
		}
	}
	// Set first, then drop the registries that left the queue, so a scrape
	// in between never sees a gap.
	for k, v := range running {
		jobsRunning.WithLabelValues(k).Set(v)
		jobsWaiting.WithLabelValues(k).Set(waiting[k])
	}
	for _, g := range []*prometheus.GaugeVec{jobsRunning, jobsWaiting} {
		for _, k := range seenRegistries(g) {
			if _, ok := running[k]; !ok {
				g.DeleteLabelValues(k)
			}
		}
	}
}

// trackMirror creates the series of a mirror at 0 and sets its schedule
// max gap; a suspended mirror loses its time based series so they cannot
// alert.
func trackMirror(m *mirrorv1alpha1.ArtifactMirror) {
	setReadySeries(m)
	for _, r := range syncResults {
		syncRuns.WithLabelValues(m.Namespace, m.Name, r)
	}
	if m.Spec.Suspend {
		lastResult.DeletePartialMatch(prometheus.Labels{labelNamespace: m.Namespace, labelMirror: m.Name})
		lastSuccess.DeleteLabelValues(m.Namespace, m.Name)
		scheduleMaxGap.DeleteLabelValues(m.Namespace, m.Name)
		return
	}
	if c := meta.FindStatusCondition(m.Status.Conditions, ConditionSynced); c != nil && slices.Contains(syncResults, c.Reason) {
		// Set the current result before deleting the others, so a scrape in
		// between never sees the mirror without one.
		lastResult.WithLabelValues(m.Namespace, m.Name, c.Reason).Set(1)
		for _, r := range syncResults {
			if r != c.Reason {
				lastResult.DeleteLabelValues(m.Namespace, m.Name, r)
			}
		}
	}
	if t := m.Status.LastSuccessfulSyncTime; t != nil {
		lastSuccess.WithLabelValues(m.Namespace, m.Name).Set(float64(t.Unix()))
	}
	// An invalid schedule is refused by checkLimits; nothing to report then.
	if gap, err := cachedMaxGap(m.Spec.Schedule, time.Now().UTC()); err == nil && gap > 0 {
		scheduleMaxGap.WithLabelValues(m.Namespace, m.Name).Set(gap.Seconds())
	} else {
		scheduleMaxGap.DeleteLabelValues(m.Namespace, m.Name)
	}
}

// forgetMirror drops every per-mirror series.
func forgetMirror(ns, name string) {
	readyReasonsMu.Lock()
	delete(readyReasons, types.NamespacedName{Namespace: ns, Name: name})
	readyGauge.DeletePartialMatch(prometheus.Labels{labelNamespace: ns, labelMirror: name})
	readyReasonsMu.Unlock()
	selectedTags.DeleteLabelValues(ns, name)
	lastResult.DeletePartialMatch(prometheus.Labels{labelNamespace: ns, labelMirror: name})
	lastSuccess.DeleteLabelValues(ns, name)
	scheduleMaxGap.DeleteLabelValues(ns, name)
	lastDuration.DeleteLabelValues(ns, name)
	syncTagsCopied.DeleteLabelValues(ns, name)
	syncRuns.DeletePartialMatch(prometheus.Labels{labelNamespace: ns, labelMirror: name})
}

func init() {
	metrics.Registry.MustRegister(gateUnscanned, sbomNotConfigured, sbomFailures, signatureFailures, trustedRootNotAfter,
		scannerStartFailures, selectedTags,
		readyGauge, syncRuns, syncDuration, lastDuration, syncTagsCopied, lastSuccess, scheduleMaxGap, lastResult,
		jobsRunning, jobsWaiting, queueWait)
}

// seenRegistries lists the registry label values a gauge holds.
func seenRegistries(g *prometheus.GaugeVec) []string {
	ch := make(chan prometheus.Metric, 64)
	go func() { g.Collect(ch); close(ch) }()
	var out []string
	for m := range ch {
		var d dto.Metric
		if m.Write(&d) == nil {
			for _, l := range d.Label {
				if l.GetName() == labelRegistry {
					out = append(out, l.GetValue())
				}
			}
		}
	}
	return out
}
