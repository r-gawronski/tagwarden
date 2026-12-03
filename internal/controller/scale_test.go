//go:build scale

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

// The scale test measures what the ArtifactMirror controller costs when it
// manages many mirrors: reconcile latency, API requests and memory. It runs
// against envtest, which has no CronJob controller, so it sees the manager
// only. It is not part of "make test"; run it with "make test-scale".
//
// One run is one process, so the metrics registry and the heap belong to one
// (mirrors, workers) pair. Environment:
//
//	SCALE_MIRRORS  number of mirrors, default 1000
//	SCALE_WORKERS  MaxConcurrentReconciles, default 1
//	SCALE_SUSPEND  "true" creates every mirror suspended

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	dto "github.com/prometheus/client_model/go"
	"go.uber.org/zap/zapcore"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	mirrorv1alpha1 "github.com/r-gawronski/tagwarden/api/v1alpha1"
)

const (
	// scaleController is the name of the controller whose metrics count.
	scaleController = "artifactmirror"
	scaleNamespaces = 50
	scaleTargets    = 5
	// scaleFirstRegistry is the number of targets on the first registry.
	scaleFirstRegistry = 3
	// scaleShareEvery makes every tenth mirror share the target path and
	// source of the mirror before it.
	scaleShareEvery = 10
)

func scaleEnvInt(t *testing.T, name string, def int) int {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		t.Fatalf("%s=%q: want a positive integer", name, v)
	}
	return n
}

// apiCounts counts the manager's HTTP requests by verb.
type apiCounts struct {
	get, list, watch, post, put, patch, del atomic.Int64
	// byWrite counts writes by "METHOD resource[/subresource]".
	byWrite sync.Map
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func (a *apiCounts) wrap(next http.RoundTripper) http.RoundTripper {
	return roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet {
			n, _ := a.byWrite.LoadOrStore(r.Method+" "+resourceOf(r.URL.Path), new(atomic.Int64))
			n.(*atomic.Int64).Add(1)
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Query().Get("watch") == trueValue:
			a.watch.Add(1)
		case r.Method == http.MethodGet && isCollection(r.URL.Path):
			a.list.Add(1)
		case r.Method == http.MethodGet:
			a.get.Add(1)
		case r.Method == http.MethodPost:
			a.post.Add(1)
		case r.Method == http.MethodPut:
			a.put.Add(1)
		case r.Method == http.MethodPatch:
			a.patch.Add(1)
		case r.Method == http.MethodDelete:
			a.del.Add(1)
		}
		return next.RoundTrip(r)
	})
}

// isCollection is true for /api/v1[/namespaces/<ns>]/<resource> and
// /apis/<group>/<version>[/namespaces/<ns>]/<resource>.
func isCollection(path string) bool {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case len(parts) >= 2 && parts[0] == "api":
		parts = parts[2:]
	case len(parts) >= 3 && parts[0] == "apis":
		parts = parts[3:]
	default:
		return false
	}
	if len(parts) >= 2 && parts[0] == "namespaces" {
		parts = parts[2:]
	}
	return len(parts) == 1
}

// resourceOf names the resource, with its subresource, a path addresses.
func resourceOf(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	switch parts[0] {
	case "api":
		parts = parts[min(2, len(parts)):]
	case "apis":
		parts = parts[min(3, len(parts)):]
	}
	if len(parts) >= 2 && parts[0] == "namespaces" {
		parts = parts[2:]
	}
	if len(parts) >= 3 {
		return parts[0] + "/" + parts[2]
	}
	return parts[0]
}

// breakdown lists the writes by method and resource.
func (a *apiCounts) breakdown() string {
	var out []string
	a.byWrite.Range(func(k, v any) bool {
		out = append(out, fmt.Sprintf("%s=%d", k, v.(*atomic.Int64).Load()))
		return true
	})
	slices.Sort(out)
	return strings.Join(out, " ")
}

func (a *apiCounts) writes() int64 {
	return a.post.Load() + a.put.Load() + a.patch.Load() + a.del.Load()
}

func (a *apiCounts) String() string {
	return fmt.Sprintf("get=%d list=%d watch=%d post=%d put=%d patch=%d delete=%d",
		a.get.Load(), a.list.Load(), a.watch.Load(), a.post.Load(), a.put.Load(), a.patch.Load(), a.del.Load())
}

// hist is a cumulative Prometheus histogram without its +Inf bucket.
type hist struct {
	bounds []float64
	counts []uint64
	n      uint64
}

func (h hist) sub(o hist) hist {
	out := hist{bounds: h.bounds, counts: make([]uint64, len(h.counts)), n: h.n - o.n}
	for i := range h.counts {
		out.counts[i] = h.counts[i]
		if i < len(o.counts) {
			out.counts[i] -= o.counts[i]
		}
	}
	return out
}

// quantile interpolates inside the bucket, like histogram_quantile.
func (h hist) quantile(q float64) time.Duration {
	if h.n == 0 {
		return 0
	}
	rank := q * float64(h.n)
	prevB, prevC := 0.0, uint64(0)
	for i, b := range h.bounds {
		if float64(h.counts[i]) >= rank {
			if h.counts[i] == prevC {
				return time.Duration(b * float64(time.Second))
			}
			f := (rank - float64(prevC)) / float64(h.counts[i]-prevC)
			return time.Duration((prevB + (b-prevB)*f) * float64(time.Second))
		}
		prevB, prevC = b, h.counts[i]
	}
	// Slower than the last bucket.
	return time.Duration(prevB * float64(time.Second))
}

type snapshot struct {
	queue, reconcile hist
	reconciles       float64
}

func (s snapshot) sub(o snapshot) snapshot {
	return snapshot{queue: s.queue.sub(o.queue), reconcile: s.reconcile.sub(o.reconcile), reconciles: s.reconciles - o.reconciles}
}

func labelOf(m *dto.Metric, name string) string {
	for _, l := range m.GetLabel() {
		if l.GetName() == name {
			return l.GetValue()
		}
	}
	return ""
}

func toHist(h *dto.Histogram) hist {
	out := hist{n: h.GetSampleCount()}
	for _, b := range h.GetBucket() {
		if math.IsInf(b.GetUpperBound(), 1) {
			continue
		}
		out.bounds = append(out.bounds, b.GetUpperBound())
		out.counts = append(out.counts, b.GetCumulativeCount())
	}
	return out
}

func takeSnapshot(t *testing.T) snapshot {
	t.Helper()
	fams, err := metrics.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var s snapshot
	for _, f := range fams {
		for _, m := range f.GetMetric() {
			switch f.GetName() {
			case "workqueue_queue_duration_seconds":
				if labelOf(m, "name") == scaleController {
					s.queue = toHist(m.GetHistogram())
				}
			case "controller_runtime_reconcile_time_seconds":
				if labelOf(m, "controller") == scaleController {
					s.reconcile = toHist(m.GetHistogram())
				}
			case "controller_runtime_reconcile_total":
				if labelOf(m, "controller") == scaleController {
					s.reconciles += m.GetCounter().GetValue()
				}
			}
		}
	}
	return s
}

func cpuSeconds() float64 {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return float64(ru.Utime.Sec+ru.Stime.Sec) + float64(ru.Utime.Usec+ru.Stime.Usec)/1e6
}

// maxRSSMiB is the peak resident set size of the process so far. It
// includes the envtest client, so it overstates the manager a little.
func maxRSSMiB() float64 {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	if runtime.GOOS == "darwin" {
		return float64(ru.Maxrss) / (1 << 20) // bytes
	}
	return float64(ru.Maxrss) / (1 << 10) // KiB
}

func heapMiB() float64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return float64(m.HeapAlloc) / (1 << 20)
}

type discardRecorder struct{}

func (discardRecorder) Eventf(_, _ k8sruntime.Object, _, _, _, _ string, _ ...any) {}

// scaleManager runs the target and mirror controllers on a fresh manager.
type scaleManager struct {
	counts *apiCounts
	stop   func()
}

func startScaleManager(t *testing.T, cfg *rest.Config, workers int) *scaleManager {
	t.Helper()
	sm := &scaleManager{counts: &apiCounts{}}
	mcfg := rest.CopyConfig(cfg)
	// Like ctrl.GetConfigOrDie in the manager: no client-side rate limit.
	mcfg.QPS, mcfg.Burst = -1, 0
	mcfg.Wrap(sm.counts.wrap)
	mgr, err := ctrl.NewManager(mcfg, ctrl.Options{
		Scheme:  scheme.Scheme,
		Metrics: metricsserver.Options{BindAddress: "0"},
		Cache:   CacheOptions(operatorNamespace),
		// Two managers run one after the other in this process.
		Controller: config.Controller{SkipNameValidation: new(true)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := (&ClusterMirrorTargetReconciler{
		Recorder: discardRecorder{}, Client: mgr.GetClient(), Scheme: mgr.GetScheme(), Namespace: operatorNamespace,
	}).SetupWithManager(mgr); err != nil {
		t.Fatal(err)
	}
	if err := (&ArtifactMirrorReconciler{
		Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Scheme: mgr.GetScheme(),
		Recorder: discardRecorder{}, Namespace: operatorNamespace, SyncImage: syncImage,
		DeniedCIDRs: []string{deniedCIDR}, MaxConcurrentReconciles: workers,
	}).SetupWithManager(mgr); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := mgr.Start(ctx); err != nil {
			t.Error(err)
		}
	}()
	if !mgr.GetCache().WaitForCacheSync(ctx) {
		t.Fatal("cache did not sync")
	}
	sm.stop = func() { cancel(); <-done }
	return sm
}

// parallel runs f for 0..n-1 on 16 goroutines.
func parallel(n int, f func(i int)) {
	var wg sync.WaitGroup
	var next atomic.Int64
	for range 16 {
		wg.Go(func() {
			for {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				f(i)
			}
		})
	}
	wg.Wait()
}

func scaleMirror(i int, suspend bool) *mirrorv1alpha1.ArtifactMirror {
	// Every scaleShareEvery-th mirror repeats the path and source of the
	// mirror before it, in another namespace on the same target.
	base := i
	if i > 0 && i%scaleShareEvery == 0 {
		base = i - 1
	}
	m := validMirror(fmt.Sprintf("mirror-%05d", i))
	m.Namespace = fmt.Sprintf("scale-%02d", i%scaleNamespaces)
	m.Spec.TargetRef = fmt.Sprintf("scale-%d", base%scaleTargets)
	m.Spec.Source.Repository = fmt.Sprintf("image-%05d", base)
	m.Spec.Target.Repository = fmt.Sprintf("scale/image-%05d", base)
	m.Spec.Suspend = suspend
	return m
}

// readyCount counts the Ready mirrors and, for the others, their reasons.
func readyCount(c client.Client) (int, map[string]int, error) {
	n, token, reasons := 0, "", map[string]int{}
	for {
		var list mirrorv1alpha1.ArtifactMirrorList
		if err := c.List(context.Background(), &list, client.Limit(500), client.Continue(token)); err != nil {
			return 0, nil, err
		}
		for i := range list.Items {
			cond := meta.FindStatusCondition(list.Items[i].Status.Conditions, ConditionReady)
			switch {
			case cond != nil && cond.Status == metav1.ConditionTrue:
				n++
			case cond != nil:
				reasons[cond.Reason+": "+cond.Message]++
			default:
				reasons["no condition"]++
			}
		}
		if token = list.Continue; token == "" {
			return n, reasons, nil
		}
	}
}

func waitReady(t *testing.T, c client.Client, want int, timeout time.Duration) {
	t.Helper()
	start := time.Now()
	for {
		n, reasons, err := readyCount(c)
		if err != nil {
			t.Fatal(err)
		}
		if n >= want {
			return
		}
		if time.Since(start) > timeout {
			t.Fatalf("%d of %d mirrors Ready after %s; not Ready: %v", n, want, timeout, reasons)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// waitIdle returns once no reconcile finished for quiet.
func waitIdle(t *testing.T, quiet time.Duration) {
	t.Helper()
	last, since := takeSnapshot(t).reconciles, time.Now()
	for time.Since(since) < quiet {
		time.Sleep(250 * time.Millisecond)
		if cur := takeSnapshot(t).reconciles; cur != last {
			last, since = cur, time.Now()
		}
	}
}

func report(name string, d time.Duration, s snapshot, counts *apiCounts) {
	fmt.Printf("SCALE %-9s time=%-8s reconciles=%-5.0f queue_p50=%-7s queue_p99=%-7s reconcile_p50=%-7s reconcile_p99=%-7s api: %s\n",
		name, d.Round(time.Millisecond), s.reconciles,
		s.queue.quantile(0.5).Round(time.Millisecond), s.queue.quantile(0.99).Round(time.Millisecond),
		s.reconcile.quantile(0.5).Round(time.Microsecond), s.reconcile.quantile(0.99).Round(time.Microsecond), counts)
}

func TestScale(t *testing.T) {
	RegisterTestingT(t)
	// Errors only: a log line per reconcile would distort the timings.
	logf.SetLogger(zap.New(zap.WriteTo(os.Stderr), zap.Level(zapcore.ErrorLevel)))
	mirrors := scaleEnvInt(t, "SCALE_MIRRORS", 1000)
	workers := scaleEnvInt(t, "SCALE_WORKERS", 1)
	suspend := os.Getenv("SCALE_SUSPEND") == trueValue
	fmt.Printf("SCALE config mirrors=%d workers=%d suspend=%t namespaces=%d targets=%d\n",
		mirrors, workers, suspend, scaleNamespaces, scaleTargets)

	if err := mirrorv1alpha1.AddToScheme(scheme.Scheme); err != nil {
		t.Fatal(err)
	}
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{"../../config/crd/bases"},
		ErrorIfCRDPathMissing: true,
	}
	if dir := getFirstFoundEnvTestBinaryDir(); dir != "" {
		env.BinaryAssetsDirectory = dir
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	cfg.QPS, cfg.Burst = 1000, 2000
	c, err := client.New(cfg, client.Options{Scheme: scheme.Scheme})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	must(c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: operatorNamespace}}))
	for i := range scaleNamespaces {
		must(c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("scale-%02d", i)}}))
	}
	// Targets 0-2 share a registry, so a change to one of them fans out to
	// the mirrors of all three; the others sit on a second registry.
	for i := range scaleTargets {
		name := fmt.Sprintf("scale-%d", i)
		second := i >= scaleFirstRegistry
		for _, s := range targetSecrets(name) {
			if second && s.Type == corev1.SecretTypeDockerConfigJson {
				s.Data[corev1.DockerConfigJsonKey] = bytes.ReplaceAll(s.Data[corev1.DockerConfigJsonKey],
					[]byte("registry.example.internal"), []byte("registry-b.example.internal"))
			}
			must(c.Create(ctx, s))
		}
		tgt := newTarget(name)
		if second {
			tgt.Spec.Registry = "registry-b.example.internal:8443"
		}
		must(c.Create(ctx, tgt))
	}
	onFirst := 0
	for i := range mirrors {
		if m := scaleMirror(i, suspend); m.Spec.TargetRef < fmt.Sprintf("scale-%d", scaleFirstRegistry) {
			onFirst++
		}
	}
	parallel(mirrors, func(i int) {
		if err := c.Create(ctx, scaleMirror(i, suspend)); err != nil {
			t.Error(err)
		}
	})
	if t.Failed() {
		t.FailNow()
	}

	// 1. Cold start: every mirror exists, the manager starts and has to
	// create every CronJob and ConfigMap.
	base, cpu0 := takeSnapshot(t), cpuSeconds()
	start := time.Now()
	sm := startScaleManager(t, cfg, workers)
	waitReady(t, c, mirrors, 30*time.Minute)
	cold := time.Since(start)
	waitIdle(t, 3*time.Second)
	report("cold", cold, takeSnapshot(t).sub(base), sm.counts)
	fmt.Printf("SCALE memory    after cold start: live_heap=%.0fMiB peak_rss=%.0fMiB cpu=%.1fs\n", heapMiB(), maxRSSMiB(), cpuSeconds()-cpu0)

	// 2. Fan-out: one target spec change re-enqueues every mirror on its
	// registry.
	base = takeSnapshot(t)
	before := sm.counts.writes()
	start = time.Now()
	var tgt mirrorv1alpha1.ClusterMirrorTarget
	must(c.Get(ctx, client.ObjectKey{Name: "scale-0"}, &tgt))
	tgt.Spec.AllowedSources = append(tgt.Spec.AllowedSources, "quay.io")
	must(c.Update(ctx, &tgt))
	for takeSnapshot(t).sub(base).reconciles < float64(onFirst) {
		if time.Since(start) > 30*time.Minute {
			t.Fatal("fan-out did not drain")
		}
		time.Sleep(250 * time.Millisecond)
	}
	fan := time.Since(start)
	waitIdle(t, 3*time.Second)
	report(fmt.Sprintf("fanout%d", onFirst), fan, takeSnapshot(t).sub(base), sm.counts)
	fmt.Printf("SCALE fanout    writes=%d (all phases so far: %s)\n", sm.counts.writes()-before, sm.counts.breakdown())
	sm.stop()

	// 3. Restart with nothing changed: the checksum guard has to keep the
	// manager from writing anything.
	base = takeSnapshot(t)
	start = time.Now()
	sm = startScaleManager(t, cfg, workers)
	waitIdle(t, 5*time.Second)
	restart := takeSnapshot(t).sub(base)
	report("restart", time.Since(start), restart, sm.counts)
	// A manager whose controllers never started writes nothing either.
	if restart.reconciles < float64(mirrors) {
		t.Errorf("restart reconciled %.0f times, want at least %d", restart.reconciles, mirrors)
	}
	fmt.Printf("SCALE memory    after restart:    live_heap=%.0fMiB peak_rss=%.0fMiB\n", heapMiB(), maxRSSMiB())
	if w := sm.counts.writes(); w != 0 {
		t.Errorf("restart without changes wrote %d objects, want 0 (%s)", w, sm.counts)
	}
	sm.stop()
}
