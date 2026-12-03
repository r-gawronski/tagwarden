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

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	mirrorv1alpha1 "github.com/r-gawronski/tagwarden/api/v1alpha1"
)

// startAdmitter runs a fresh admitter in its own manager, as a new leader
// would, and returns the function that stops it.
func startAdmitter(ns string, global int32) func() {
	GinkgoHelper()
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme: scheme.Scheme, Metrics: metricsserver.Options{BindAddress: "0"}, Cache: CacheOptions(ns),
		Controller: config.Controller{SkipNameValidation: new(true)},
	})
	Expect(err).NotTo(HaveOccurred())
	Expect((&AdmissionReconciler{Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Namespace: ns, MaxRunningJobs: global}).
		SetupWithManager(mgr)).To(Succeed())
	mctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer GinkgoRecover()
		defer close(done)
		Expect(mgr.Start(mctx)).To(Succeed())
	}()
	return func() { stop(); <-done }
}

// The envtest API server has no Job or CronJob controller, so these specs
// create Jobs directly and move their status by hand.
var _ = Describe("Job admission", Ordered, func() {
	const (
		ns            = "adm-test"
		regX          = "adm-x.example.internal:8443"
		regY          = "adm-y.example.internal:8443"
		first, second = "z-first", "y-second"
	)

	BeforeAll(func() {
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})).To(Succeed())
		createRegistryTarget("adm-x", regX, new(int32(1)))
		createRegistryTarget("adm-y", regY, nil)
	})

	podTemplate := func(image string) corev1.PodTemplateSpec {
		return corev1.PodTemplateSpec{Spec: corev1.PodSpec{RestartPolicy: corev1.RestartPolicyNever,
			Containers: []corev1.Container{{Name: syncContainer, Image: image}}}}
	}
	// cronJob creates the owner of the Jobs of a mirror.
	cronJob := func(name, image string, suspend bool) *batchv1.CronJob {
		GinkgoHelper()
		cj := &batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
			Spec: batchv1.CronJobSpec{Schedule: "0 3 * * *", Suspend: new(suspend), JobTemplate: batchv1.JobTemplateSpec{
				Spec: batchv1.JobSpec{Suspend: new(true), Template: podTemplate(image)}}}}
		Expect(k8sClient.Create(ctx, cj)).To(Succeed())
		return cj
	}
	// waitingJob creates a suspended Job of the target, as the CronJob
	// controller would from a capped template. Creation times have a
	// resolution of a second, so callers that care about order pause.
	waitingJob := func(name string, cj *batchv1.CronJob, target string, mutate ...func(*batchv1.Job)) *batchv1.Job {
		GinkgoHelper()
		j := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns,
				Labels:          map[string]string{LabelMirror: mirrorHash(ns, name), LabelTarget: targetLabel(target)},
				OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(cj, batchv1.SchemeGroupVersion.WithKind("CronJob"))}},
			Spec: batchv1.JobSpec{Suspend: new(true), Template: cj.Spec.JobTemplate.Spec.Template},
		}
		for _, f := range mutate {
			f(j)
		}
		Expect(k8sClient.Create(ctx, j)).To(Succeed())
		return j
	}
	get := func(name string) *batchv1.Job {
		var j batchv1.Job
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, &j); err != nil {
			return nil
		}
		return &j
	}
	suspended := func(name string) func() *bool {
		return func() *bool {
			if j := get(name); j != nil {
				return j.Spec.Suspend
			}
			return nil
		}
	}
	admitted := func(names ...string) func() []string {
		return func() []string {
			var out []string
			for _, n := range names {
				if j := get(n); j != nil && j.Spec.Suspend != nil && !*j.Spec.Suspend && j.Annotations[AnnotationAdmitted] != "" {
					out = append(out, n)
				}
			}
			return out
		}
	}
	finish := func(name string) {
		GinkgoHelper()
		j := get(name)
		now := metav1.Now()
		j.Status.StartTime, j.Status.Succeeded, j.Status.CompletionTime = &now, 1, &now
		j.Status.Conditions = []batchv1.JobCondition{
			{Type: batchv1.JobSuccessCriteriaMet, Status: corev1.ConditionTrue, LastTransitionTime: now},
			{Type: batchv1.JobComplete, Status: corev1.ConditionTrue, LastTransitionTime: now},
		}
		Expect(k8sClient.Status().Update(ctx, j)).To(Succeed())
	}
	cleanup := func() {
		Expect(k8sClient.DeleteAllOf(ctx, &batchv1.Job{}, client.InNamespace(ns), client.PropagationPolicy(metav1.DeletePropagationBackground))).To(Succeed())
		Expect(k8sClient.DeleteAllOf(ctx, &batchv1.CronJob{}, client.InNamespace(ns))).To(Succeed())
		Eventually(func() int {
			var l batchv1.JobList
			Expect(k8sClient.List(ctx, &l, client.InNamespace(ns))).To(Succeed())
			return len(l.Items)
		}).Should(BeZero())
	}
	AfterEach(cleanup)

	It("resumes the oldest waiting Jobs up to the global cap, then the next one when a Job finishes", func() {
		cj := cronJob("m1", syncImage, false)
		// The names sort against the creation order, so only the creation
		// time can put first first.
		order := []string{first, second, "x-third", "w-fourth"}
		for _, n := range order {
			waitingJob(n, cj, "adm-y")
			time.Sleep(1100 * time.Millisecond)
		}
		stop := startAdmitter(ns, 2)
		DeferCleanup(stop)
		Eventually(admitted(order...)).Should(Equal([]string{first, second}))
		Consistently(admitted(order...), 2*time.Second).Should(Equal([]string{first, second}))

		finish(first)
		Eventually(admitted(order...)).Should(Equal([]string{first, second, "x-third"}))
		Expect(get("x-third").Annotations[AnnotationAdmitted]).NotTo(BeEmpty())
		Consistently(suspended("w-fourth"), time.Second).Should(HaveValue(BeTrue()))
	})

	It("caps a registry without blocking the others", func() {
		cj := cronJob("m2", syncImage, false)
		waitingJob("x-old", cj, "adm-x")
		time.Sleep(1100 * time.Millisecond)
		waitingJob("x-young", cj, "adm-x")
		waitingJob("y-young", cj, "adm-y")
		DeferCleanup(startAdmitter(ns, 0))
		Eventually(admitted("x-old", "x-young", "y-young")).Should(Equal([]string{"x-old", "y-young"}))
		Consistently(suspended("x-young"), 2*time.Second).Should(HaveValue(BeTrue()))

		finish("x-old")
		Eventually(admitted("x-young")).Should(Equal([]string{"x-young"}))
	})

	It("counts Jobs that already run and leaves hand-suspended Jobs alone", func() {
		cj := cronJob("m3", syncImage, false)
		waitingJob("legacy", cj, "adm-y", func(j *batchv1.Job) { j.Spec.Suspend = new(false) })
		waitingJob("paused", cj, "adm-y", func(j *batchv1.Job) {
			j.Annotations = map[string]string{AnnotationAdmitted: time.Now().UTC().Format(time.RFC3339)}
		})
		waitingJob("waits", cj, "adm-y")
		DeferCleanup(startAdmitter(ns, 1))
		Consistently(suspended("waits"), 3*time.Second).Should(HaveValue(BeTrue()))
		Expect(get("paused").Spec.Suspend).To(HaveValue(BeTrue()))

		finish("legacy")
		Eventually(admitted("waits")).Should(Equal([]string{"waits"}))
		Expect(get("paused").Spec.Suspend).To(HaveValue(BeTrue()))
	})

	It("deletes waiting Jobs whose CronJob is gone or suspended, or runs another image", func() {
		gone := cronJob("m4-gone", syncImage, false)
		waitingJob("of-gone", gone, "adm-y")
		Expect(k8sClient.Delete(ctx, gone)).To(Succeed())
		paused := cronJob("m4-paused", syncImage, true)
		waitingJob("of-paused", paused, "adm-y")
		upgraded := cronJob("m4-upgraded", syncImage+"-next", false)
		waitingJob("of-upgraded", upgraded, "adm-y", func(j *batchv1.Job) { j.Spec.Template = podTemplate(syncImage) })
		manual := waitingJob("manual-upgraded", upgraded, "adm-y", func(j *batchv1.Job) {
			j.Spec.Template = podTemplate(syncImage)
			j.Annotations = map[string]string{AnnotationTrigger: TriggerManual}
		})
		DeferCleanup(startAdmitter(ns, 0))
		for _, n := range []string{"of-gone", "of-paused", "of-upgraded"} {
			Eventually(func() *batchv1.Job { return get(n) }).Should(BeNil(), n)
		}
		// A sync-now Job is not replaced, nothing would create it again.
		Eventually(admitted(manual.Name)).Should(Equal([]string{manual.Name}))
	})

	It("rebuilds its counts after a restart", func() {
		cj := cronJob("m5", syncImage, false)
		names := []string{"r1", "r2", "r3"}
		waitingJob("r1", cj, "adm-y")
		time.Sleep(1100 * time.Millisecond)
		waitingJob("r2", cj, "adm-y")
		stop := startAdmitter(ns, 2)
		Eventually(admitted(names...)).Should(Equal([]string{"r1", "r2"}))
		stop()

		// While no leader runs, another Job waits; the new leader counts the
		// two it finds running and admits nothing.
		time.Sleep(1100 * time.Millisecond)
		waitingJob("r3", cj, "adm-y")
		DeferCleanup(startAdmitter(ns, 2))
		Consistently(suspended("r3"), 3*time.Second).Should(HaveValue(BeTrue()))
		finish("r2")
		Eventually(admitted("r3")).Should(Equal([]string{"r3"}))
	})
})

var _ = Describe("SyncQueued", func() {
	const registry = "adm-q.example.internal:8443"

	It("reports a waiting Job on the mirror until the admitter resumes it", func() {
		createRegistryTarget("adm-q", registry, new(int32(1)))
		m := newMirror(teamA, "queued")
		m.Spec.TargetRef = "adm-q"
		createMirror(m)
		var cj batchv1.CronJob
		Eventually(func() error { return k8sClient.Get(ctx, objectKey(m), &cj) }).Should(Succeed())
		Expect(cj.Spec.JobTemplate.Spec.Suspend).To(HaveValue(BeTrue()))

		labels, annotations := mirrorMeta(m)
		labels[LabelTarget] = targetLabel("adm-q")
		job := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{Name: objectName(m) + "-queued", Namespace: operatorNamespace, Labels: labels, Annotations: annotations,
				OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(&cj, batchv1.SchemeGroupVersion.WithKind("CronJob"))}},
			Spec: *cj.Spec.JobTemplate.Spec.DeepCopy(),
		}
		Expect(k8sClient.Create(ctx, job)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, job, client.PropagationPolicy(metav1.DeletePropagationBackground)) })

		queued := func() *metav1.Condition {
			var got mirrorv1alpha1.ArtifactMirror
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), &got)).To(Succeed())
			return meta.FindStatusCondition(got.Status.Conditions, ConditionSyncQueued)
		}
		Eventually(queued).Should(And(HaveField("Status", metav1.ConditionTrue), HaveField("Reason", ReasonConcurrencyLimit),
			HaveField("Message", ContainSubstring("Job "+operatorNamespace+"/"+job.Name+" waits for a free slot (registry "+registry+" limit 1)"))))
		Eventually(func() []string { return recorder.Events(teamA, m.Name) }).Should(ContainElement(ContainSubstring("Normal SyncQueued Job ")))

		updateMirror(m, func(m *mirrorv1alpha1.ArtifactMirror) {
			m.Annotations = map[string]string{mirrorv1alpha1.SyncNowAnnotation: "now"}
		})
		Eventually(func() string {
			var got mirrorv1alpha1.ArtifactMirror
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), &got)).To(Succeed())
			if r := got.Status.LastSyncRequest; r != nil {
				return r.Message
			}
			return ""
		}).Should(ContainSubstring("is waiting for a free slot"))

		DeferCleanup(startAdmitter(operatorNamespace, 0))
		Eventually(queued).Should(BeNil())
		Eventually(func() float64 { return valueOf(jobsRunning.WithLabelValues(registry)) }).Should(BeNumerically("==", 1))
		var d dto.Metric
		Expect(queueWait.WithLabelValues(registry).(prometheus.Metric).Write(&d)).To(Succeed())
		Expect(d.Histogram.GetSampleCount()).To(BeNumerically(">=", 1))
	})
})
