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
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlcontroller "sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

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

// AnnotationAdmitted is the RFC 3339 time the admitter resumed a Job. A
// suspended Job that carries it was suspended by someone else, so the
// admitter leaves it alone.
const AnnotationAdmitted = "tagwarden.dev/admitted"

const (
	// admissionKey is the one queue key of the admitter: a pass decides for
	// every registry, so bursts of events coalesce into one pass.
	admissionKey = "admit"
	// admissionRetry is the safety net while Jobs wait. Job completions
	// trigger the real passes.
	admissionRetry = time.Minute
)

// queuedJob is a Job the admitter counts.
type queuedJob struct {
	name string
	// registry is the registryKey of the Job's target, "" when the target
	// is gone: such a Job counts against the global cap only.
	registry string
	created  time.Time
	// running is false for a Job that waits for admission.
	running bool
}

// admit returns the names of the waiting Jobs to resume. Running Jobs fill
// slots first; waiting Jobs then take the free ones oldest first, by
// creation time and then name. A Job whose registry is at its cap is
// skipped, so younger Jobs of other registries still go. Zero means no
// global cap; a registry without an entry in caps has none.
func admit(jobs []queuedJob, global int32, caps map[string]int32) []string {
	var total int32
	perRegistry := map[string]int32{}
	var waiting []queuedJob
	for _, j := range jobs {
		if j.running {
			total++
			perRegistry[j.registry]++
		} else {
			waiting = append(waiting, j)
		}
	}
	slices.SortFunc(waiting, func(a, b queuedJob) int {
		return cmp.Or(a.created.Compare(b.created), strings.Compare(a.name, b.name))
	})
	var out []string
	for _, j := range waiting {
		if global > 0 && total >= global {
			break
		}
		if c := caps[j.registry]; j.registry != "" && c > 0 && perRegistry[j.registry] >= c {
			continue
		}
		total++
		perRegistry[j.registry]++
		out = append(out, j.name)
	}
	return out
}

// jobWaits reports whether j is suspended and waits for the admitter.
func jobWaits(j *batchv1.Job) bool {
	_, admitted := j.Annotations[AnnotationAdmitted]
	return j.Spec.Suspend != nil && *j.Spec.Suspend && !admitted
}

// jobRuns reports whether j holds a slot: not finished, not deleting, not
// suspended. This includes Jobs created before a cap was set.
func jobRuns(j *batchv1.Job) bool {
	return finished(j) == nil && j.DeletionTimestamp.IsZero() && (j.Spec.Suspend == nil || !*j.Spec.Suspend)
}

// AdmissionReconciler resumes the sync Jobs that wait for a free slot
// under a concurrency cap. It has one worker and runs on the leader only,
// so the count it works from has no concurrent writer.
type AdmissionReconciler struct {
	client.Client
	// APIReader lists Jobs past the cache, so a pass sees the Jobs it
	// resumed a moment ago and the Jobs the CronJob controller just made.
	APIReader client.Reader
	// Namespace is the operator namespace.
	Namespace string
	// MaxRunningJobs is the global cap, zero for none.
	MaxRunningJobs int32
}

// +kubebuilder:rbac:groups=batch,namespace=system,resources=jobs,verbs=get;list;watch;patch;delete
// +kubebuilder:rbac:groups=batch,namespace=system,resources=cronjobs,verbs=get;list;watch
// +kubebuilder:rbac:groups=mirror.tagwarden.dev,resources=clustermirrortargets,verbs=get;list;watch

// Reconcile is one admission pass over every sync Job.
func (r *AdmissionReconciler) Reconcile(ctx context.Context, _ ctrl.Request) (ctrl.Result, error) {
	var jobs batchv1.JobList
	if err := r.APIReader.List(ctx, &jobs, client.InNamespace(r.Namespace), client.HasLabels{LabelMirror}); err != nil {
		return ctrl.Result{}, err
	}
	var targets mirrorv1alpha1.ClusterMirrorTargetList
	if err := r.List(ctx, &targets); err != nil {
		return ctrl.Result{}, err
	}
	registryOf := make(map[string]string, len(targets.Items))
	for i := range targets.Items {
		registryOf[targetLabel(targets.Items[i].Name)] = registryKey(targets.Items[i].Spec.Registry)
	}

	var queue []queuedJob
	byName := map[string]*batchv1.Job{}
	for i := range jobs.Items {
		j := &jobs.Items[i]
		if finished(j) != nil || !j.DeletionTimestamp.IsZero() {
			continue
		}
		q := queuedJob{name: j.Name, registry: registryOf[j.Labels[LabelTarget]], created: j.CreationTimestamp.Time}
		switch {
		case jobRuns(j):
			q.running = true
		case jobWaits(j):
			if stale, err := r.stale(ctx, j); err != nil {
				return ctrl.Result{}, err
			} else if stale {
				if err := r.Delete(ctx, j, client.Preconditions{UID: &j.UID}, client.PropagationPolicy(metav1.DeletePropagationBackground)); client.IgnoreNotFound(err) != nil {
					return ctrl.Result{}, err
				}
				continue
			}
		default:
			// Suspended by hand after admission.
			continue
		}
		queue = append(queue, q)
		byName[j.Name] = j
	}

	todo := admit(queue, r.MaxRunningJobs, registryCaps(targets.Items))
	now := time.Now().UTC()
	for _, name := range todo {
		j := byName[name]
		patch := fmt.Sprintf(`{"metadata":{"annotations":{%q:%q}},"spec":{"suspend":false}}`, AnnotationAdmitted, now.Format(time.RFC3339))
		if err := r.Patch(ctx, j, client.RawPatch(types.MergePatchType, []byte(patch))); client.IgnoreNotFound(err) != nil {
			return ctrl.Result{}, err
		}
		queueWait.WithLabelValues(registryLabel(registryOf[j.Labels[LabelTarget]])).Observe(now.Sub(j.CreationTimestamp.Time).Seconds())
	}
	setQueueGauges(queue, todo)
	if len(queue)-countRunning(queue) > len(todo) {
		return ctrl.Result{RequeueAfter: admissionRetry}, nil
	}
	return ctrl.Result{}, nil
}

func countRunning(q []queuedJob) int {
	n := 0
	for _, j := range q {
		if j.running {
			n++
		}
	}
	return n
}

// stale reports whether a waiting Job should be deleted instead of
// resumed: its CronJob is gone or suspended (the mirror was deleted or
// suspended while the Job waited), or, for a scheduled Job, the CronJob
// now runs another sync image (an operator upgrade). The next tick makes a
// fresh Job. A sync-now or re-scan Job is not replaced for an image
// change, since nothing would create it again.
func (r *AdmissionReconciler) stale(ctx context.Context, j *batchv1.Job) (bool, error) {
	ref := metav1.GetControllerOf(j)
	if ref == nil || ref.Kind != "CronJob" {
		return false, nil
	}
	var cj batchv1.CronJob
	if err := r.Get(ctx, client.ObjectKey{Namespace: j.Namespace, Name: ref.Name}, &cj); err != nil {
		return apierrors.IsNotFound(err), client.IgnoreNotFound(err)
	}
	if cj.UID != ref.UID || cj.Spec.Suspend != nil && *cj.Spec.Suspend {
		return true, nil
	}
	if j.Annotations[AnnotationTrigger] != "" {
		return false, nil
	}
	return syncImageOf(&j.Spec.Template) != syncImageOf(&cj.Spec.JobTemplate.Spec.Template), nil
}

func syncImageOf(t *corev1.PodTemplateSpec) string {
	for _, c := range t.Spec.Containers {
		if c.Name == syncContainer {
			return c.Image
		}
	}
	return ""
}

// SetupWithManager watches Jobs, CronJobs and targets of the operator
// namespace and maps every event to the single pass.
func (r *AdmissionReconciler) SetupWithManager(mgr ctrl.Manager) error {
	all := handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Name: admissionKey}}}
	})
	return ctrl.NewControllerManagedBy(mgr).
		WithOptions(ctrlcontroller.Options{MaxConcurrentReconciles: 1}).
		Named("jobadmission").
		Watches(&batchv1.Job{}, all, builder.WithPredicates(predicate.NewPredicateFuncs(func(o client.Object) bool {
			_, ok := o.GetLabels()[LabelMirror]
			return ok
		}))).
		Watches(&batchv1.CronJob{}, all).
		Watches(&mirrorv1alpha1.ClusterMirrorTarget{}, all).
		Complete(r)
}
