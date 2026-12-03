//go:build e2e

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

package e2e

import (
	"encoding/json"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	batchv1 "k8s.io/api/batch/v1"
	"k8s.io/apimachinery/pkg/api/meta"

	mirrorv1alpha1 "github.com/r-gawronski/tagwarden/api/v1alpha1"
	"github.com/r-gawronski/tagwarden/internal/controller"
	"github.com/r-gawronski/tagwarden/test/utils"
)

// A target allows one running sync Job per registry. Three mirrors get a
// sync-now request at once: the Jobs start suspended, and the manager
// resumes them one after the other.
var _ = Describe("Sync Job admission", Ordered, Label("admission"), func() {
	mirrors := []string{"cap-a", "cap-b", "cap-c"}

	SetDefaultEventuallyTimeout(5 * time.Minute)
	SetDefaultEventuallyPollingInterval(time.Second)

	BeforeAll(func() {
		removeLeftovers()
		ca := newTestCA()
		deployInfra(ca)

		srcRepo, err := name.NewRepository(portForward("source") + "/e2e/app")
		Expect(err).NotTo(HaveOccurred())
		pushRelease(srcRepo, "1.0.0", ca.remoteOpts(false))

		_, err = utils.Run(exec.Command("helm", "upgrade", helmRelease, "dist/chart", "--namespace", namespace,
			"--reuse-values", "-f", "test/e2e/testdata/values-admission.yaml", "--wait=legacy", "--timeout", "3m"))
		Expect(err).NotTo(HaveOccurred())
		for _, m := range mirrors {
			Eventually(func(g Gomega) {
				g.Expect(meta.IsStatusConditionTrue(getMirror(g, e2eTeam, m).Status.Conditions, "Ready")).To(BeTrue())
			}).Should(Succeed(), "mirror %s is not Ready", m)
		}
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			dumpDiagnostics()
		}
	})

	// syncJobs returns the sync Jobs of the three mirrors.
	syncJobs := func(g Gomega) []batchv1.Job {
		out, err := utils.Run(exec.Command("kubectl", "get", "jobs", "-n", namespace,
			"-l", controller.LabelMirror, "-o", "json"))
		g.Expect(err).NotTo(HaveOccurred())
		var list batchv1.JobList
		g.Expect(json.Unmarshal([]byte(out), &list)).To(Succeed())
		var jobs []batchv1.Job
		for _, j := range list.Items {
			for _, m := range mirrors {
				if strings.HasPrefix(j.Name, cronJobName(e2eTeam, m)) {
					jobs = append(jobs, j)
				}
			}
		}
		return jobs
	}
	running := func(j *batchv1.Job) bool {
		done := slices.ContainsFunc(j.Status.Conditions, func(c batchv1.JobCondition) bool {
			return (c.Type == batchv1.JobComplete || c.Type == batchv1.JobFailed) && c.Status == "True"
		})
		suspended := j.Spec.Suspend != nil && *j.Spec.Suspend
		return !suspended && !done
	}

	It("renders the Jobs of a capped registry suspended", func() {
		out, err := utils.Run(exec.Command("kubectl", "get", "cronjob", cronJobName(e2eTeam, "cap-a"), "-n", namespace,
			"-o", "jsonpath={.spec.jobTemplate.spec.suspend}"))
		Expect(err).NotTo(HaveOccurred())
		Expect(out).To(Equal("true"))
	})

	It("runs one Job at a time, queues the others and syncs every mirror", func() {
		stamp := time.Now().UTC().Format(time.RFC3339Nano)
		for _, m := range mirrors {
			_, err := utils.Run(exec.Command("kubectl", "annotate", "artifactmirror", m, "-n", e2eTeam,
				"--overwrite", mirrorv1alpha1.SyncNowAnnotation+"="+stamp))
			Expect(err).NotTo(HaveOccurred())
		}

		By("sampling the Jobs until every mirror is synced")
		var peak int
		Eventually(func(g Gomega) {
			jobs := syncJobs(g)
			n := 0
			for i := range jobs {
				if running(&jobs[i]) {
					n++
				}
			}
			peak = max(peak, n)
			for _, m := range mirrors {
				mm := getMirror(g, e2eTeam, m)
				c := meta.FindStatusCondition(mm.Status.Conditions, "Synced")
				g.Expect(c).NotTo(BeNil(), "mirror %s has no Synced condition", m)
				g.Expect(c.Reason).To(Equal("Synced"), "mirror %s", m)
			}
			g.Expect(jobs).To(HaveLen(len(mirrors)))
		}, 8*time.Minute, 500*time.Millisecond).Should(Succeed())
		Expect(peak).To(Equal(1), "at most one Job may run at once")

		By("checking that at least two mirrors waited and that the Event was recorded")
		events, err := utils.Run(exec.Command("kubectl", "get", "events", "-n", e2eTeam,
			"--field-selector", "reason=SyncQueued",
			"-o", "jsonpath={range .items[*]}{.involvedObject.name}{\"\\n\"}{end}"))
		Expect(err).NotTo(HaveOccurred())
		// The condition is gone once a Job runs, so the Events are the record.
		// The first Job can be reported for a moment before it is admitted.
		Expect(len(slices.Compact(slices.Sorted(slices.Values(strings.Fields(events)))))).To(BeNumerically(">=", 2),
			"mirrors with a SyncQueued Event: %s", events)

		By("checking that each Job was admitted after the previous one finished")
		jobs := syncJobs(Default)
		slices.SortFunc(jobs, func(a, b batchv1.Job) int {
			return strings.Compare(a.Annotations[controller.AnnotationAdmitted], b.Annotations[controller.AnnotationAdmitted])
		})
		var prevDone time.Time
		for i := range jobs {
			j := &jobs[i]
			admitted, err := time.Parse(time.RFC3339, j.Annotations[controller.AnnotationAdmitted])
			Expect(err).NotTo(HaveOccurred(), "Job %s has no admitted time", j.Name)
			Expect(admitted).To(BeTemporally(">=", prevDone), "Job %s started before the one before it finished", j.Name)
			Expect(j.Status.CompletionTime).NotTo(BeNil())
			prevDone = j.Status.CompletionTime.Time
		}
	})
})
