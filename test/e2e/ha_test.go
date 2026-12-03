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
	"os/exec"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/meta"

	mirrorv1alpha1 "github.com/r-gawronski/tagwarden/api/v1alpha1"
	"github.com/r-gawronski/tagwarden/test/utils"
)

// leaseName is the manager's LeaderElectionID.
const leaseName = "7cfdf066.tagwarden.dev"

// Two manager replicas: when the leader pod is deleted, the follower takes
// the Lease within the lease duration (LeaderElectionReleaseOnCancel) and
// handles a sync-now request.
var _ = Describe("High availability", Ordered, Label("ha"), func() {
	SetDefaultEventuallyTimeout(3 * time.Minute)
	SetDefaultEventuallyPollingInterval(time.Second)

	holder := func() (string, error) {
		out, err := utils.Run(exec.Command("kubectl", "get", "lease", leaseName, "-n", namespace,
			"-o", "jsonpath={.spec.holderIdentity}"))
		// holderIdentity is "<pod>_<uuid>".
		return strings.SplitN(strings.TrimSpace(out), "_", 2)[0], err
	}

	BeforeAll(func() {
		removeLeftovers()
		ca := newTestCA()
		deployInfra(ca)
		_, err := utils.Run(exec.Command("helm", "upgrade", helmRelease, "dist/chart", "--namespace", namespace,
			"--reuse-values", "-f", "test/e2e/testdata/values-mirrors.yaml",
			"--set", "manager.replicas=2", "--set", "manager.podDisruptionBudget.enabled=true",
			"--wait=legacy", "--timeout", "3m"))
		Expect(err).NotTo(HaveOccurred())
		Eventually(func(g Gomega) {
			g.Expect(meta.IsStatusConditionTrue(getMirror(g, e2eTeam, "app").Status.Conditions, "Ready")).To(BeTrue())
		}).Should(Succeed())
	})

	AfterAll(func() {
		_, err := utils.Run(exec.Command("helm", "upgrade", helmRelease, "dist/chart", "--namespace", namespace,
			"--reuse-values", "--set", "manager.replicas=1", "--set", "manager.podDisruptionBudget.enabled=false",
			"--wait=legacy", "--timeout", "3m"))
		Expect(err).NotTo(HaveOccurred())
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			dumpDiagnostics()
		}
	})

	It("hands the Lease to the follower and handles sync-now after the leader pod is deleted", func() {
		By("allowing one disruption")
		Eventually(func(g Gomega) {
			out, err := utils.Run(exec.Command("kubectl", "get", "pdb", "-n", namespace,
				"-o", "jsonpath={.items[0].status.disruptionsAllowed}"))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(out).To(Equal("1"))
		}).Should(Succeed())

		old, err := holder()
		Expect(err).NotTo(HaveOccurred())
		Expect(old).NotTo(BeEmpty())

		By("deleting the leader pod gracefully")
		_, err = utils.Run(exec.Command("kubectl", "delete", "pod", old, "-n", namespace, "--wait=false"))
		Expect(err).NotTo(HaveOccurred())
		Eventually(func(g Gomega) {
			now, err := holder()
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(now).NotTo(Or(BeEmpty(), Equal(old)))
		}, 15*time.Second).Should(Succeed(), "the Lease was not released and taken within 15s")

		By("requesting a sync")
		stamp := time.Now().UTC().Format(time.RFC3339Nano)
		_, err = utils.Run(exec.Command("kubectl", "annotate", "artifactmirror", "app", "-n", e2eTeam,
			"--overwrite", mirrorv1alpha1.SyncNowAnnotation+"="+stamp))
		Expect(err).NotTo(HaveOccurred())
		Eventually(func(g Gomega) {
			r := getMirror(g, e2eTeam, "app").Status.LastSyncRequest
			g.Expect(r).NotTo(BeNil())
			g.Expect(r.Value).To(Equal(stamp))
			g.Expect(r.Result).To(Equal(mirrorv1alpha1.SyncRequestStarted))
		}).Should(Succeed())
	})
})
