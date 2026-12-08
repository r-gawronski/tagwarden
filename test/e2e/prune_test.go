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
	"fmt"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	mirrorv1 "github.com/r-gawronski/tagwarden/api/v1"
)

// The prune test runs on every target registry: tag delete is the one
// operation whose support differs between them.
var _ = Describe("Prune", Ordered, Label("prune"), func() {
	var (
		ca               *testCA
		srcRepo, dstRepo name.Repository
		srcOpts, dstOpts []remote.Option
	)

	SetDefaultEventuallyTimeout(3 * time.Minute)
	SetDefaultEventuallyPollingInterval(2 * time.Second)

	BeforeAll(func() {
		removeLeftovers()
		ca = newTestCA()
		deployInfra(ca)

		var err error
		srcRepo, err = name.NewRepository(portForward("source") + "/e2e/prune")
		Expect(err).NotTo(HaveOccurred())
		dstRepo, err = name.NewRepository(portForward("target") + "/mirror/e2e/prune")
		Expect(err).NotTo(HaveOccurred())
		srcOpts, dstOpts = ca.remoteOpts(false), ca.remoteOpts(true)

		flavor := ""
		if e2eTarget == "harbor" {
			flavor = `"registryFlavor":"Harbor",`
		}
		kubectlApply(fmt.Appendf(nil, `{"apiVersion":"mirror.tagwarden.dev/v1","kind":"ClusterMirrorTarget",`+
			`"metadata":{"name":"e2e-prune"},"spec":{"registry":%q,%s"credentialsSecretRef":{"name":"target-push"},`+
			`"caBundleSecretRef":{"name":"e2e-ca"},`+
			`"proxy":{"httpsProxy":"http://proxy.e2e-infra.svc.cluster.local:3128",`+
			`"noProxy":["target.e2e-infra.svc.cluster.local"],"credentialsSecretRef":{"name":"proxy-auth"}},`+
			`"sourceCABundles":[{"registry":"source.example.internal:5000","secretRef":{"name":"e2e-ca"}}],`+
			`"allowedSources":["source.example.internal:5000"],`+
			`"projects":[{"name":"mirror","namespaceSelector":{"matchLabels":{"e2e.tagwarden.dev/team":"true"}},`+
			`"allowRepositoryOverride":true}]}}`, targetHost, flavor))
		kubectlApply(fmt.Appendf(nil, `{"apiVersion":"mirror.tagwarden.dev/v1","kind":"ArtifactMirror",`+
			`"metadata":{"name":"prune","namespace":%q},"spec":{"targetRef":"e2e-prune","schedule":"0 0 1 1 *",`+
			`"source":{"registry":"source.example.internal:5000","repository":"e2e/prune"},`+
			`"target":{"project":"mirror","repository":"e2e/prune"},"tags":{"keepLatest":1,"prune":true}}}`, e2eTeam))
		Eventually(func(g Gomega) {
			g.Expect(meta.IsStatusConditionTrue(getMirror(g, e2eTeam, "prune").Status.Conditions, "Ready")).To(BeTrue())
		}).Should(Succeed(), "mirror prune is not Ready")
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			dumpDiagnostics()
		}
	})

	It("prunes an owned tag that leaves keepLatest and keeps tags it did not create", func() {
		old := pushRelease(srcRepo, "1.1.0", srcOpts)
		runSync("prune", "prune-1", "Complete")
		Expect(listTargetTags(dstRepo, dstOpts)).To(ConsistOf("1.1.0"))

		By("pushing a tag the mirror does not own")
		manual := ociImage(types.OCIConfigJSON, randomLayer())
		Expect(remote.Write(dstRepo.Tag("manual"), manual, dstOpts...)).To(Succeed())

		pushRelease(srcRepo, "1.2.0", srcOpts)
		if e2eTarget == "registry2" {
			// registry:2 cannot delete a tag. The sync still completes, keeps the
			// tag and names the failed delete in the Synced message.
			runSync("prune", "prune-2", "Complete")
			Eventually(func(g Gomega) {
				c := meta.FindStatusCondition(getMirror(g, e2eTeam, "prune").Status.Conditions, "Synced")
				g.Expect(c).NotTo(BeNil())
				g.Expect(c.Message).To(ContainSubstring("1.1.0: prune failed, kept: DELETE "))
				g.Expect(c.Message).To(ContainSubstring("DIGEST_INVALID: provided digest did not match uploaded content"))
			}).Should(Succeed())
			Expect(listTargetTags(dstRepo, dstOpts)).To(ConsistOf("1.1.0", "1.2.0", "manual"))
			return
		}
		runSync("prune", "prune-2", "Complete")
		Eventually(func(g Gomega) {
			c := meta.FindStatusCondition(getMirror(g, e2eTeam, "prune").Status.Conditions, "Synced")
			g.Expect(c).NotTo(BeNil())
			g.Expect(c.Status).To(Equal(metav1.ConditionTrue))
			g.Expect(c.Message).To(ContainSubstring("pruned 1"))
		}).Should(Succeed())
		Expect(listTargetTags(dstRepo, dstOpts)).To(ConsistOf("1.2.0", "manual"))
		Expect(objectEvents(e2eTeam, "ArtifactMirror", "prune")).To(HaveKey(mirrorv1.EventReasonTagPruned))

		// The delete is by tag: the artifact stays on every backend that keeps it.
		if e2eTarget == "harbor" {
			_, err := remote.Head(dstRepo.Digest(old.String()), dstOpts...)
			Expect(err).NotTo(HaveOccurred(), "the digest of the pruned tag stays")
		}
	})
})
