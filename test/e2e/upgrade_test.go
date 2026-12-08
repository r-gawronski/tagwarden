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
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	mirrorv1 "github.com/r-gawronski/tagwarden/api/v1"
	"github.com/r-gawronski/tagwarden/test/utils"
)

const (
	// upgradeLabel selects this spec alone; the suite then skips the HEAD install.
	upgradeLabel = "upgrade"
	// releasedChart is the published chart. The released image is the chart's
	// appVersion on releasedImageRepo.
	releasedChart     = "oci://ghcr.io/r-gawronski/charts/tagwarden"
	releasedImageRepo = "ghcr.io/r-gawronski/tagwarden"
	upgradeValues     = "test/e2e/testdata/upgrade-values.yaml"
)

var chartVersionRE = regexp.MustCompile(`(?m)^version:\s*"?([^"\s]+)"?\s*$`)

// releasedChartVersion is E2E_UPGRADE_FROM, or the newest final release.
// Helm picks the highest non-prerelease tag when no version is given, so the
// test follows the latest published release without a pinned variable that
// the release workflow would have to bump.
func releasedChartVersion() string {
	if v := os.Getenv("E2E_UPGRADE_FROM"); v != "" {
		return v
	}
	out, err := utils.Run(exec.Command("helm", "show", "chart", releasedChart))
	Expect(err).NotTo(HaveOccurred(), "Failed to resolve the latest released chart")
	m := chartVersionRE.FindStringSubmatch(out)
	Expect(m).NotTo(BeNil(), "no version in:\n%s", out)
	return m[1]
}

// getObj reads one object with kubectl into its API type.
func getObj[T any](g Gomega, args ...string) *T {
	out, err := utils.RunOut(exec.Command("kubectl", append([]string{"get", "-o", "json"}, args...)...))
	g.Expect(err).NotTo(HaveOccurred())
	var o T
	g.Expect(json.Unmarshal([]byte(out), &o)).To(Succeed())
	return &o
}

func specJSON(v any) string {
	b, err := json.Marshal(v)
	Expect(err).NotTo(HaveOccurred())
	return string(b)
}

// removeRelease starts from a cluster without the operator, its kept CRDs
// (which a re-run would otherwise hand to the released chart) and the test
// namespaces. The objects go first, while the controller can still remove
// their finalizers.
func removeRelease() {
	By("removing an earlier release, its CRDs and the test namespaces")
	crds := []string{"artifactmirrors", "clustermirrortargets", "vulnerabilityexceptions"}
	for i := range crds {
		crds[i] += ".mirror.tagwarden.dev"
	}
	for _, crd := range crds {
		if _, err := utils.Run(exec.Command("kubectl", "get", "crd", crd)); err == nil {
			_, err := utils.Run(exec.Command("kubectl", "delete", crd, "--all", "-A", "--wait", "--timeout=3m"))
			Expect(err).NotTo(HaveOccurred())
		}
	}
	for _, args := range [][]string{
		{"helm", "uninstall", helmRelease, "-n", namespace, "--ignore-not-found", "--wait"},
		append([]string{"kubectl", "delete", "crd", "--ignore-not-found", "--wait"}, crds...),
		{"kubectl", "delete", "namespace", namespace, infraNamespace, e2eTeam, e2eOther, "--ignore-not-found", "--wait"},
	} {
		_, err := utils.Run(exec.Command(args[0], args[1:]...))
		Expect(err).NotTo(HaveOccurred())
	}
}

// The upgrade test installs the last published release, lets its mirrors
// sync, upgrades to the chart and image of this checkout and checks that the
// stored objects survive and keep syncing.
var _ = Describe("Upgrade from the last release", Ordered, Label(upgradeLabel), func() {
	var (
		srcRepo, dstRepo, chartSrc, chartDst name.Repository
		srcOpts, dstOpts                     []remote.Option
		from                                 string
		before                               map[string]string
		// pending counts the CRDs that still store v1alpha1 before the upgrade:
		// 3 for a release before v1 storage, 0 after it.
		pending int
	)

	SetDefaultEventuallyTimeout(3 * time.Minute)
	SetDefaultEventuallyPollingInterval(2 * time.Second)

	cidrs := func() string {
		b, err := json.Marshal(deniedCIDRs)
		Expect(err).NotTo(HaveOccurred())
		return string(b)
	}

	// specs returns the spec of every object the test created, by kind/name.
	specs := func(g Gomega) map[string]string {
		return map[string]string{
			"target":  specJSON(getObj[mirrorv1.ClusterMirrorTarget](g, "clustermirrortarget", "e2e-upgrade").Spec),
			"app":     specJSON(getMirror(g, e2eTeam, "app").Spec),
			"chart":   specJSON(getMirror(g, e2eTeam, "chart").Spec),
			"kubectl": specJSON(getMirror(g, e2eTeam, "kubectl-app").Spec),
			"exception": specJSON(
				getObj[mirrorv1.VulnerabilityException](g, "vulnerabilityexception", "e2e-upgrade").Spec),
		}
	}

	expectAllReady := func() {
		EventuallyWithOffset(1, func(g Gomega) {
			t := getObj[mirrorv1.ClusterMirrorTarget](g, "clustermirrortarget", "e2e-upgrade")
			g.Expect(meta.IsStatusConditionTrue(t.Status.Conditions, "Ready")).To(BeTrue(), "target Ready")
			for _, m := range []string{"app", "chart", "kubectl-app"} {
				g.Expect(meta.IsStatusConditionTrue(getMirror(g, e2eTeam, m).Status.Conditions, "Ready")).
					To(BeTrue(), "mirror %s Ready", m)
			}
			e := getObj[mirrorv1.VulnerabilityException](g, "vulnerabilityexception", "e2e-upgrade")
			g.Expect(meta.IsStatusConditionTrue(e.Status.Conditions, "Active")).To(BeTrue(), "exception Active")
		}).Should(Succeed())
	}

	expectSynced := func(mirror string, after *metav1.Time) {
		EventuallyWithOffset(1, func(g Gomega) {
			m := getMirror(g, e2eTeam, mirror)
			c := meta.FindStatusCondition(m.Status.Conditions, "Synced")
			g.Expect(c).NotTo(BeNil())
			g.Expect(c.Status).To(Equal(metav1.ConditionTrue), "Synced: %s", c.Message)
			g.Expect(m.Status.LastSyncTime).NotTo(BeNil())
			if after != nil {
				g.Expect(m.Status.LastSyncTime.After(after.Time)).To(BeTrue(), "no sync after the upgrade yet")
			}
		}, 8*time.Minute).Should(Succeed())
	}

	syncNow := func(mirror string) {
		_, err := utils.Run(exec.Command("kubectl", "annotate", "artifactmirror", mirror, "-n", e2eTeam,
			"--overwrite", "tagwarden.dev/sync-now="+time.Now().UTC().Format(time.RFC3339Nano)))
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
	}

	pushChart := func(tag string) {
		c := newChart("demo", tag, nil, false)
		img := ociImage(helmConfig, static.NewLayer(c.tgz, helmChart))
		ExpectWithOffset(1, remote.Write(chartSrc.Tag(tag), img, srcOpts...)).To(Succeed())
	}

	BeforeAll(func() {
		removeRelease()
		createOperatorNamespace()
		ca := newTestCA()
		deployInfra(ca)

		By("seeding the source with an image and a chart")
		var err error
		srcPort := portForward("source")
		dstPort := portForward("target")
		srcRepo, err = name.NewRepository(srcPort + "/e2e/app")
		Expect(err).NotTo(HaveOccurred())
		dstRepo, err = name.NewRepository(dstPort + "/mirror/e2e/app")
		Expect(err).NotTo(HaveOccurred())
		chartSrc, err = name.NewRepository(srcPort + "/e2e/charts/demo")
		Expect(err).NotTo(HaveOccurred())
		chartDst, err = name.NewRepository(dstPort + "/mirror/e2e/charts/demo")
		Expect(err).NotTo(HaveOccurred())
		srcOpts, dstOpts = ca.remoteOpts(false), ca.remoteOpts(true)
		pushRelease(srcRepo, "1.0.0", srcOpts)
		pushRelease(srcRepo, "1.1.0", srcOpts)
		pushChart("0.1.0")
		pushChart("0.2.0")

		from = releasedChartVersion()
		By("installing the released chart " + from)
		released := func(verb string, extra ...string) {
			args := append([]string{verb, helmRelease, releasedChart, "--version", from, "--namespace", namespace,
				"--set", "manager.image.repository=" + releasedImageRepo,
				"--set-json", "deniedCIDRs=" + cidrs(), "--wait=legacy", "--timeout", "5m"}, extra...)
			_, err := utils.Run(exec.Command("helm", args...))
			Expect(err).NotTo(HaveOccurred(), "Failed to %s the released chart", verb)
		}
		released("install")
		// The chart renders targets and mirrors only once its CRDs are served.
		By("adding the targets and mirrors with a second helm upgrade")
		released("upgrade", "-f", upgradeValues)

		By("creating a mirror with kubectl, outside Helm")
		kubectlApply([]byte(fmt.Sprintf(`{"apiVersion":"mirror.tagwarden.dev/v1alpha1","kind":"ArtifactMirror",`+
			`"metadata":{"name":"kubectl-app","namespace":%q},"spec":{"targetRef":"e2e-upgrade",`+
			`"schedule":"0 0 1 1 *","source":{"registry":"source.example.internal:5000","repository":"e2e/app"},`+
			`"target":{"project":"mirror","repository":"e2e/kubectl-app"},"tags":{"keepLatest":2}}}`, e2eTeam)))

		By("creating a VulnerabilityException")
		kubectlApply([]byte(fmt.Sprintf(`{"apiVersion":"mirror.tagwarden.dev/v1alpha1","kind":"VulnerabilityException",`+
			`"metadata":{"name":"e2e-upgrade"},"spec":{"targetRef":"e2e-upgrade","namespaces":[%q],`+
			`"repository":"docker.io/library/nginx","vulnerabilities":["CVE-2026-0001"],`+
			`"expires":%q,"approvedBy":"e2e","reason":"upgrade e2e"}}`,
			e2eTeam, time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339))))
	})

	AfterAll(func() {
		if cache := os.Getenv("KUBECACHEDIR"); cache != "" {
			_ = os.RemoveAll(cache)
			_ = os.Unsetenv("KUBECACHEDIR")
		}
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			dumpDiagnostics()
		}
	})

	AfterAll(func() {
		_, _ = utils.Run(exec.Command("kubectl", "delete", "vulnerabilityexception", "e2e-upgrade", "--ignore-not-found"))
	})

	It("syncs the image and the chart with the released version", func() {
		expectAllReady()
		runSync("app", "app-before", "Complete")
		runSync("chart", "chart-before", "Complete")
		expectSynced("app", nil)
		expectSynced("chart", nil)
		tags, err := remote.List(dstRepo, dstOpts...)
		Expect(err).NotTo(HaveOccurred())
		Expect(tags).To(ConsistOf("1.0.0", "1.1.0"))
		tags, err = remote.List(chartDst, dstOpts...)
		Expect(err).NotTo(HaveOccurred())
		Expect(tags).To(ConsistOf("0.1.0", "0.2.0"))
		Eventually(func(g Gomega) { before = specs(g) }).Should(Succeed())
	})

	var upgradedAt time.Time
	It("upgrades to the chart and image of this checkout", func() {
		for _, crd := range []string{"clustermirrortargets", "artifactmirrors", "vulnerabilityexceptions"} {
			out, err := utils.RunOut(exec.Command("kubectl", "get", "crd", crd+".mirror.tagwarden.dev",
				"-o", "jsonpath={.status.storedVersions}"))
			Expect(err).NotTo(HaveOccurred())
			if strings.Contains(out, "v1alpha1") {
				pending++
			}
		}
		upgradedAt = time.Now()
		repo, tag, _ := strings.Cut(managerImage, ":")
		By("upgrading with the same values and the new image")
		_, err := utils.Run(exec.Command("helm", "upgrade", helmRelease, "dist/chart", "--namespace", namespace,
			"-f", upgradeValues,
			"--set", "manager.image.repository="+repo, "--set", "manager.image.tag="+tag,
			"--set-json", "deniedCIDRs="+cidrs(),
			"--wait=legacy", "--timeout", "5m"))
		Expect(err).NotTo(HaveOccurred(), "Failed to upgrade the chart")
		_, err = utils.Run(exec.Command("kubectl", "rollout", "status", "deploy", "-n", namespace,
			"-l", "control-plane=controller-manager", "--timeout=3m"))
		Expect(err).NotTo(HaveOccurred())
		// kubectl cached the discovery of the old CRDs, which knew only
		// v1alpha1. A fresh cache makes it pick v1 like a user's next call.
		cache, err := os.MkdirTemp("", "kubecache")
		Expect(err).NotTo(HaveOccurred())
		Expect(os.Setenv("KUBECACHEDIR", cache)).To(Succeed())
	})

	It("upgrades the CRDs", func() {
		for _, crd := range []string{"clustermirrortargets", "artifactmirrors", "vulnerabilityexceptions"} {
			full := crd + ".mirror.tagwarden.dev"
			rendered, err := utils.Run(exec.Command("helm", "template", helmRelease, "dist/chart",
				"--namespace", namespace, "--set-json", "deniedCIDRs="+cidrs(),
				"--show-only", "templates/crd/"+full+".yaml"))
			Expect(err).NotTo(HaveOccurred())
			var want struct {
				Spec struct {
					Versions []any `json:"versions"`
				} `json:"spec"`
			}
			Expect(yaml.Unmarshal([]byte(rendered), &want)).To(Succeed())

			out, err := utils.RunOut(exec.Command("kubectl", "get", "crd", full, "-o", "json"))
			Expect(err).NotTo(HaveOccurred())
			var got struct {
				Spec struct {
					Versions []any `json:"versions"`
				} `json:"spec"`
			}
			Expect(json.Unmarshal([]byte(out), &got)).To(Succeed())
			Expect(got.Spec.Versions).To(Equal(want.Spec.Versions), "%s is not the CRD of this checkout", full)
			// storedVersions is checked below, once the manager has had time to
			// rewrite the objects: it can already be [v1] here.
		}
	})

	It("keeps the objects readable, unchanged and Ready", func() {
		expectAllReady()
		Eventually(func(g Gomega) { g.Expect(specs(g)).To(Equal(before)) }).Should(Succeed())
	})

	It("reads every object the same through v1 and v1alpha1, and warns on v1alpha1", func() {
		const group = ".mirror.tagwarden.dev"
		for _, o := range []struct {
			kind, name, ns string
		}{
			{"clustermirrortarget", "e2e-upgrade", ""},
			{"vulnerabilityexception", "e2e-upgrade", ""},
			{"artifactmirror", "app", e2eTeam},
			{"artifactmirror", "kubectl-app", e2eTeam},
		} {
			args := func(version string) []string {
				a := []string{"get", o.kind + "." + version + group, o.name}
				if o.ns != "" {
					a = append(a, "-n", o.ns)
				}
				return a
			}
			spec := func(version string) string {
				out, err := utils.Run(exec.Command("kubectl", append(args(version), "-o", "jsonpath={.spec}")...))
				Expect(err).NotTo(HaveOccurred())
				// The deprecation warning goes to stderr, which Run merges.
				if i := strings.Index(out, "{"); i >= 0 {
					out = out[i:]
				}
				return out
			}
			Expect(spec("v1alpha1")).To(Equal(spec("v1")), "%s/%s", o.kind, o.name)

			out, err := utils.Run(exec.Command("kubectl", append(args("v1alpha1"), "-o", "name")...))
			Expect(err).NotTo(HaveOccurred())
			Expect(out).To(ContainSubstring("mirror.tagwarden.dev/v1alpha1 is deprecated, use mirror.tagwarden.dev/v1"))
			out, err = utils.Run(exec.Command("kubectl", append(args("v1"), "-o", "name")...))
			Expect(err).NotTo(HaveOccurred())
			Expect(out).NotTo(ContainSubstring("deprecated"))
		}
	})

	It("rewrites the stored objects in v1 and records it", func() {
		for _, crd := range []string{"clustermirrortargets", "artifactmirrors", "vulnerabilityexceptions"} {
			full := crd + ".mirror.tagwarden.dev"
			Eventually(func(g Gomega) {
				out, err := utils.RunOut(exec.Command("kubectl", "get", "crd", full, "-o", "jsonpath={.status.storedVersions}"))
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(out).To(Equal(`["v1"]`))
			}, 5*time.Minute, 5*time.Second).Should(Succeed(), full)
		}
		out, err := utils.Run(exec.Command("kubectl", "logs", "-n", namespace, "-l", "control-plane=controller-manager",
			"--since-time", upgradedAt.UTC().Format(time.RFC3339), "--tail=-1"))
		Expect(err).NotTo(HaveOccurred())
		Expect(strings.Count(out, "Recorded storage version v1")).To(Equal(pending), "manager log:\n%s", out)
		// Only the RBAC resourceNames of the chart's ClusterRole are proven by a real API server.
		Expect(strings.ToLower(out)).NotTo(ContainSubstring("forbidden"))
		expectAllReady()
	})

	It("keeps syncing after the upgrade", func() {
		By("publishing a new tag of the image and of the chart")
		pushRelease(srcRepo, "1.2.0", srcOpts)
		pushChart("0.3.0")

		cutoff := metav1.NewTime(upgradedAt)
		syncNow("app")
		syncNow("chart")
		syncNow("kubectl-app")
		expectSynced("kubectl-app", &cutoff)
		expectSynced("app", &cutoff)
		expectSynced("chart", &cutoff)

		tags, err := remote.List(dstRepo, dstOpts...)
		Expect(err).NotTo(HaveOccurred())
		// Prune is off, so the older tags stay.
		Expect(tags).To(ContainElements("1.1.0", "1.2.0"))
		tags, err = remote.List(chartDst, dstOpts...)
		Expect(err).NotTo(HaveOccurred())
		Expect(tags).To(ContainElements("0.2.0", "0.3.0"))
	})

	It("logs no controller errors after the upgrade", func() {
		out, err := utils.Run(exec.Command("kubectl", "logs", "-n", namespace, "-l", "control-plane=controller-manager",
			"--since-time", upgradedAt.UTC().Format(time.RFC3339), "--tail=-1"))
		Expect(err).NotTo(HaveOccurred())
		var errs []string
		for l := range strings.SplitSeq(out, "\n") {
			if strings.Contains(l, `"level":"error"`) || strings.Contains(l, "\tERROR\t") {
				errs = append(errs, l)
			}
		}
		Expect(errs).To(BeEmpty(), "controller errors:\n%s", strings.Join(errs, "\n"))
	})
})
