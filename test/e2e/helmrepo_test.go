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
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/r-gawronski/tagwarden/test/utils"
)

const (
	chartsHost   = "charts.example.internal:5000"
	chartsIP     = "10.96.100.101"
	chartsTarget = "e2e-charts"
	helmConfig   = "application/vnd.cncf.helm.config.v1+json"
	helmChart    = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"
	helmProv     = "application/vnd.cncf.helm.chart.provenance.v1.prov"
)

// chartFile is one chart archive and its .prov, as the repository serves it.
type chartFile struct {
	name, version string
	tgz, prov     []byte
	// absolute makes the index name the chart by an absolute URL.
	absolute bool
}

func (c chartFile) file() string { return c.name + "-" + c.version + ".tgz" }
func (c chartFile) sum() string  { s := sha256.Sum256(c.tgz); return hex.EncodeToString(s[:]) }

// newChart builds a chart archive; a non-nil signer adds a .prov.
func newChart(chart, version string, signer *openpgp.Entity, absolute bool) chartFile {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	header := fmt.Sprintf("apiVersion: v2\nname: %s\nversion: %s\n", chart, version)
	body := header + "description: e2e chart\n"
	hdr := &tar.Header{Name: chart + "/Chart.yaml", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}
	Expect(tw.WriteHeader(hdr)).To(Succeed())
	_, err := tw.Write([]byte(body))
	Expect(err).NotTo(HaveOccurred())
	Expect(tw.Close()).To(Succeed())
	Expect(zw.Close()).To(Succeed())
	c := chartFile{name: chart, version: version, tgz: buf.Bytes(), absolute: absolute}
	if signer != nil {
		var out bytes.Buffer
		w, err := clearsign.Encode(&out, signer.PrivateKey, &packet.Config{Time: time.Now})
		Expect(err).NotTo(HaveOccurred())
		_, err = fmt.Fprintf(w, "%s\n...\nfiles:\n  %s: sha256:%s\n", header, c.file(), c.sum())
		Expect(err).NotTo(HaveOccurred())
		Expect(w.Close()).To(Succeed())
		c.prov = out.Bytes()
	}
	return c
}

func publicKeyring(e *openpgp.Entity) []byte {
	var b bytes.Buffer
	Expect(e.Serialize(&b)).To(Succeed())
	return b.Bytes()
}

// The helmrepo tests mirror charts from a static classic Helm repository that
// runs in e2e-infra and is reachable only through the proxy.
var _ = Describe("Helm repository mirroring", Ordered, Label("helmrepo"), func() {
	var (
		dstOpts []remote.Option
		dst     string
		files   map[string]chartFile
	)

	SetDefaultEventuallyTimeout(3 * time.Minute)
	SetDefaultEventuallyPollingInterval(2 * time.Second)

	target := func(entries ...string) []byte {
		return fmt.Appendf(nil, `{"apiVersion":"mirror.tagwarden.dev/v1alpha1","kind":"ClusterMirrorTarget",`+
			`"metadata":{"name":%q},"spec":{"registry":%q,"credentialsSecretRef":{"name":"target-push"},`+
			`"caBundleSecretRef":{"name":"e2e-ca"},`+
			`"proxy":{"httpsProxy":"http://proxy.e2e-infra.svc.cluster.local:3128",`+
			`"noProxy":["target.e2e-infra.svc.cluster.local"],"credentialsSecretRef":{"name":"proxy-auth"}},`+
			`"sourceCABundles":[{"registry":%q,"secretRef":{"name":"e2e-ca"}}],`+
			`"sourceVerification":[%s],"allowedSources":[%q],`+
			`"projects":[{"name":"mirror","namespaceSelector":{"matchLabels":{"e2e.tagwarden.dev/team":"true"}},`+
			`"allowRepositoryOverride":true}]}}`,
			chartsTarget, targetHost, chartsHost, strings.Join(entries, ","), chartsHost)
	}
	verification := func(prefix string) string {
		return fmt.Sprintf(`{"registry":%q,"repositoryPrefix":%q,"helmProvenance":`+
			`{"keyringSecretRef":{"name":"charts-keyring-a","key":"pubring.gpg"}}}`, chartsHost, prefix)
	}

	BeforeAll(func() {
		removeLeftovers()
		ca := newTestCA()
		deployInfra(ca)

		By("creating the signing keys and the charts")
		keyA, err := openpgp.NewEntity("e2e signer A", "", "a@example.internal", nil)
		Expect(err).NotTo(HaveOccurred())
		keyB, err := openpgp.NewEntity("e2e signer B", "", "b@example.internal", nil)
		Expect(err).NotTo(HaveOccurred())
		charts := []chartFile{
			newChart("signed", "1.0.0", keyA, false),
			newChart("signed", "1.1.0", keyA, true),
			newChart("forged", "1.0.0", keyB, false),
			newChart("unsigned", "1.0.0", nil, false),
		}
		files = map[string]chartFile{}
		binary := map[string][]byte{}
		var index strings.Builder
		index.WriteString("apiVersion: v1\nentries:\n")
		slices.SortFunc(charts, func(a, b chartFile) int { return strings.Compare(a.name, b.name) })
		for i, c := range charts {
			files[c.name+"-"+c.version] = c
			binary[c.file()] = c.tgz
			if c.prov != nil {
				binary[c.file()+".prov"] = c.prov
			}
			if i == 0 || charts[i-1].name != c.name {
				fmt.Fprintf(&index, "  %s:\n", c.name)
			}
			url := c.file()
			if c.absolute {
				url = "https://" + chartsHost + "/abs/" + c.file()
			}
			fmt.Fprintf(&index, "  - name: %s\n    version: %s\n    digest: %s\n    urls:\n    - %s\n",
				c.name, c.version, c.sum(), url)
		}
		binary["index.yaml"] = []byte(index.String())
		cm, err := json.Marshal(&corev1.ConfigMap{
			TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
			ObjectMeta: metav1.ObjectMeta{Name: "charts-files", Namespace: infraNamespace},
			BinaryData: binary,
		})
		Expect(err).NotTo(HaveOccurred())
		kubectlApply(cm)
		crt, key := ca.leaf("charts.example.internal")
		applySecret(infraNamespace, "charts-tls", corev1.SecretTypeTLS,
			map[string][]byte{corev1.TLSCertKey: crt, corev1.TLSPrivateKeyKey: key})
		applySecret(namespace, "charts-keyring-a", corev1.SecretTypeOpaque,
			map[string][]byte{"pubring.gpg": publicKeyring(keyA)})

		By("deploying the chart repository and pointing the proxy at it")
		infra, err := os.ReadFile("test/e2e/testdata/helmrepo-infra.yaml")
		Expect(err).NotTo(HaveOccurred())
		kubectlApply(infra)
		alias := fmt.Sprintf(`{"spec":{"template":{"spec":{"hostAliases":`+
			`[{"ip":%q,"hostnames":["charts.example.internal"]}]}}}}`, chartsIP)
		_, err = utils.Run(exec.Command("kubectl", "patch", "deployment", "proxy", "-n", infraNamespace,
			"--type", "strategic", "-p", alias))
		Expect(err).NotTo(HaveOccurred())
		_, err = utils.Run(exec.Command("kubectl", "rollout", "status", "deployment/proxy",
			"-n", infraNamespace, "--timeout=3m"))
		Expect(err).NotTo(HaveOccurred())
		_, err = utils.Run(exec.Command("kubectl", "wait", "deployment", "--all", "-n", infraNamespace,
			"--for=condition=Available", "--timeout=5m"))
		Expect(err).NotTo(HaveOccurred())

		By("creating the target with a keyring for signed, forged and unsigned")
		kubectlApply(target(verification("signed"), verification("forged"),
			verification("unsigned")))
		for _, c := range []string{"signed", "forged", "unsigned"} {
			kubectlApply(fmt.Appendf(nil, `{"apiVersion":"mirror.tagwarden.dev/v1alpha1","kind":"ArtifactMirror",`+
				`"metadata":{"name":"chart-%s","namespace":%q},"spec":{"targetRef":%q,"schedule":"0 0 1 1 *","type":"HelmRepo",`+
				`"source":{"registry":%q,"repository":%q},"target":{"project":"mirror","repository":"e2e/%s"},`+
				`"tags":{"semverRange":">=1.0.0"}}}`, c, e2eTeam, chartsTarget, chartsHost, c, c))
		}
		for _, c := range []string{"signed", "forged", "unsigned"} {
			Eventually(func(g Gomega) {
				g.Expect(meta.IsStatusConditionTrue(getMirror(g, e2eTeam, "chart-"+c).Status.Conditions, "Ready")).To(BeTrue())
			}).Should(Succeed(), "mirror chart-%s is not Ready", c)
		}
		dst = portForward("target")
		dstOpts = ca.remoteOpts(true)
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			dumpDiagnostics()
		}
	})

	repo := func(chart string) name.Repository {
		r, err := name.NewRepository(dst + "/mirror/e2e/" + chart)
		Expect(err).NotTo(HaveOccurred())
		return r
	}
	syncMessage := func(mirror string, status metav1.ConditionStatus, reason string) string {
		var msg string
		Eventually(func(g Gomega) {
			c := meta.FindStatusCondition(getMirror(g, e2eTeam, mirror).Status.Conditions, "Synced")
			g.Expect(c).NotTo(BeNil())
			g.Expect(c.Status).To(Equal(status))
			g.Expect(c.Reason).To(Equal(reason))
			msg = c.Message
		}).Should(Succeed())
		return msg
	}
	layers := func(chart, tag string) []v1.Descriptor {
		desc, err := remote.Get(repo(chart).Tag(tag), dstOpts...)
		Expect(err).NotTo(HaveOccurred())
		m, err := v1.ParseManifest(bytes.NewReader(desc.Manifest))
		Expect(err).NotTo(HaveOccurred())
		Expect(string(m.Config.MediaType)).To(Equal(helmConfig))
		return m.Layers
	}
	blobSum := func(chart string, d v1.Descriptor) string {
		l, err := remote.Layer(repo(chart).Digest(d.Digest.String()), dstOpts...)
		Expect(err).NotTo(HaveOccurred())
		rc, err := l.Compressed()
		Expect(err).NotTo(HaveOccurred())
		defer func() { _ = rc.Close() }()
		h := sha256.New()
		var buf bytes.Buffer
		_, err = buf.ReadFrom(rc)
		Expect(err).NotTo(HaveOccurred())
		h.Write(buf.Bytes())
		return hex.EncodeToString(h.Sum(nil))
	}

	It("mirrors signed charts with relative and absolute URLs, keeping the .prov", func() {
		runSync("chart-signed", "chart-signed-1", "Complete")
		syncMessage("chart-signed", metav1.ConditionTrue, "Synced")
		tags, err := remote.List(repo("signed"), dstOpts...)
		Expect(err).NotTo(HaveOccurred())
		Expect(tags).To(ConsistOf("1.0.0", "1.1.0"))
		for _, v := range []string{"1.0.0", "1.1.0"} {
			c := files["signed-"+v]
			ls := layers("signed", v)
			Expect(ls).To(HaveLen(2), "chart and .prov layer of %s", v)
			Expect(string(ls[0].MediaType)).To(Equal(helmChart))
			Expect(blobSum("signed", ls[0])).To(Equal(c.sum()), "chart bytes of %s", v)
			Expect(string(ls[1].MediaType)).To(Equal(helmProv))
			sum := sha256.Sum256(c.prov)
			Expect(blobSum("signed", ls[1])).To(Equal(hex.EncodeToString(sum[:])), ".prov bytes of %s", v)
		}
	})

	It("refuses a chart signed by a key that is not in the keyring", func() {
		runSync("chart-forged", "chart-forged-1", "Failed")
		Expect(syncMessage("chart-forged", metav1.ConditionFalse, "SyncFailed")).To(ContainSubstring("ProvenanceInvalid"))
		_, err := remote.List(repo("forged"), dstOpts...)
		Expect(err).To(HaveOccurred(), "the target must not hold the forged chart")
	})

	It("refuses an unsigned chart under a keyring and copies it without", func() {
		runSync("chart-unsigned", "chart-unsigned-1", "Failed")
		Expect(syncMessage("chart-unsigned", metav1.ConditionFalse, "SyncFailed")).To(ContainSubstring("ProvenanceMissing"))
		_, err := remote.List(repo("unsigned"), dstOpts...)
		Expect(err).To(HaveOccurred(), "the target must not hold the unsigned chart")

		By("dropping the keyring entry of the unsigned chart")
		kubectlApply(target(verification("signed"), verification("forged")))
		Eventually(func(g Gomega) {
			out, err := utils.Run(exec.Command("kubectl", "get", "cronjob", cronJobName(e2eTeam, "chart-unsigned"),
				"-n", namespace, "-o", `jsonpath={.spec.jobTemplate.spec.template.spec.volumes[*].name}`))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(out).NotTo(ContainSubstring("source-keyring"))
		}).Should(Succeed())
		runSync("chart-unsigned", "chart-unsigned-2", "Complete")
		syncMessage("chart-unsigned", metav1.ConditionTrue, "Synced")
		ls := layers("unsigned", "1.0.0")
		Expect(ls).To(HaveLen(1))
		Expect(blobSum("unsigned", ls[0])).To(Equal(files["unsigned-1.0.0"].sum()))
	})
})
