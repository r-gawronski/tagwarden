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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/r-gawronski/tagwarden/test/utils"
)

const sourceRegistry = "source.example.internal:5000"

// Cosign verification (TW-2). The tests sign with ECDSA keys they generate
// and write the legacy .sig artifact with go-containerregistry, so no cosign
// binary is needed. They need no internet access.
var _ = Describe("Cosign signature verification", Ordered, Label("signatures"), func() {
	var (
		ca               *testCA
		srcHost, dstHost string
		srcOpts, dstOpts []remote.Option
		good, other      *ecdsa.PrivateKey
		digests          map[string]v1.Hash
	)

	SetDefaultEventuallyTimeout(3 * time.Minute)
	SetDefaultEventuallyPollingInterval(2 * time.Second)

	apply := func(manifest string) {
		cmd := exec.Command("kubectl", "apply", "-f", "-")
		cmd.Stdin = strings.NewReader(manifest)
		_, err := utils.Run(cmd)
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
	}
	publicPEM := func(k *ecdsa.PrivateKey) string {
		der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	type obj = map[string]any
	target := func(name string, trustedRoot obj, entries ...obj) string {
		spec := obj{
			"registry":             "target.e2e-infra.svc.cluster.local:5000",
			"credentialsSecretRef": obj{"name": "target-push"},
			"caBundleSecretRef":    obj{"name": "e2e-ca"},
			"proxy": obj{
				"httpsProxy":           "http://proxy.e2e-infra.svc.cluster.local:3128",
				"noProxy":              []string{"target.e2e-infra.svc.cluster.local"},
				"credentialsSecretRef": obj{"name": "proxy-auth"},
			},
			"sourceCABundles": []obj{{"registry": sourceRegistry, "secretRef": obj{"name": "e2e-ca"}}},
			"allowedSources":  []string{sourceRegistry},
			"projects": []obj{{
				"name":                    "sig",
				"namespaceSelector":       obj{"matchLabels": obj{"e2e.tagwarden.dev/team": "true"}},
				"allowRepositoryOverride": true,
			}},
			"sourceVerification": entries,
		}
		if trustedRoot != nil {
			spec["trustedRoot"] = trustedRoot
		}
		b, err := json.Marshal(obj{"apiVersion": "mirror.tagwarden.dev/v1alpha1", "kind": "ClusterMirrorTarget",
			"metadata": obj{"name": name}, "spec": spec})
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
		return string(b)
	}
	entry := func(prefix string, cosign obj) obj {
		return obj{"registry": sourceRegistry, "repositoryPrefix": prefix, "cosign": cosign}
	}
	keyEntry := func(prefix, action string, k *ecdsa.PrivateKey) obj {
		e := entry(prefix, obj{"keys": []obj{{"publicKey": publicPEM(k)}}})
		e["action"] = action
		return e
	}
	mirror := func(name, targetName, repo string) string {
		b, err := json.Marshal(obj{"apiVersion": "mirror.tagwarden.dev/v1alpha1", "kind": "ArtifactMirror",
			"metadata": obj{"name": name, "namespace": e2eTeam},
			"spec": obj{
				"targetRef": targetName, "schedule": "0 0 1 1 *",
				"source": obj{"registry": sourceRegistry, "repository": repo},
				"target": obj{"project": "sig", "repository": "e2e/" + name},
				"tags":   obj{"tags": []string{"1.0.0"}},
			}})
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
		return string(b)
	}
	condition := func(mirrorName string) func(g Gomega) *metav1.Condition {
		return func(g Gomega) *metav1.Condition {
			return meta.FindStatusCondition(getMirror(g, e2eTeam, mirrorName).Status.Conditions, "SignatureVerified")
		}
	}
	// seed pushes an image and, when signer is not nil, its legacy signature.
	seed := func(repo string, signer *ecdsa.PrivateKey) v1.Hash {
		r, err := name.NewRepository(srcHost + "/" + repo)
		Expect(err).NotTo(HaveOccurred())
		img := ociImage(types.OCIConfigJSON, randomLayer())
		Expect(remote.Write(r.Tag("1.0.0"), img, srcOpts...)).To(Succeed())
		d, err := img.Digest()
		Expect(err).NotTo(HaveOccurred())
		if signer != nil {
			signLegacyArtifact(r, d, signer, srcOpts)
		}
		return d
	}

	BeforeAll(func() {
		removeLeftovers()
		ca = newTestCA()
		deployInfra(ca)
		srcHost, dstHost = portForward("source"), portForward("target")
		srcOpts, dstOpts = ca.remoteOpts(false), ca.remoteOpts(true)
		var err error
		good, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		Expect(err).NotTo(HaveOccurred())
		other, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		Expect(err).NotTo(HaveOccurred())

		digests = map[string]v1.Hash{
			"signed":      seed("e2e/signed", good),
			"unsigned":    seed("e2e/unsigned", nil),
			"othersigner": seed("e2e/othersigner", other),
			"reported":    seed("e2e/reported", nil),
			"pubexp":      seed("e2e/pubexp", good),
			"certexp":     seed("e2e/certexp", nil),
		}

		By("a Block target, a Report target and a target whose trusted root is expired")
		root, err := os.ReadFile("internal/verify/testdata/public-good-trusted-root.json")
		Expect(err).NotTo(HaveOccurred())
		_, err = utils.Run(exec.Command("kubectl", "create", "secret", "generic", "e2e-trusted-root", "-n", namespace,
			"--from-literal=trusted_root.json="+string(root)))
		Expect(err).NotTo(HaveOccurred())
		past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
		apply(target("e2e-sig-block", nil, keyEntry("e2e/signed", "Block", good), keyEntry("e2e/unsigned", "Block", good),
			keyEntry("e2e/othersigner", "Block", good)))
		apply(target("e2e-sig-report", nil, keyEntry("e2e/reported", "Report", good)))
		apply(target("e2e-sig-expired",
			obj{"secretRef": obj{"name": "e2e-trusted-root"}, "notAfter": past},
			keyEntry("e2e/pubexp", "Block", good),
			entry("e2e/certexp", obj{"keyless": []obj{{
				"issuer": "https://issuer.example.com", "subject": "ci@example.com"}}}),
		))
		for _, m := range [][3]string{
			{"sig-signed", "e2e-sig-block", "e2e/signed"}, {"sig-unsigned", "e2e-sig-block", "e2e/unsigned"},
			{"sig-othersigner", "e2e-sig-block", "e2e/othersigner"}, {"sig-reported", "e2e-sig-report", "e2e/reported"},
			{"sig-pubexp", "e2e-sig-expired", "e2e/pubexp"}, {"sig-certexp", "e2e-sig-expired", "e2e/certexp"},
		} {
			apply(mirror(m[0], m[1], m[2]))
			Eventually(func(g Gomega) {
				g.Expect(meta.IsStatusConditionTrue(getMirror(g, e2eTeam, m[0]).Status.Conditions, "Ready")).To(BeTrue())
			}).Should(Succeed(), "mirror %s is not Ready", m[0])
		}
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			dumpDiagnostics()
		}
	})

	It("mirrors an image signed with a listed key", func() {
		runSync("sig-signed", "sig-signed-1", "Complete")
		Expect(headDigest(dstHost+"/sig/e2e/sig-signed:1.0.0", dstOpts)).To(Equal(digests["signed"]))
		Eventually(condition("sig-signed")).Should(And(
			HaveField("Status", metav1.ConditionTrue), HaveField("Reason", "Verified")))
	})

	It("refuses an unsigned image under Block and says why", func() {
		runSync("sig-unsigned", "sig-unsigned-1", "Complete")
		Expect(targetTags(dstHost, "sig/e2e/sig-unsigned", dstOpts)).NotTo(ContainElement("1.0.0"))
		Eventually(condition("sig-unsigned")).Should(And(
			HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "Unverified"),
			HaveField("Message", And(ContainSubstring("1.0.0@sha256:"), ContainSubstring("NoSignature")))))
		Eventually(func(g Gomega) {
			evs := objectEvents(e2eTeam, "ArtifactMirror", "sig-unsigned")["SignatureUnverified"]
			g.Expect(evs).To(HaveLen(1))
		}).Should(Succeed())
	})

	It("refuses an image signed by another key", func() {
		runSync("sig-othersigner", "sig-othersigner-1", "Complete")
		Expect(targetTags(dstHost, "sig/e2e/sig-othersigner", dstOpts)).NotTo(ContainElement("1.0.0"))
		Eventually(condition("sig-othersigner")).Should(And(
			HaveField("Reason", "Unverified"), HaveField("Message", ContainSubstring("InvalidSignature"))))
	})

	It("copies and reports under Report", func() {
		runSync("sig-reported", "sig-reported-1", "Complete")
		Expect(headDigest(dstHost+"/sig/e2e/sig-reported:1.0.0", dstOpts)).To(Equal(digests["reported"]))
		Eventually(condition("sig-reported")).Should(And(
			HaveField("Status", metav1.ConditionFalse), HaveField("Reason", "Reported")))
	})

	It("rejects keyless checks after notAfter while key checks keep working", func() {
		Eventually(func(g Gomega) {
			out, err := utils.Run(exec.Command("kubectl", "get", "clustermirrortarget", "e2e-sig-expired",
				"-o", `jsonpath={.status.conditions[?(@.type=="TrustedRootReady")].reason}`))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(out).To(Equal("Expired"))
		}).Should(Succeed())
		runSync("sig-pubexp", "sig-pubexp-1", "Complete")
		Expect(headDigest(dstHost+"/sig/e2e/sig-pubexp:1.0.0", dstOpts)).To(Equal(digests["pubexp"]))
		runSync("sig-certexp", "sig-certexp-1", "Complete")
		Expect(targetTags(dstHost, "sig/e2e/sig-certexp", dstOpts)).NotTo(ContainElement("1.0.0"))
	})

	It("does not let an ArtifactMirror carry verification fields", func() {
		cmd := exec.Command("kubectl", "apply", "-f", "-")
		cmd.Stdin = strings.NewReader(`{"apiVersion":"mirror.tagwarden.dev/v1alpha1","kind":"ArtifactMirror",` +
			`"metadata":{"name":"sig-off","namespace":"` + e2eTeam + `"},"spec":{"targetRef":"e2e-sig-block",` +
			`"schedule":"0 0 1 1 *","source":{"registry":"` + sourceRegistry + `","repository":"e2e/unsigned"},` +
			`"target":{"project":"sig","repository":"e2e/sig-off"},"verification":{"action":"Report"}}}`)
		_, err := utils.Run(cmd)
		Expect(err).To(MatchError(And(
			ContainSubstring("strict decoding error: unknown field"), ContainSubstring("spec.verification"))))
	})
})

// signLegacyArtifact pushes the cosign sha256-<hex>.sig tag of d: one
// simplesigning layer with an ECDSA signature in its annotation.
func signLegacyArtifact(repo name.Repository, d v1.Hash, k *ecdsa.PrivateKey, opts []remote.Option) {
	payload := []byte(`{"critical":{"identity":{"docker-reference":"example.internal/app"},` +
		`"image":{"docker-manifest-digest":"` + d.String() + `"},"type":"cosign container image signature"},"optional":null}`)
	sum := sha256.Sum256(payload)
	sig, err := ecdsa.SignASN1(rand.Reader, k, sum[:])
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
	base := mutate.ConfigMediaType(mutate.MediaType(empty.Image, types.OCIManifestSchema1), types.OCIConfigJSON)
	img, err := mutate.Append(base, mutate.Addendum{
		Layer:       static.NewLayer(payload, "application/vnd.dev.cosign.simplesigning.v1+json"),
		Annotations: map[string]string{"dev.cosignproject.cosign/signature": base64.StdEncoding.EncodeToString(sig)},
	})
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
	ExpectWithOffset(1, remote.Write(repo.Tag(d.Algorithm+"-"+d.Hex+".sig"), img, opts...)).To(Succeed())
}
