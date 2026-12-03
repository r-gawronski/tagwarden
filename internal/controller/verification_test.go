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
	"bytes"
	"fmt"
	"os"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	mirrorv1alpha1 "github.com/r-gawronski/tagwarden/api/v1alpha1"
	"github.com/r-gawronski/tagwarden/internal/syncspec"
	"github.com/r-gawronski/tagwarden/internal/verify"
)

const rootFixture = "../verify/testdata/public-good-trusted-root.json"

func keylessEntry(prefix string) mirrorv1alpha1.SourceVerification {
	return mirrorv1alpha1.SourceVerification{
		Registry: ghcrRegistry, RepositoryPrefix: prefix,
		Cosign: &mirrorv1alpha1.CosignPolicy{
			Keyless: []mirrorv1alpha1.KeylessIdentity{{Issuer: "https://token.actions.githubusercontent.com", SubjectRegExp: `^https://github\.com/example-org/`}},
			Keys:    []mirrorv1alpha1.CosignPublicKey{{PublicKey: testPEMKey}},
		},
	}
}

func rootSecret(name string, data []byte) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: operatorNamespace},
		Data:       map[string][]byte{"trusted_root.json": data},
	}
}

var _ = Describe("cosign verification policy", func() {
	var root []byte
	BeforeEach(func() {
		var err error
		root, err = os.ReadFile(rootFixture)
		Expect(err).NotTo(HaveOccurred())
	})

	notAfter := func(d time.Duration) *mirrorv1alpha1.TrustedRootRef {
		return &mirrorv1alpha1.TrustedRootRef{
			SecretRef: mirrorv1alpha1.TrustedRootSecretKeyRef{Name: "tgt-root-root", Key: "trusted_root.json"},
			NotAfter:  metav1.NewTime(time.Now().Add(d)),
		}
	}

	It("needs a trusted root Secret that exists and parses", func() {
		const name = "tgt-root"
		for _, s := range targetSecrets(name) {
			Expect(k8sClient.Create(ctx, s)).To(Succeed())
			DeferCleanup(k8sClient.Delete, ctx, s)
		}
		t := newTarget(name)
		t.Spec.TrustedRoot = notAfter(24 * time.Hour)
		t.Spec.SourceVerification = []mirrorv1alpha1.SourceVerification{keylessEntry("")}
		Expect(k8sClient.Create(ctx, t)).To(Succeed())
		DeferCleanup(k8sClient.Delete, ctx, t)
		Eventually(targetCondition(name, ConditionTrustedRootReady)).Should(And(
			HaveField("Status", metav1.ConditionFalse), HaveField("Reason", ReasonSecretNotFound)))
		Eventually(func() *metav1.Condition { return targetReady(name) }).Should(HaveField("Reason", ReasonSecretNotFound))

		s := rootSecret("tgt-root-root", []byte(`{"not":"a root"}`))
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(k8sClient.Delete, ctx, s)
		Eventually(func() *metav1.Condition { return targetReady(name) }).Should(And(
			HaveField("Reason", ReasonInvalidSecret), HaveField("Message", ContainSubstring("not a Sigstore trusted root"))))

		s.Data["trusted_root.json"] = root
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		Eventually(func() *metav1.Condition { return targetReady(name) }).Should(HaveField("Status", metav1.ConditionTrue))
		Eventually(targetCondition(name, ConditionTrustedRootReady)).Should(And(
			HaveField("Status", metav1.ConditionTrue), HaveField("Message", ContainSubstring("accepted until"))))
	})

	It("reports an expired root and keeps the target Ready for key-only checks", func() {
		const name = "tgt-root-old"
		createReadyTargetWith(name, append(targetSecrets(name), rootSecret(name+"-root", root)), func(t *mirrorv1alpha1.ClusterMirrorTarget) {
			t.Spec.TrustedRoot = notAfter(-time.Hour)
			t.Spec.TrustedRoot.SecretRef.Name = name + "-root"
			t.Spec.SourceVerification = []mirrorv1alpha1.SourceVerification{keylessEntry("")}
		})
		DeferCleanup(func() {
			Expect(k8sClient.Delete(ctx, &mirrorv1alpha1.ClusterMirrorTarget{ObjectMeta: metav1.ObjectMeta{Name: name}})).To(Succeed())
		})
		Eventually(targetCondition(name, ConditionTrustedRootReady)).Should(And(
			HaveField("Status", metav1.ConditionFalse), HaveField("Reason", ReasonExpired),
			HaveField("Message", ContainSubstring("key-based verification keeps working"))))
		Expect(targetReady(name)).To(HaveField("Status", metav1.ConditionTrue))
	})

	It("refuses a key that is not a public key and an expression over the program cap", func() {
		for name, mutate := range map[string]func(*mirrorv1alpha1.CosignPolicy){
			"tgt-pol-key": func(p *mirrorv1alpha1.CosignPolicy) {
				p.Keys = []mirrorv1alpha1.CosignPublicKey{{PublicKey: "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"}}
			},
			"tgt-pol-re": func(p *mirrorv1alpha1.CosignPolicy) {
				p.Keyless[0].SubjectRegExp = "^((((a|b){5}){5}){5}){5}$"
			},
		} {
			for _, s := range targetSecrets(name) {
				Expect(k8sClient.Create(ctx, s)).To(Succeed())
				DeferCleanup(k8sClient.Delete, ctx, s)
			}
			s := rootSecret(name+"-root", root)
			Expect(k8sClient.Create(ctx, s)).To(Succeed())
			DeferCleanup(k8sClient.Delete, ctx, s)
			t := newTarget(name)
			t.Spec.TrustedRoot = notAfter(time.Hour)
			t.Spec.TrustedRoot.SecretRef.Name = name + "-root"
			e := keylessEntry("")
			mutate(e.Cosign)
			t.Spec.SourceVerification = []mirrorv1alpha1.SourceVerification{e}
			Expect(k8sClient.Create(ctx, t)).To(Succeed())
			DeferCleanup(k8sClient.Delete, ctx, t)
			Eventually(func() *metav1.Condition { return targetReady(name) }).Should(And(
				HaveField("Status", metav1.ConditionFalse), HaveField("Reason", ReasonInvalidVerificationPolicy)))
		}
	})

	Describe("on a mirror", func() {
		var name string
		specOf := func(m *mirrorv1alpha1.ArtifactMirror) syncspec.Spec {
			var cm corev1.ConfigMap
			ExpectWithOffset(1, k8sClient.Get(ctx, objectKey(m), &cm)).To(Succeed())
			s, err := syncspec.Decode(bytes.NewReader([]byte(cm.Data[specKey])))
			ExpectWithOffset(1, err).NotTo(HaveOccurred())
			return s
		}
		BeforeEach(func() {
			name = fmt.Sprintf("tgt-verify-%d", GinkgoParallelProcess()*100+CurrentSpecReport().LeafNodeLocation.LineNumber%100)
			t := createReadyTargetWith(name, append(targetSecrets(name), rootSecret(name+"-root", root), keyringSecret(name+"-ring")), func(t *mirrorv1alpha1.ClusterMirrorTarget) {
				t.Spec.TrustedRoot = notAfter(24 * time.Hour)
				t.Spec.TrustedRoot.SecretRef.Name = name + "-root"
				t.Spec.AllowedSources = []mirrorv1alpha1.RegistryHost{ghcrRegistry, k8sHost}
				t.Spec.SourceVerification = []mirrorv1alpha1.SourceVerification{
					keylessEntry("example-org"),
					{Registry: ghcrRegistry, RepositoryPrefix: "example-org/legacy", Cosign: &mirrorv1alpha1.CosignPolicy{
						Keys: []mirrorv1alpha1.CosignPublicKey{{PublicKey: testPEMKey}}}, Action: mirrorv1alpha1.VerificationActionReport},
					{Registry: k8sHost, HelmProvenance: &mirrorv1alpha1.HelmProvenance{
						KeyringSecretRef: mirrorv1alpha1.KeyringSecretKeyRef{Name: name + "-ring", Key: keyringKey}}},
				}
			})
			DeferCleanup(k8sClient.Delete, ctx, t)
		})
		mirrorOf := func(mname, registry, repo string) *mirrorv1alpha1.ArtifactMirror {
			m := newMirror(teamA, mname)
			m.Spec.TargetRef = name
			m.Spec.Source = mirrorv1alpha1.Source{Registry: mirrorv1alpha1.RegistryHost(registry), Repository: repo}
			m.Spec.Target.Repository = "ver/" + mname
			return m
		}

		It("sends the longest matching policy to the Job and mounts the root only for keyless", func() {
			keyless := mirrorOf("ver-keyless", "GHCR.io", "example-org/app")
			legacy := mirrorOf("ver-legacy", ghcrRegistry, "example-org/legacy/app")
			uncovered := mirrorOf("ver-none", ghcrRegistry, "other-org/app")
			for _, m := range []*mirrorv1alpha1.ArtifactMirror{keyless, legacy, uncovered} {
				createMirror(m)
				Eventually(mirrorReady(m)).Should(HaveField("Status", metav1.ConditionTrue))
			}
			s := specOf(keyless)
			Expect(s.Verification).NotTo(BeNil())
			Expect(s.Verification.Action).To(Equal(mirrorv1alpha1.VerificationActionBlock))
			Expect(s.Verification.Keyless).To(HaveLen(1))
			Expect(s.Verification.TrustedRoot).NotTo(BeNil())
			l := specOf(legacy)
			Expect(l.Verification.Action).To(Equal(mirrorv1alpha1.VerificationActionReport))
			Expect(l.Verification.Keyless).To(BeEmpty())
			Expect(l.Verification.TrustedRoot).To(BeNil())
			Expect(specOf(uncovered).Verification).To(BeNil())

			mounts := func(m *mirrorv1alpha1.ArtifactMirror) []string {
				cj, err := cronJob(m)()
				Expect(err).NotTo(HaveOccurred())
				out := make([]string, 0, len(cj.Spec.JobTemplate.Spec.Template.Spec.Volumes))
				for _, v := range cj.Spec.JobTemplate.Spec.Template.Spec.Volumes {
					out = append(out, v.Name)
				}
				return out
			}
			Expect(mounts(keyless)).To(ContainElement("trusted-root"))
			Expect(mounts(legacy)).NotTo(ContainElement("trusted-root"))
			Expect(mounts(uncovered)).NotTo(ContainElement("trusted-root"))
		})

		It("drops a stale SignatureVerified verdict when the policy goes away", func() {
			m := mirrorOf("ver-stale", ghcrRegistry, "example-org/app")
			createMirror(m)
			Eventually(mirrorReady(m)).Should(HaveField("Status", metav1.ConditionTrue))
			Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
				if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(m), m); err != nil {
					return err
				}
				meta.SetStatusCondition(&m.Status.Conditions, metav1.Condition{Type: ConditionSignatureVerified,
					Status: metav1.ConditionFalse, Reason: ReasonUnverified, Message: "stale", ObservedGeneration: m.Generation})
				return k8sClient.Status().Update(ctx, m)
			})).To(Succeed())

			var t mirrorv1alpha1.ClusterMirrorTarget
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: name}, &t)).To(Succeed())
			t.Spec.SourceVerification = nil
			Expect(k8sClient.Update(ctx, &t)).To(Succeed())
			Eventually(func() *metav1.Condition {
				var got mirrorv1alpha1.ArtifactMirror
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), &got)).To(Succeed())
				return meta.FindStatusCondition(got.Status.Conditions, ConditionSignatureVerified)
			}).Should(BeNil())
		})

		It("refuses a mirror whose covering policy has no method for its type", func() {
			m := mirrorOf("ver-unsupported", k8sHost, "pause")
			createMirror(m)
			Eventually(mirrorReady(m)).Should(And(
				HaveField("Status", metav1.ConditionFalse), HaveField("Reason", ReasonVerificationUnsupported),
				HaveField("Message", ContainSubstring("no cosign policy"))))
			_, err := cronJob(m)()
			Expect(err).To(HaveOccurred())
		})
	})
})

var _ = Describe("recordSignatures", func() {
	report := func(action mirrorv1alpha1.VerificationAction, verified, unverified int, tags ...syncspec.UnverifiedTag) syncspec.Report {
		return syncspec.Report{V: syncspec.ReportVersionGate, Verification: &syncspec.VerifyReport{
			Action: action, Verified: verified, Unverified: unverified, Tags: tags}}
	}
	bad := func(tag string, r verify.Reason) syncspec.UnverifiedTag {
		return syncspec.UnverifiedTag{Tag: tag, Digest: "sha256:" + strings.Repeat("a", 64), Reason: r}
	}
	It("sets True when every tag verified, False with the tags otherwise, and caps the Events", func() {
		m := &mirrorv1alpha1.ArtifactMirror{}
		var ev pending
		recordSignatures(m, report(mirrorv1alpha1.VerificationActionBlock, 3, 0), mirrorv1alpha1.VerificationActionBlock, &ev)
		Expect(meta.FindStatusCondition(m.Status.Conditions, ConditionSignatureVerified)).To(And(
			HaveField("Status", metav1.ConditionTrue), HaveField("Reason", ReasonVerified), HaveField("Message", "3 tags verified")))
		Expect(ev).To(BeEmpty())

		many := make([]syncspec.UnverifiedTag, 0, 7)
		for _, t := range []string{"v1", "v2", "v3", "v4", "v5", "v6", "v7"} {
			many = append(many, bad(t, verify.NoSignature))
		}
		recordSignatures(m, report(mirrorv1alpha1.VerificationActionBlock, 0, 9, many...), mirrorv1alpha1.VerificationActionBlock, &ev)
		c := meta.FindStatusCondition(m.Status.Conditions, ConditionSignatureVerified)
		Expect(c).To(And(HaveField("Status", metav1.ConditionFalse), HaveField("Reason", ReasonUnverified),
			HaveField("Message", And(ContainSubstring("9 tags unverified, not copied"), ContainSubstring("v1@sha256:"), ContainSubstring("(NoSignature)"), ContainSubstring("2 more")))))
		Expect(ev).To(HaveLen(maxSignatureEvents))

		recordSignatures(m, report(mirrorv1alpha1.VerificationActionBlock, 0, 1, bad("v1", verify.IdentityMismatch)),
			mirrorv1alpha1.VerificationActionReport, &pending{})
		Expect(meta.FindStatusCondition(m.Status.Conditions, ConditionSignatureVerified)).To(And(
			HaveField("Reason", ReasonReportedUnverified), HaveField("Message", ContainSubstring("reported only, not blocked"))))
	})
	It("takes Block or Report from the current policy, not from the report", func() {
		m := &mirrorv1alpha1.ArtifactMirror{}
		recordSignatures(m, report(mirrorv1alpha1.VerificationActionReport, 0, 1, bad("v1", verify.NoSignature)),
			mirrorv1alpha1.VerificationActionBlock, &pending{})
		Expect(meta.FindStatusCondition(m.Status.Conditions, ConditionSignatureVerified)).To(HaveField("Reason", ReasonUnverified))
	})
	It("keeps the last verdict when the run checked no tag", func() {
		m := &mirrorv1alpha1.ArtifactMirror{}
		recordSignatures(m, report(mirrorv1alpha1.VerificationActionBlock, 0, 1, bad("v1", verify.NoSignature)),
			mirrorv1alpha1.VerificationActionBlock, &pending{})
		recordSignatures(m, report(mirrorv1alpha1.VerificationActionBlock, 0, 0), mirrorv1alpha1.VerificationActionBlock, &pending{})
		Expect(meta.FindStatusCondition(m.Status.Conditions, ConditionSignatureVerified)).To(HaveField("Reason", ReasonUnverified))
		fresh := &mirrorv1alpha1.ArtifactMirror{}
		recordSignatures(fresh, report(mirrorv1alpha1.VerificationActionBlock, 0, 0), mirrorv1alpha1.VerificationActionBlock, &pending{})
		Expect(fresh.Status.Conditions).To(BeEmpty())
	})
	It("ignores a report without a verification block", func() {
		m := &mirrorv1alpha1.ArtifactMirror{}
		recordSignatures(m, syncspec.Report{V: 1}, mirrorv1alpha1.VerificationActionBlock, &pending{})
		Expect(m.Status.Conditions).To(BeEmpty())
	})
})
