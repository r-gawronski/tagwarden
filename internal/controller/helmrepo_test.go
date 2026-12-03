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
	"context"
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/ProtonMail/go-crypto/openpgp"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	mirrorv1alpha1 "github.com/r-gawronski/tagwarden/api/v1alpha1"
	"github.com/r-gawronski/tagwarden/internal/syncspec"
)

const (
	chartsHostA = "charts.example.com"
	chartsHostB = "other-charts.example.com"
	keyringKey  = "pubring.gpg"
	chartRepo   = "stable/app"
)

func helmMirror(namespace, name, host, repository string) *mirrorv1alpha1.ArtifactMirror {
	m := newMirror(namespace, name)
	m.Spec.Type = mirrorv1alpha1.ArtifactTypeHelmRepo
	m.Spec.RequiredPlatforms = nil
	m.Spec.Source = mirrorv1alpha1.Source{Registry: mirrorv1alpha1.RegistryHost(host), Repository: repository}
	m.Spec.Target.Repository = ""
	return m
}

func provenance(host mirrorv1alpha1.RegistryHost, prefix, secret string) mirrorv1alpha1.SourceVerification {
	return mirrorv1alpha1.SourceVerification{Registry: host, RepositoryPrefix: prefix,
		HelmProvenance: &mirrorv1alpha1.HelmProvenance{KeyringSecretRef: mirrorv1alpha1.KeyringSecretKeyRef{Name: secret, Key: keyringKey}}}
}

func keyringSecret(name string) *corev1.Secret {
	e, err := openpgp.NewEntity("Signer", "", "signer@example.internal", nil)
	Expect(err).NotTo(HaveOccurred())
	var b bytes.Buffer
	Expect(e.Serialize(&b)).To(Succeed())
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: operatorNamespace},
		Data: map[string][]byte{keyringKey: b.Bytes()}}
}

func TestHelmProvenanceFor(t *testing.T) {
	tg := validTarget("t")
	tg.Spec.SourceVerification = []mirrorv1alpha1.SourceVerification{
		provenance(chartsHostA, "", "host-ring"),
		provenance(chartsHostA, "stable", "stable-ring"),
		provenance(chartsHostA, chartRepo, "app-ring"),
		provenance("CHARTS-B.example.com", "", "b-ring"),
	}
	for _, tc := range []struct{ host, repo, want string }{
		{chartsHostA, chartRepo, "app-ring"},
		{chartsHostA, "stable/other", "stable-ring"},
		{chartsHostA, "stable", "stable-ring"},
		{chartsHostA, "stable-extra/app", "host-ring"},
		{chartsHostA, "stable/app/sub", "app-ring"},
		{chartsHostA, "incubator/app", "host-ring"},
		{"charts-b.example.com", "x/y", "b-ring"},
		{"nothing.example.com", "x/y", ""},
	} {
		m := helmMirror("ns", "m", tc.host, tc.repo)
		got := helmProvenanceFor(tg, m)
		switch {
		case tc.want == "" && got != nil:
			t.Errorf("%s/%s: got %s, want none", tc.host, tc.repo, got.KeyringSecretRef.Name)
		case tc.want != "" && (got == nil || got.KeyringSecretRef.Name != tc.want):
			t.Errorf("%s/%s: got %v, want %s", tc.host, tc.repo, got, tc.want)
		}
	}
	m := helmMirror("ns", "m", chartsHostA, chartRepo)
	m.Spec.Type = mirrorv1alpha1.ArtifactTypeHelmOCI
	if helmProvenanceFor(tg, m) != nil {
		t.Error("a HelmOCI mirror got a classic repository keyring")
	}
}

var _ = Describe("HelmRepo mirrors", func() {
	const target = "tgt-helmrepo"
	var keyring *corev1.Secret

	BeforeEach(func() {
		keyring = keyringSecret(target + "-ring")
		Expect(k8sClient.Create(ctx, keyring)).To(Succeed())
		DeferCleanup(k8sClient.Delete, ctx, keyring)
	})

	readyTarget := func(name string, mutate ...func(*mirrorv1alpha1.ClusterMirrorTarget)) {
		t := createReadyTarget(name, append([]func(*mirrorv1alpha1.ClusterMirrorTarget){func(t *mirrorv1alpha1.ClusterMirrorTarget) {
			t.Spec.AllowedSources = append(t.Spec.AllowedSources, chartsHostA, chartsHostB)
			t.Spec.SourceVerification = []mirrorv1alpha1.SourceVerification{provenance(chartsHostA, "stable", keyring.Name)}
		}}, mutate...)...)
		DeferCleanup(func() {
			Expect(k8sClient.Delete(ctx, t)).To(Succeed())
			for _, s := range targetSecrets(name) {
				_ = k8sClient.Delete(ctx, s)
			}
		})
	}

	It("mounts the keyring only in pods of a matching source", func() {
		readyTarget(target)
		signed := helmMirror(teamA, "helm-signed", chartsHostA, chartRepo)
		signed.Spec.TargetRef = target
		unsigned := helmMirror(teamA, "helm-unsigned", chartsHostB, chartRepo)
		unsigned.Spec.TargetRef = target
		elsewhere := helmMirror(teamA, "helm-other", chartsHostA, "incubator/app")
		elsewhere.Spec.TargetRef = target
		for _, m := range []*mirrorv1alpha1.ArtifactMirror{signed, unsigned, elsewhere} {
			createMirror(m)
			Eventually(mirrorReady(m)).Should(HaveField("Status", metav1.ConditionTrue))
		}
		spec := func(m *mirrorv1alpha1.ArtifactMirror) syncspec.Spec {
			var cm corev1.ConfigMap
			Expect(k8sClient.Get(ctx, objectKey(m), &cm)).To(Succeed())
			s, err := syncspec.Decode(bytes.NewReader([]byte(cm.Data["spec.json"])))
			Expect(err).NotTo(HaveOccurred())
			return s
		}
		volumes := func(m *mirrorv1alpha1.ArtifactMirror) []string {
			cj, err := cronJob(m)()
			Expect(err).NotTo(HaveOccurred())
			names := make([]string, 0, len(cj.Spec.JobTemplate.Spec.Template.Spec.Volumes))
			for _, v := range cj.Spec.JobTemplate.Spec.Template.Spec.Volumes {
				names = append(names, v.Name)
			}
			return names
		}
		s := spec(signed)
		Expect(s.Type).To(Equal(syncspec.TypeHelmRepo))
		Expect(s.Provenance).To(BeTrue())
		Expect(s.Source).To(Equal(chartsHostA + "/stable/app"))
		Expect(volumes(signed)).To(ContainElement("source-keyring"))
		for _, m := range []*mirrorv1alpha1.ArtifactMirror{unsigned, elsewhere} {
			Expect(spec(m).Type).To(Equal(syncspec.TypeHelmRepo))
			Expect(spec(m).Provenance).To(BeFalse())
			Expect(volumes(m)).NotTo(ContainElement("source-keyring"))
		}
	})

	It("lets a HelmRepo and an OCI source of one host and path conflict", func() {
		readyTarget(target)
		first := newMirror(teamA, "conflict-a-oci")
		first.Spec.TargetRef = target
		first.Spec.Type = mirrorv1alpha1.ArtifactTypeHelmOCI
		first.Spec.Source = mirrorv1alpha1.Source{Registry: chartsHostB, Repository: chartRepo}
		first.Spec.Target.Repository = ""
		createMirror(first)
		Eventually(mirrorReady(first)).Should(HaveField("Status", metav1.ConditionTrue))
		other := helmMirror(teamA, "conflict-b-helm", chartsHostB, chartRepo)
		other.Spec.TargetRef = target
		createMirror(other)
		Eventually(mirrorReady(other)).Should(And(
			HaveField("Reason", ReasonTargetConflict),
			HaveField("Message", ContainSubstring("team-a/conflict-a-oci with source "+chartsHostB+"/stable/app"))))
		_, err := cronJob(other)()
		Expect(notFound(err)).To(BeTrue())
		// An Image mirror of the same source still shares the HelmOCI path.
		same := newMirror(teamB, "conflict-c-image")
		same.Spec.TargetRef = target
		same.Spec.Source = mirrorv1alpha1.Source{Registry: chartsHostB, Repository: chartRepo}
		same.Spec.Target.Repository = ""
		createMirror(same)
		Eventually(mirrorReady(same)).Should(HaveField("Status", metav1.ConditionTrue))
	})

	It("refuses a cloud identity for a classic repository", func() {
		name := "tgt-helm-cloud"
		const acr = "charts.azurecr.io"
		readyTarget(name, useAzure, func(t *mirrorv1alpha1.ClusterMirrorTarget) {
			t.Spec.AllowedSources = append(t.Spec.AllowedSources, acr)
			t.Spec.SourceCredentials = []mirrorv1alpha1.SourceCredential{{Registry: acr, AzureWorkloadIdentity: &mirrorv1alpha1.AzureWorkloadIdentityAuth{}}}
		})
		m := helmMirror(teamA, "helm-cloud", acr, chartRepo)
		m.Spec.TargetRef = name
		createMirror(m)
		Eventually(mirrorReady(m)).Should(And(
			HaveField("Reason", ReasonInvalidSpec),
			HaveField("Message", ContainSubstring("HelmRepo cannot use"))))
		_, err := cronJob(m)()
		Expect(notFound(err)).To(BeTrue())
	})

	DescribeTable("reports an unusable sourceVerification",
		func(name string, mutate func(*mirrorv1alpha1.ClusterMirrorTarget, *corev1.Secret), reason, message string) {
			ring := keyringSecret(name + "-ring")
			t := newTarget(name)
			t.Spec.SourceVerification = []mirrorv1alpha1.SourceVerification{provenance(chartsHostA, "", ring.Name)}
			mutate(t, ring)
			for _, s := range append(targetSecrets(name), ring) {
				Expect(k8sClient.Create(ctx, s)).To(Succeed())
				DeferCleanup(k8sClient.Delete, ctx, s)
			}
			Expect(k8sClient.Create(ctx, t)).To(Succeed())
			DeferCleanup(k8sClient.Delete, ctx, t)
			var cond *metav1.Condition
			Eventually(func() *metav1.Condition { cond = targetReady(name); return cond }).Should(And(
				HaveField("Status", metav1.ConditionFalse),
				HaveField("Reason", reason),
				HaveField("Message", ContainSubstring(message))))
			expectNoSecrets(cond.Message)
		},
		Entry("a keyring that does not parse", "tgt-ring-bad", func(_ *mirrorv1alpha1.ClusterMirrorTarget, s *corev1.Secret) {
			s.Data[keyringKey] = []byte("not a keyring")
		}, ReasonInvalidSecret, "is not an OpenPGP public keyring"),
		Entry("a missing key in the Secret", "tgt-ring-nokey", func(_ *mirrorv1alpha1.ClusterMirrorTarget, s *corev1.Secret) {
			s.Data = map[string][]byte{"wrong-key": []byte("x")}
		}, ReasonInvalidSecret, "key pubring.gpg"),
		Entry("a missing Secret", "tgt-ring-none", func(t *mirrorv1alpha1.ClusterMirrorTarget, _ *corev1.Secret) {
			t.Spec.SourceVerification[0].HelmProvenance.KeyringSecretRef.Name = "does-not-exist"
		}, ReasonSecretNotFound, "does-not-exist"),
		Entry("two entries for one host spelled differently", "tgt-ring-dup", func(t *mirrorv1alpha1.ClusterMirrorTarget, s *corev1.Secret) {
			t.Spec.SourceVerification = append(t.Spec.SourceVerification, provenance("CHARTS.example.com", "", s.Name))
		}, ReasonInvalidSpec, "sourceVerification has two entries"),
	)
})

// A HelmRepo user mirror on the default path of an image is not that
// image's user mirror, so auto-mirror must not defer to it.
func TestUserMirrorIgnoresHelmRepo(t *testing.T) {
	scheme := goldenScheme(t)
	idx := func(o client.Object) []string { return []string{targetKey(o.(*mirrorv1alpha1.ArtifactMirror))} }
	user := helmMirror("ns", "user", chartsHostA, chartRepo)
	user.Spec.TargetRef, user.Spec.Target.Project = "t", labelMirror
	r := &AutoMirrorReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).
		WithIndex(&mirrorv1alpha1.ArtifactMirror{}, indexTargetKey, idx).WithObjects(user).Build()}
	desired := newMirror("ns", "desired")
	desired.Spec.Type = mirrorv1alpha1.ArtifactTypeImage
	desired.Spec.Source = user.Spec.Source
	desired.Spec.TargetRef, desired.Spec.Target = "t", mirrorv1alpha1.Target{Project: labelMirror}
	if got, err := r.userMirror(context.Background(), desired); err != nil || got != nil {
		t.Fatalf("HelmRepo mirror taken for an image mirror: %v, %v", got, err)
	}
	user.Spec.Type = mirrorv1alpha1.ArtifactTypeHelmOCI
	if err := r.Update(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.userMirror(context.Background(), desired); got == nil {
		t.Error("a HelmOCI mirror of the same source is the user's mirror")
	}
}
