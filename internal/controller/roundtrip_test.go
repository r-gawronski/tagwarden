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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	mirrorv1 "github.com/r-gawronski/tagwarden/api/v1"
)

// The CRDs serve v1alpha1 and v1 with conversion None, so a client on either
// version must see the same object.
var _ = Describe("API versions", func() {
	alpha := schema.GroupVersion{Group: "mirror.tagwarden.dev", Version: "v1alpha1"}

	asAlpha := func(obj client.Object, kind string) *unstructured.Unstructured {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		Expect(err).NotTo(HaveOccurred())
		u := &unstructured.Unstructured{Object: m}
		u.SetGroupVersionKind(alpha.WithKind(kind))
		return u
	}
	alphaGet := func(obj client.Object, kind string) *unstructured.Unstructured {
		u := &unstructured.Unstructured{}
		u.SetGroupVersionKind(alpha.WithKind(kind))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), u)).To(Succeed())
		return u
	}

	DescribeTable("reads what the other version wrote",
		func(kind string, typed client.Object, readV1 func() client.Object) {
			u := asAlpha(typed, kind)
			Expect(k8sClient.Create(ctx, u)).To(Succeed())
			DeferCleanup(deleteAndWait, u)

			By("reading through v1")
			got := readV1()
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(u), got)).To(Succeed())
			Expect(got.GetObjectKind().GroupVersionKind().Version).To(BeElementOf("v1", ""))
			want, _, _ := unstructured.NestedMap(u.Object, "spec")
			have, err := runtime.DefaultUnstructuredConverter.ToUnstructured(got)
			Expect(err).NotTo(HaveOccurred())
			haveSpec, _, _ := unstructured.NestedMap(have, "spec")
			Expect(equality.Semantic.DeepEqual(haveSpec, want)).To(BeTrue(), "spec differs between v1alpha1 and v1")

			By("writing a label and status through v1alpha1, reading through v1")
			Eventually(func() error {
				cur := alphaGet(u, kind)
				cur.SetLabels(map[string]string{"example.com/round-trip": "alpha"})
				return k8sClient.Update(ctx, cur)
			}).Should(Succeed())
			Eventually(func() error {
				cur := alphaGet(u, kind)
				// The controller owns its own condition types and leaves others alone.
				cond := map[string]any{"type": "RoundTrip", "status": "True", "reason": "Test",
					"message": "written through v1alpha1", "lastTransitionTime": metav1.Now().UTC().Format(time.RFC3339)}
				conds, _, _ := unstructured.NestedSlice(cur.Object, "status", "conditions")
				Expect(unstructured.SetNestedSlice(cur.Object, append(conds, cond), "status", "conditions")).To(Succeed())
				return k8sClient.Status().Update(ctx, cur)
			}).Should(Succeed())
			Eventually(func() []string {
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(u), got)).To(Succeed())
				m, _ := runtime.DefaultUnstructuredConverter.ToUnstructured(got)
				conds, _, _ := unstructured.NestedSlice(m, "status", "conditions")
				var out []string
				for _, c := range conds {
					if cm, ok := c.(map[string]any); ok && cm["type"] == "RoundTrip" {
						out = append(out, cm["message"].(string))
					}
				}
				return out
			}, 10*time.Second).Should(ConsistOf("written through v1alpha1"))
			Expect(got.GetLabels()).To(HaveKeyWithValue("example.com/round-trip", "alpha"))

			By("writing a label through v1, reading through v1alpha1")
			Eventually(func() error {
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(u), got)).To(Succeed())
				got.SetLabels(map[string]string{"example.com/round-trip": "v1"})
				return k8sClient.Update(ctx, got)
			}).Should(Succeed())
			Expect(alphaGet(u, kind).GetLabels()).To(HaveKeyWithValue("example.com/round-trip", "v1"))
			back, _, _ := unstructured.NestedMap(alphaGet(u, kind).Object, "spec")
			Expect(equality.Semantic.DeepEqual(back, want)).To(BeTrue(), "spec changed on the way back")
		},
		Entry("ClusterMirrorTarget", "ClusterMirrorTarget", func() client.Object {
			t := validTarget("roundtrip-target")
			t.Spec.AutoMirror = nil
			return t
		}(), func() client.Object { return &mirrorv1.ClusterMirrorTarget{} }),
		Entry("ArtifactMirror", "ArtifactMirror", func() client.Object {
			m := newMirror(teamA, "roundtrip-mirror")
			m.Spec.Suspend = true
			return m
		}(), func() client.Object { return &mirrorv1.ArtifactMirror{} }),
		Entry("VulnerabilityException", "VulnerabilityException",
			validException("roundtrip-target", time.Now().Add(30*24*time.Hour)),
			func() client.Object { return &mirrorv1.VulnerabilityException{} }),
	)
})
