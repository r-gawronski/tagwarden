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
	"fmt"
	"slices"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	mirrorv1alpha1 "github.com/r-gawronski/tagwarden/api/v1alpha1"
)

// The suite runs the ArtifactMirror controller with four workers. These
// specs create many mirrors at once, so the workers race on the decisions
// that look at other mirrors.
var _ = Describe("ArtifactMirror controller with several workers", func() {
	const count = 30

	namespace := func(name string) {
		GinkgoHelper()
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
		Expect(k8sClient.Create(ctx, ns)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, ns) })
	}
	readyMirrors := func(namespaces ...string) []string {
		var out []string
		for _, ns := range namespaces {
			var list mirrorv1alpha1.ArtifactMirrorList
			Expect(k8sClient.List(ctx, &list, client.InNamespace(ns))).To(Succeed())
			for i := range list.Items {
				m := &list.Items[i]
				if c := mirrorReady(m)(); c != nil && c.Status == metav1.ConditionTrue {
					out = append(out, m.Namespace+"/"+m.Name)
				}
			}
		}
		slices.Sort(out)
		return out
	}

	It("gives a contested target path to the oldest mirror only", func() {
		all := make([]*mirrorv1alpha1.ArtifactMirror, 0, count)
		for i := range count {
			ns := fmt.Sprintf("conc-path-%d", i%3)
			if i < 3 {
				namespace(ns)
			}
			m := newMirror(ns, fmt.Sprintf("claim-%02d", i))
			m.Spec.Target.Repository = "conc/contested"
			// A distinct source per mirror, so every pair conflicts.
			m.Spec.Source.Repository = fmt.Sprintf("pause%02d", i)
			createMirror(m)
			all = append(all, m)
		}
		namespaces := []string{"conc-path-0", "conc-path-1", "conc-path-2"}

		Eventually(func() []string { return readyMirrors(namespaces...) }).Should(HaveLen(1))
		Eventually(func() int {
			n := 0
			for _, m := range all {
				if c := mirrorReady(m)(); c != nil && c.Reason == ReasonTargetConflict {
					n++
				}
			}
			return n
		}).Should(Equal(count - 1))

		// The owner is the oldest mirror: the lowest creation time, then
		// namespace and name.
		oldest := all[0]
		for _, m := range all {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), m)).To(Succeed())
			if older(m, oldest) {
				oldest = m
			}
		}
		Consistently(func() []string { return readyMirrors(namespaces...) }, 3*time.Second).
			Should(Equal([]string{oldest.Namespace + "/" + oldest.Name}))
	})

	It("lets exactly the oldest mirrors of a namespace in", func() {
		const limit, total = 50, 60
		namespace("conc-count")
		t := createReadyTarget("conc-count", func(t *mirrorv1alpha1.ClusterMirrorTarget) {
			t.Spec.Limits = &mirrorv1alpha1.TargetLimits{MaxMirrorsPerNamespace: new(int32(limit))}
		})
		all := make([]*mirrorv1alpha1.ArtifactMirror, 0, total)
		for i := range total {
			m := newMirror("conc-count", fmt.Sprintf("count-%02d", i))
			m.Spec.TargetRef = t.Name
			m.Spec.Target.Repository = fmt.Sprintf("conc/count-%02d", i)
			createMirror(m)
			all = append(all, m)
		}

		Eventually(func() []string { return readyMirrors("conc-count") }, 60*time.Second).Should(HaveLen(limit))
		for _, m := range all {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), m)).To(Succeed())
		}
		byAge := slices.Clone(all)
		slices.SortFunc(byAge, func(a, b *mirrorv1alpha1.ArtifactMirror) int {
			switch {
			case older(a, b):
				return -1
			case older(b, a):
				return 1
			}
			return 0
		})
		want := make([]string, 0, limit)
		for _, m := range byAge[:limit] {
			want = append(want, m.Namespace+"/"+m.Name)
		}
		slices.Sort(want)
		Consistently(func() []string { return readyMirrors("conc-count") }, 3*time.Second).Should(Equal(want))
	})
})
