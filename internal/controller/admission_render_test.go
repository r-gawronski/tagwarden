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
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	mirrorv1alpha1 "github.com/r-gawronski/tagwarden/api/v1alpha1"
)

// createRegistryTarget creates a Ready target on its own registry, with an
// optional cap, so specs do not change the shared fixture registry.
func createRegistryTarget(name, registry string, cap *int32) {
	GinkgoHelper()
	secrets := targetSecrets(name)
	secrets[0].Data[corev1.DockerConfigJsonKey] = []byte(strings.ReplaceAll(
		string(secrets[0].Data[corev1.DockerConfigJsonKey]), "registry.example.internal:8443", registry))
	createReadyTargetWith(name, secrets, func(t *mirrorv1alpha1.ClusterMirrorTarget) {
		t.Spec.Registry = mirrorv1alpha1.RegistryHost(registry)
		if cap != nil {
			t.Spec.Limits = &mirrorv1alpha1.TargetLimits{MaxRunningJobs: cap}
		}
	})
}

// setCap sets or clears limits.maxRunningJobs of a target.
func setCap(name string, cap *int32) {
	GinkgoHelper()
	Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var t mirrorv1alpha1.ClusterMirrorTarget
		if err := k8sClient.Get(ctx, client.ObjectKey{Name: name}, &t); err != nil {
			return err
		}
		t.Spec.Limits = &mirrorv1alpha1.TargetLimits{MaxRunningJobs: cap}
		return k8sClient.Update(ctx, &t)
	})).To(Succeed())
}

var _ = Describe("CronJob rendering under a concurrency cap", func() {
	suspend := func(m *mirrorv1alpha1.ArtifactMirror) func() *bool {
		return func() *bool {
			cj, err := cronJob(m)()
			if err != nil {
				return nil
			}
			return cj.Spec.JobTemplate.Spec.Suspend
		}
	}

	It("starts Jobs suspended while a target of the registry sets a cap, and drops it with the cap", func() {
		const registry = "cap-render.example.internal:8443"
		createRegistryTarget("cap-render-a", registry, nil)
		// A second target on the registry sets the cap; the mirror of the
		// first one is covered too.
		createRegistryTarget("cap-render-b", registry, nil)
		m := newMirror(teamA, "cap-render")
		m.Spec.TargetRef = "cap-render-a"
		createMirror(m)
		Eventually(func() error { _, err := cronJob(m)(); return err }).Should(Succeed())
		Consistently(suspend(m)).Should(BeNil())

		setCap("cap-render-b", new(int32(2)))
		Eventually(suspend(m)).Should(HaveValue(BeTrue()))

		// A hand edit is reverted.
		Eventually(func() error {
			cj, err := cronJob(m)()
			if err != nil {
				return err
			}
			cj.Spec.JobTemplate.Spec.Suspend = new(false)
			return k8sClient.Update(ctx, cj)
		}).Should(Succeed())
		Eventually(suspend(m)).Should(HaveValue(BeTrue()))

		setCap("cap-render-b", nil)
		Eventually(suspend(m)).Should(BeNil())
	})
})
