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
	"os"
	"path/filepath"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	mirrorv1 "github.com/r-gawronski/tagwarden/api/v1"
)

// The storage migration runs against its own API server: it starts with CRDs
// that serve and store v1alpha1 only, like the CRDs of a 0.x release, then
// swaps in the real CRDs, as the chart does on upgrade.
var _ = Describe("Storage migration", Ordered, func() {
	var (
		env     *envtest.Environment
		c       client.Client
		real    []*apiextensionsv1.CustomResourceDefinition
		objects []*unstructured.Unstructured
		before  map[string]string // kind/namespace/name -> resourceVersion
		specs   map[string]any
	)
	alpha := schema.GroupVersion{Group: mirrorv1.GroupVersion.Group, Version: alphaVersion}

	asAlpha := func(obj client.Object, kind string) *unstructured.Unstructured {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		Expect(err).NotTo(HaveOccurred())
		u := &unstructured.Unstructured{Object: m}
		u.SetGroupVersionKind(alpha.WithKind(kind))
		return u
	}
	key := func(u *unstructured.Unstructured) string {
		return fmt.Sprintf("%s/%s/%s", u.GetKind(), u.GetNamespace(), u.GetName())
	}
	crdOf := func(name string) *apiextensionsv1.CustomResourceDefinition {
		var crd apiextensionsv1.CustomResourceDefinition
		Expect(c.Get(ctx, client.ObjectKey{Name: name}, &crd)).To(Succeed())
		return &crd
	}

	BeforeAll(func() {
		files, err := filepath.Glob(filepath.Join("..", "..", "config", "crd", "bases", "*.yaml"))
		Expect(err).NotTo(HaveOccurred())
		Expect(files).To(HaveLen(3))
		for _, f := range files {
			raw, err := os.ReadFile(f) //nolint:gosec // test fixture from the repository
			Expect(err).NotTo(HaveOccurred())
			crd := &apiextensionsv1.CustomResourceDefinition{}
			Expect(yaml.Unmarshal(raw, crd)).To(Succeed())
			real = append(real, crd)
		}
		old := make([]*apiextensionsv1.CustomResourceDefinition, len(real))
		for i, crd := range real {
			old[i] = crd.DeepCopy()
			var keep []apiextensionsv1.CustomResourceDefinitionVersion
			for _, v := range old[i].Spec.Versions {
				if v.Name == alphaVersion {
					v.Storage = true
					keep = append(keep, v)
				}
			}
			Expect(keep).To(HaveLen(1))
			old[i].Spec.Versions = keep
		}

		env = &envtest.Environment{CRDs: old, ErrorIfCRDPathMissing: true}
		if dir := getFirstFoundEnvTestBinaryDir(); dir != "" {
			env.BinaryAssetsDirectory = dir
		}
		restCfg, err := env.Start()
		Expect(err).NotTo(HaveOccurred())
		s := runtime.NewScheme()
		Expect(clientgoscheme.AddToScheme(s)).To(Succeed())
		Expect(apiextensionsv1.AddToScheme(s)).To(Succeed())
		Expect(mirrorv1.AddToScheme(s)).To(Succeed())
		c, err = client.New(restCfg, client.Options{Scheme: s})
		Expect(err).NotTo(HaveOccurred())

		By("creating two objects of each kind through v1alpha1")
		Expect(c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: teamA}})).To(Succeed())
		for _, n := range []string{"one", "two"} {
			t := validTarget("mig-" + n)
			t.Spec.AutoMirror = nil
			objects = append(objects,
				asAlpha(t, "ClusterMirrorTarget"),
				asAlpha(newMirror(teamA, "mig-"+n), "ArtifactMirror"),
				asAlpha(validException("mig-one", time.Now().Add(30*24*time.Hour)), "VulnerabilityException"))
		}
		objects[2].SetName("mig-one")
		objects[5].SetName("mig-two")
		for _, u := range objects {
			Expect(c.Create(ctx, u)).To(Succeed())
		}
	})

	AfterAll(func() {
		if env != nil {
			Expect(env.Stop()).To(Succeed())
		}
	})

	It("lists v1alpha1 as stored before the CRDs are replaced", func() {
		for _, crd := range real {
			Expect(crdOf(crd.Name).Status.StoredVersions).To(Equal([]string{alphaVersion}), crd.Name)
		}
	})

	It("lists v1alpha1 and v1 once the real CRDs are in place", func() {
		for _, r := range real {
			Eventually(func() error {
				cur := crdOf(r.Name)
				cur.Spec = *r.Spec.DeepCopy()
				return c.Update(ctx, cur)
			}).Should(Succeed())
		}
		for _, r := range real {
			Eventually(func(g Gomega) {
				cur := crdOf(r.Name)
				g.Expect(cur.Status.StoredVersions).To(Equal([]string{alphaVersion, "v1"}))
				established := false
				for _, cond := range cur.Status.Conditions {
					established = established || (cond.Type == apiextensionsv1.Established && cond.Status == apiextensionsv1.ConditionTrue)
				}
				g.Expect(established).To(BeTrue())
			}).Should(Succeed(), r.Name)
		}
		before, specs = map[string]string{}, map[string]any{}
		for _, u := range objects {
			cur := &unstructured.Unstructured{}
			cur.SetGroupVersionKind(alpha.WithKind(u.GetKind()))
			Expect(c.Get(ctx, client.ObjectKeyFromObject(u), cur)).To(Succeed())
			before[key(u)] = cur.GetResourceVersion()
			specs[key(u)] = cur.Object["spec"]
		}
	})

	It("rewrites every object, records v1 and keeps the specs", func() {
		m := &StorageMigrator{Client: c, APIReader: c, Interval: time.Second, Rate: time.Millisecond}
		Expect(m.Start(ctx)).To(Succeed())

		for _, r := range real {
			Expect(crdOf(r.Name).Status.StoredVersions).To(Equal([]string{"v1"}), r.Name)
		}
		for _, u := range objects {
			cur := &unstructured.Unstructured{}
			cur.SetGroupVersionKind(alpha.WithKind(u.GetKind()))
			Expect(c.Get(ctx, client.ObjectKeyFromObject(u), cur)).To(Succeed())
			Expect(cur.GetResourceVersion()).NotTo(Equal(before[key(u)]), "%s was not rewritten", key(u))
			Expect(equality.Semantic.DeepEqual(cur.Object["spec"], specs[key(u)])).To(BeTrue(), "%s spec changed", key(u))
		}
		for _, k := range storageKinds {
			Expect(testutil.ToFloat64(storageMigrationDone.WithLabelValues(k.kind))).To(BeEquivalentTo(1), k.kind)
		}
	})

	It("is a no-op on a second run", func() {
		m := &StorageMigrator{Client: c, APIReader: c, Interval: time.Second, Rate: time.Millisecond}
		Expect(m.Start(ctx)).To(Succeed())
		for _, r := range real {
			Expect(crdOf(r.Name).Status.StoredVersions).To(Equal([]string{"v1"}), r.Name)
		}
	})
})
