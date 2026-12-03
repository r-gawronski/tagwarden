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
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	mirrorv1 "github.com/r-gawronski/tagwarden/api/v1"
)

const alphaVersion = "v1alpha1"

// gr is a placeholder GroupResource for injected API errors.
var gr = schema.GroupResource{Resource: "x"}

func storageScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, mirrorv1.AddToScheme, apiextensionsv1.AddToScheme} {
		if err := add(s); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func testCRD(name string, stored []string, storageVersion string) *apiextensionsv1.CustomResourceDefinition {
	return &apiextensionsv1.CustomResourceDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: apiextensionsv1.CustomResourceDefinitionSpec{Versions: []apiextensionsv1.CustomResourceDefinitionVersion{
			{Name: alphaVersion, Served: true, Storage: storageVersion == alphaVersion},
			{Name: "v1", Served: true, Storage: storageVersion == "v1"},
		}},
		Status: apiextensionsv1.CustomResourceDefinitionStatus{StoredVersions: stored},
	}
}

// storageFixture is a fake cluster with the three CRDs in the state right
// after the chart upgrade and n objects of each kind.
type storageFixture struct {
	c       client.Client
	updates atomic.Int64
	m       *StorageMigrator
}

func newStorageFixture(t *testing.T, n int, crdStored []string, storage string, hook func(obj client.Object, call int64) error) *storageFixture {
	t.Helper()
	objs := make([]client.Object, 0, 3+3*n)
	objs = append(objs,
		testCRD(crdArtifactMirrors, crdStored, storage),
		testCRD(crdClusterMirrorTargets, crdStored, storage),
		testCRD(crdVulnerabilityExceptions, crdStored, storage))
	for i := range n {
		name := fmt.Sprintf("o%03d", i)
		objs = append(objs,
			&mirrorv1.ArtifactMirror{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: teamA}},
			&mirrorv1.ClusterMirrorTarget{ObjectMeta: metav1.ObjectMeta{Name: name}},
			&mirrorv1.VulnerabilityException{ObjectMeta: metav1.ObjectMeta{Name: name}})
	}
	f := &storageFixture{}
	base := fake.NewClientBuilder().WithScheme(storageScheme(t)).WithObjects(objs...).
		WithStatusSubresource(&apiextensionsv1.CustomResourceDefinition{}, &mirrorv1.ArtifactMirror{},
			&mirrorv1.ClusterMirrorTarget{}, &mirrorv1.VulnerabilityException{}).Build()
	f.c = interceptor.NewClient(base, interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			call := f.updates.Add(1)
			if hook != nil {
				if err := hook(obj, call); err != nil {
					return err
				}
			}
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
	})
	f.m = &StorageMigrator{Client: f.c, APIReader: f.c, Interval: 5 * time.Millisecond, Rate: time.Nanosecond}
	return f
}

func (f *storageFixture) stored(t *testing.T, name string) []string {
	t.Helper()
	var crd apiextensionsv1.CustomResourceDefinition
	if err := f.c.Get(context.Background(), client.ObjectKey{Name: name}, &crd); err != nil {
		t.Fatal(err)
	}
	return crd.Status.StoredVersions
}

func (f *storageFixture) run(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := f.m.Start(ctx); err != nil {
		t.Fatalf("Start returned %v", err)
	}
}

func (f *storageFixture) allStored(t *testing.T, want []string) {
	t.Helper()
	for _, n := range []string{crdArtifactMirrors, crdClusterMirrorTargets, crdVulnerabilityExceptions} {
		if got := f.stored(t, n); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s storedVersions = %v, want %v", n, got, want)
		}
	}
}

func TestStorageMigratorRewritesAndRecords(t *testing.T) {
	f := newStorageFixture(t, 2, []string{alphaVersion, "v1"}, "v1", nil)
	f.run(t)
	f.allStored(t, []string{"v1"})
	if got := f.updates.Load(); got != 6 {
		t.Errorf("status updates = %d, want 6", got)
	}
	for _, k := range storageKinds {
		if v := testutil.ToFloat64(storageMigrationDone.WithLabelValues(k.kind)); v != 1 {
			t.Errorf("metric for %s = %v, want 1", k.kind, v)
		}
	}
}

func TestStorageMigratorSkipsDoneKind(t *testing.T) {
	f := newStorageFixture(t, 2, []string{"v1"}, "v1", nil)
	f.run(t)
	if got := f.updates.Load(); got != 0 {
		t.Errorf("status updates = %d, want 0 for kinds that are done", got)
	}
	f.allStored(t, []string{"v1"})
	if v := testutil.ToFloat64(storageMigrationDone.WithLabelValues("ArtifactMirror")); v != 1 {
		t.Errorf("metric = %v, want 1", v)
	}
}

func TestStorageMigratorWaitsForV1Storage(t *testing.T) {
	f := newStorageFixture(t, 1, []string{alphaVersion}, alphaVersion, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := f.m.Start(ctx); err != nil {
		t.Fatalf("Start returned %v", err)
	}
	if got := f.updates.Load(); got != 0 {
		t.Errorf("status updates = %d, want 0 while v1 is not the storage version", got)
	}
	f.allStored(t, []string{alphaVersion})
	if v := testutil.ToFloat64(storageMigrationDone.WithLabelValues("ArtifactMirror")); v != 0 {
		t.Errorf("metric = %v, want 0", v)
	}
}

func TestStorageMigratorRetriesConflict(t *testing.T) {
	conflicts := 0
	f := newStorageFixture(t, 1, []string{alphaVersion, "v1"}, "v1", func(obj client.Object, _ int64) error {
		if _, ok := obj.(*mirrorv1.ArtifactMirror); ok && conflicts < 2 {
			conflicts++
			return apierrors.NewConflict(gr, obj.GetName(), errors.New("stale"))
		}
		return nil
	})
	f.run(t)
	if conflicts != 2 {
		t.Errorf("conflicts injected = %d, want 2", conflicts)
	}
	f.allStored(t, []string{"v1"})
}

func TestStorageMigratorGivesUpAfterFiveConflicts(t *testing.T) {
	f := newStorageFixture(t, 1, []string{alphaVersion, "v1"}, "v1", func(obj client.Object, _ int64) error {
		if _, ok := obj.(*mirrorv1.ArtifactMirror); ok {
			return apierrors.NewConflict(gr, obj.GetName(), errors.New("stale"))
		}
		return nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := f.m.Start(ctx); err != nil {
		t.Fatalf("Start returned %v", err)
	}
	if got := f.stored(t, crdArtifactMirrors); len(got) != 2 {
		t.Errorf("storedVersions = %v, must stay untouched", got)
	}
	// The other two kinds are independent and finish.
	if got := f.stored(t, crdClusterMirrorTargets); fmt.Sprint(got) != "[v1]" {
		t.Errorf("clustermirrortargets storedVersions = %v, want [v1]", got)
	}
}

func TestStorageMigratorRetriesAfterError(t *testing.T) {
	f := newStorageFixture(t, 1, []string{alphaVersion, "v1"}, "v1", func(_ client.Object, call int64) error {
		if call <= 3 {
			return apierrors.NewServiceUnavailable("etcd is down")
		}
		return nil
	})
	f.run(t)
	f.allStored(t, []string{"v1"})
}

func TestStorageMigratorFailureLeavesStoredVersions(t *testing.T) {
	f := newStorageFixture(t, 1, []string{alphaVersion, "v1"}, "v1", func(obj client.Object, _ int64) error {
		return apierrors.NewServiceUnavailable("etcd is down")
	})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := f.m.Start(ctx); err != nil {
		t.Fatalf("a failed migration must not return an error, got %v", err)
	}
	f.allStored(t, []string{alphaVersion, "v1"})
}

func TestStorageMigratorSkipsNotFound(t *testing.T) {
	f := newStorageFixture(t, 2, []string{alphaVersion, "v1"}, "v1", func(obj client.Object, _ int64) error {
		if obj.GetName() == "o000" {
			return apierrors.NewNotFound(gr, obj.GetName())
		}
		return nil
	})
	f.run(t)
	f.allStored(t, []string{"v1"})
}

func TestStorageMigratorWaitsForMissingCRD(t *testing.T) {
	f := newStorageFixture(t, 1, []string{alphaVersion, "v1"}, "v1", nil)
	if err := f.c.Delete(context.Background(), &apiextensionsv1.CustomResourceDefinition{ObjectMeta: metav1.ObjectMeta{Name: crdVulnerabilityExceptions}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := f.m.Start(ctx); err != nil {
		t.Fatalf("Start returned %v", err)
	}
	if got := f.stored(t, crdArtifactMirrors); fmt.Sprint(got) != "[v1]" {
		t.Errorf("artifactmirrors storedVersions = %v, want [v1]", got)
	}
}

// pager serves List in pages like the API server does with limit and continue.
type pager struct {
	client.Reader
	limits []int64
}

func (p *pager) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if err := p.Reader.List(ctx, list, opts...); err != nil {
		return err
	}
	lo := &client.ListOptions{}
	lo.ApplyOptions(opts)
	p.limits = append(p.limits, lo.Limit)
	if lo.Limit == 0 {
		return nil
	}
	items, err := meta.ExtractList(list)
	if err != nil {
		return err
	}
	start := 0
	if lo.Continue != "" {
		if _, err := fmt.Sscan(lo.Continue, &start); err != nil {
			return err
		}
	}
	end := min(start+int(lo.Limit), len(items))
	if err := meta.SetList(list, items[start:end]); err != nil {
		return err
	}
	if end < len(items) {
		list.SetContinue(fmt.Sprint(end))
	} else {
		list.SetContinue("")
	}
	return nil
}

func TestStorageMigratorPages(t *testing.T) {
	f := newStorageFixture(t, 250, []string{alphaVersion, "v1"}, "v1", nil)
	p := &pager{Reader: f.c}
	f.m.APIReader = p
	f.run(t)
	f.allStored(t, []string{"v1"})
	if got := f.updates.Load(); got != 750 {
		t.Errorf("status updates = %d, want 750 (every object once)", got)
	}
	for _, l := range p.limits {
		if l != 100 {
			t.Errorf("list limit = %d, want 100", l)
		}
	}
	if len(p.limits) < 9 {
		t.Errorf("%d list calls, want at least 3 pages per kind", len(p.limits))
	}
}
