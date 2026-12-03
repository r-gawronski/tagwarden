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
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	mirrorv1 "github.com/r-gawronski/tagwarden/api/v1"
)

// Names of the CRDs the migrator may read and patch. The RBAC markers below
// carry the same names; keep them in step.
const (
	crdArtifactMirrors         = "artifactmirrors.mirror.tagwarden.dev"
	crdClusterMirrorTargets    = "clustermirrortargets.mirror.tagwarden.dev"
	crdVulnerabilityExceptions = "vulnerabilityexceptions.mirror.tagwarden.dev"

	storageVersion       = "v1"
	storagePageSize      = 100
	storageConflictTries = 5
)

// +kubebuilder:rbac:groups=apiextensions.k8s.io,resources=customresourcedefinitions,verbs=get,resourceNames=artifactmirrors.mirror.tagwarden.dev;clustermirrortargets.mirror.tagwarden.dev;vulnerabilityexceptions.mirror.tagwarden.dev
// +kubebuilder:rbac:groups=apiextensions.k8s.io,resources=customresourcedefinitions/status,verbs=get;patch,resourceNames=artifactmirrors.mirror.tagwarden.dev;clustermirrortargets.mirror.tagwarden.dev;vulnerabilityexceptions.mirror.tagwarden.dev

// storageKind is one of the CRDs the migrator rewrites.
type storageKind struct {
	kind string
	crd  string
	list func() client.ObjectList
}

var storageKinds = []storageKind{
	{"ArtifactMirror", crdArtifactMirrors, func() client.ObjectList { return &mirrorv1.ArtifactMirrorList{} }},
	{"ClusterMirrorTarget", crdClusterMirrorTargets, func() client.ObjectList { return &mirrorv1.ClusterMirrorTargetList{} }},
	{"VulnerabilityException", crdVulnerabilityExceptions, func() client.ObjectList { return &mirrorv1.VulnerabilityExceptionList{} }},
}

// storageMigrationDone is 1 for a kind whose CRD records v1 as the only
// stored version. Set by the leader only.
var storageMigrationDone = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "tagwarden_storage_migration_done",
	Help: "1 when every stored object of the kind was rewritten in API version v1 and the CRD's status.storedVersions is [v1]. Set by the leader only: aggregate with max.",
}, []string{"kind"})

func init() { metrics.Registry.MustRegister(storageMigrationDone) }

// errNotStorage means the CRD does not have v1 as its storage version yet.
// The manager can start before Helm has applied the new CRDs.
var errNotStorage = errors.New("CRD does not have v1 as its storage version yet")

// StorageMigrator rewrites every stored object of the three CRDs in the
// storage version v1, then sets status.storedVersions to [v1]. A status
// update stores the whole object, so the API server re-encodes it in the
// storage version; the controller needs no update on the objects themselves.
type StorageMigrator struct {
	Client    client.Client // writes: Status().Update, CRD status patch
	APIReader client.Reader // all reads, never the cache
	Interval  time.Duration // retry after a failed pass, default 10m
	Rate      time.Duration // gap between writes, default 50ms (20 per second)
}

// Start implements manager.Runnable. It is leader-only (no
// NeedLeaderElection) and returns nil when every kind is done or ctx ends. A
// failed migration is logged and retried, never returned: it must not crash
// the operator.
func (s *StorageMigrator) Start(ctx context.Context) error {
	if s.Interval == 0 {
		s.Interval = 10 * time.Minute
	}
	if s.Rate == 0 {
		s.Rate = 50 * time.Millisecond
	}
	done := map[string]bool{}
	for _, k := range storageKinds {
		storageMigrationDone.WithLabelValues(k.kind).Set(0)
	}
	for {
		for _, k := range storageKinds {
			if done[k.kind] {
				continue
			}
			switch err := s.migrate(ctx, k); {
			case err == nil:
				done[k.kind] = true
				storageMigrationDone.WithLabelValues(k.kind).Set(1)
			case ctx.Err() != nil:
				return nil
			case errors.Is(err, errNotStorage):
				logf.FromContext(ctx).Info("Waiting for the CRD to store v1", "kind", k.kind, "retryIn", s.Interval.String())
			default:
				logf.FromContext(ctx).Error(err, "Storage migration failed, will retry", "kind", k.kind, "retryIn", s.Interval.String())
			}
		}
		if len(done) == len(storageKinds) {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(s.Interval):
		}
	}
}

// migrate runs one pass for one kind.
func (s *StorageMigrator) migrate(ctx context.Context, k storageKind) error {
	log := logf.FromContext(ctx).WithValues("kind", k.kind)
	var crd apiextensionsv1.CustomResourceDefinition
	if err := s.APIReader.Get(ctx, client.ObjectKey{Name: k.crd}, &crd); err != nil {
		return fmt.Errorf("get CRD %s: %w", k.crd, err)
	}
	if slices.Equal(crd.Status.StoredVersions, []string{storageVersion}) {
		return nil
	}
	if !slices.ContainsFunc(crd.Spec.Versions, func(v apiextensionsv1.CustomResourceDefinitionVersion) bool {
		return v.Name == storageVersion && v.Storage
	}) {
		return errNotStorage
	}
	log.Info("Migrating stored objects to v1")
	n := 0
	opts := []client.ListOption{client.Limit(storagePageSize)}
	for {
		// A fresh list per page: decoding into a reused slice keeps stale fields.
		list := k.list()
		if err := s.APIReader.List(ctx, list, opts...); err != nil {
			return fmt.Errorf("list: %w", err)
		}
		items, err := meta.ExtractList(list)
		if err != nil {
			return err
		}
		for _, o := range items {
			if err := s.rewrite(ctx, o.(client.Object)); err != nil {
				return err
			}
			n++
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(s.Rate):
			}
		}
		next := list.GetContinue()
		if next == "" {
			break
		}
		opts = []client.ListOption{client.Limit(storagePageSize), client.Continue(next)}
	}
	patch := []byte(`{"status":{"storedVersions":["` + storageVersion + `"]}}`)
	if err := s.Client.Status().Patch(ctx, &crd, client.RawPatch(types.MergePatchType, patch)); err != nil {
		return fmt.Errorf("patch status of CRD %s: %w", k.crd, err)
	}
	log.Info("Recorded storage version v1", "objects", n)
	return nil
}

// rewrite updates the status of obj as read, so the API server stores it in
// v1. A conflict re-reads the object and tries again; an object that is gone
// needs no rewrite.
func (s *StorageMigrator) rewrite(ctx context.Context, obj client.Object) error {
	key := client.ObjectKeyFromObject(obj)
	for try := 1; ; try++ {
		err := s.Client.Status().Update(ctx, obj)
		switch {
		case err == nil, apierrors.IsNotFound(err):
			return nil
		case !apierrors.IsConflict(err) || try == storageConflictTries:
			return fmt.Errorf("update status of %s: %w", key, err)
		}
		if err := s.APIReader.Get(ctx, key, obj); err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return fmt.Errorf("get %s: %w", key, err)
		}
	}
}
