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
	"maps"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	mirrorv1alpha1 "github.com/r-gawronski/tagwarden/api/v1alpha1"
)

const (
	regA = "a.example.internal"
	regB = "b.example.internal"
)

func capTarget(name, registry string, cap *int32) mirrorv1alpha1.ClusterMirrorTarget {
	t := mirrorv1alpha1.ClusterMirrorTarget{ObjectMeta: metav1.ObjectMeta{Name: name}}
	t.Spec.Registry = mirrorv1alpha1.RegistryHost(registry)
	if cap != nil {
		t.Spec.Limits = &mirrorv1alpha1.TargetLimits{MaxRunningJobs: cap}
	}
	return t
}

func TestRegistryCaps(t *testing.T) {
	deleting := capTarget("gone", regA, new(int32(1)))
	deleting.DeletionTimestamp = new(metav1.Now())
	targets := []mirrorv1alpha1.ClusterMirrorTarget{
		capTarget("a1", "A.example.internal", new(int32(5))),
		capTarget("a2", "a.example.internal:443", new(int32(3))),
		capTarget("a3", regA, nil),
		capTarget("b", regB, new(int32(7))),
		capTarget("c", "c.example.internal", nil),
		deleting,
	}
	want := map[string]int32{regA: 3, regB: 7}
	if got := registryCaps(targets); !maps.Equal(got, want) {
		t.Fatalf("registryCaps = %v, want %v", got, want)
	}
}

func TestJobLimitsOf(t *testing.T) {
	targets := []mirrorv1alpha1.ClusterMirrorTarget{
		capTarget("a", regA, new(int32(2))),
		capTarget("b", regB, nil),
	}
	for _, tc := range []struct {
		name   string
		global int32
		target int
		want   jobLimits
	}{
		{"registry cap", 0, 0, jobLimits{registry: regA, perRegistry: 2}},
		{"no cap", 0, 1, jobLimits{registry: regB}},
		{"global only", 10, 1, jobLimits{global: 10, registry: regB}},
		{"both", 10, 0, jobLimits{global: 10, registry: regA, perRegistry: 2}},
	} {
		got := jobLimitsOf(tc.global, targets, &targets[tc.target])
		if got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
		if got.capped() != (tc.global > 0 || got.perRegistry > 0) {
			t.Errorf("%s: capped = %v", tc.name, got.capped())
		}
	}
}
