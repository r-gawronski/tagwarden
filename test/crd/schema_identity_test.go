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

package crd

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"
)

// The CRDs serve v1alpha1 and v1 with conversion strategy None: the API
// server only rewrites apiVersion. That is exact only while both versions
// have the same schema, subresources and printer columns.
func TestVersionsHaveIdenticalSchemas(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "config", "crd", "bases", "*.yaml"))
	if err != nil || len(files) != 3 {
		t.Fatalf("want 3 CRDs, got %v (%v)", files, err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // fixed glob in the repo
		if err != nil {
			t.Fatal(err)
		}
		var crd apiextensionsv1.CustomResourceDefinition
		if err := yaml.Unmarshal(b, &crd); err != nil {
			t.Fatal(err)
		}
		if crd.Spec.Conversion != nil && crd.Spec.Conversion.Strategy != apiextensionsv1.NoneConverter {
			t.Errorf("%s: conversion strategy %q, want None", crd.Name, crd.Spec.Conversion.Strategy)
		}
		versions := map[string]apiextensionsv1.CustomResourceDefinitionVersion{}
		for _, v := range crd.Spec.Versions {
			versions[v.Name] = v
		}
		a, ok1 := versions["v1alpha1"]
		v1, ok2 := versions["v1"]
		if !ok1 || !ok2 || len(versions) != 2 {
			t.Fatalf("%s: want exactly v1alpha1 and v1, got %v", crd.Name, versions)
		}
		if !v1.Storage || a.Storage || !a.Served || !v1.Served || !a.Deprecated || v1.Deprecated {
			t.Errorf("%s: want v1 stored and served, v1alpha1 served and deprecated", crd.Name)
		}
		const want = "mirror.tagwarden.dev/v1alpha1 is deprecated, use mirror.tagwarden.dev/v1"
		if got := ptrStr(a.DeprecationWarning); got != want {
			t.Errorf("%s: deprecationWarning %q, want %q", crd.Name, got, want)
		}
		if !reflect.DeepEqual(a.Schema, v1.Schema) {
			t.Errorf("%s: v1alpha1 and v1 schemas differ", crd.Name)
		}
		if !reflect.DeepEqual(a.Subresources, v1.Subresources) {
			t.Errorf("%s: subresources differ", crd.Name)
		}
		if !reflect.DeepEqual(a.AdditionalPrinterColumns, v1.AdditionalPrinterColumns) {
			t.Errorf("%s: printer columns differ", crd.Name)
		}
	}
}

func ptrStr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
