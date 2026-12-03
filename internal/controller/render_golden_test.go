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
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	mirrorv1alpha1 "github.com/r-gawronski/tagwarden/api/v1alpha1"
)

var updateGolden = flag.Bool("update-golden", false, "rewrite testdata/*.golden.json")

// TestUngatedRenderGolden pins the CronJob and spec of mirrors without the
// vulnerability gate. The golden files were written before the gate
// existed, so a diff means ungated Jobs no longer render as before.
func TestUngatedRenderGolden(t *testing.T) {
	gatedOff := func(tg *mirrorv1alpha1.ClusterMirrorTarget) {
		tg.Spec.AutoMirror = &mirrorv1alpha1.AutoMirror{Enabled: true, Project: teamA,
			VulnerabilityGate: &mirrorv1alpha1.VulnerabilityGate{Enabled: false, Action: mirrorv1alpha1.GateActionBlock}}
	}
	gatedOn := func(tg *mirrorv1alpha1.ClusterMirrorTarget) {
		tg.Spec.AutoMirror = &mirrorv1alpha1.AutoMirror{Enabled: true, Project: teamA,
			VulnerabilityGate: &mirrorv1alpha1.VulnerabilityGate{Enabled: true, Action: mirrorv1alpha1.GateActionBlock}}
	}
	generated := func(m *mirrorv1alpha1.ArtifactMirror) {
		m.Namespace = teamA
		m.Spec.Target = mirrorv1alpha1.Target{Project: teamA}
		m.Name = generatedNameOf(canonicalSource(m.Spec.Source))
		m.Labels = map[string]string{mirrorv1alpha1.LabelGenerated: trueValue, mirrorv1alpha1.LabelAutoTarget: m.Spec.TargetRef}
	}
	helmSource := func(m *mirrorv1alpha1.ArtifactMirror) {
		m.Spec.Type = mirrorv1alpha1.ArtifactTypeHelmRepo
		m.Spec.RequiredPlatforms = nil
		m.Spec.Source = mirrorv1alpha1.Source{Registry: chartsHostA, Repository: chartRepo}
	}
	for _, tc := range []struct {
		name   string
		target func(*mirrorv1alpha1.ClusterMirrorTarget)
		mirror func(*mirrorv1alpha1.ArtifactMirror)
	}{
		{name: "plain"},
		{name: "azure", target: useAzure},
		{name: "gcp", target: useGCP},
		// The gate is off: a generated mirror renders like any other.
		{name: "generated-gate-off", target: gatedOff, mirror: generated},
		// A user mirror on a gated target is never gated.
		{name: "user-on-gated-target", target: gatedOn},
		// A classic Helm repository without and with a provenance keyring.
		{name: "helmrepo", mirror: helmSource},
		{name: "helmrepo-keyring", mirror: helmSource, target: func(tg *mirrorv1alpha1.ClusterMirrorTarget) {
			tg.Spec.SourceVerification = []mirrorv1alpha1.SourceVerification{provenance(chartsHostA, "stable", "charts-keyring")}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := validMirror("render")
			tg := validTarget(m.Spec.TargetRef)
			if tc.target != nil {
				tc.target(tg)
			}
			if tc.mirror != nil {
				tc.mirror(m)
			}
			cj, cm := renderUngated(t, tg, m)
			got, err := json.MarshalIndent(map[string]any{"cronJob": cj, "configMap": cm}, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join("testdata", "ungated-"+tc.name+".golden.json")
			if *updateGolden {
				if err := os.WriteFile(file, append(got, '\n'), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(file) //nolint:gosec // fixed test data path
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(append(got, '\n'), want) {
				t.Errorf("render of %s differs from %s:\n%s", tc.name, file, got)
			}
		})
	}
}

// renderUngated renders the spec ConfigMap and CronJob the way reconcile
// does for a mirror without the gate.
func renderUngated(t *testing.T, tg *mirrorv1alpha1.ClusterMirrorTarget, m *mirrorv1alpha1.ArtifactMirror) (*batchv1.CronJob, *corev1.ConfigMap) {
	t.Helper()
	s := syncSpec(tg, m, []string{deniedCIDR})
	r := &ArtifactMirrorReconciler{Client: fake.NewClientBuilder().WithScheme(goldenScheme(t)).Build(), Scanner: testScanner}
	sc, msg, err := r.gate(context.Background(), tg, m, &s)
	if err != nil || msg != "" || sc != nil || s.Gate != nil {
		t.Fatalf("mirror is gated: %v %q", err, msg)
	}
	spec, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	cm := &corev1.ConfigMap{}
	cm.Name = objectName(m)
	renderConfigMap(cm, m, spec)
	cj := &batchv1.CronJob{}
	cj.Name = objectName(m)
	renderCronJob(cj, tg, m, syncImage, spec, nil, nil, nil, JobRetention{}, false)
	return cj, cm
}

func goldenScheme(t *testing.T) *runtime.Scheme {
	s := runtime.NewScheme()
	if err := mirrorv1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

// TestGatedRenderGolden pins the CronJob and spec of gated mirrors. The
// golden files were written before SBOM rendering existed, so a diff means
// gated Jobs of targets without an SBOM policy no longer render as before.
func TestGatedRenderGolden(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target func(*mirrorv1alpha1.ClusterMirrorTarget)
	}{
		{name: "plain"},
		{name: "perjob-external", target: func(tg *mirrorv1alpha1.ClusterMirrorTarget) {
			tg.Spec.AutoMirror.VulnerabilityGate.Scanner = &mirrorv1alpha1.ScannerSpec{
				URL: externalScanner, Image: trivyImage, Version: trivyVersion,
				JavaDB: mirrorv1alpha1.JavaDBPerJob, JavaDBRepository: testJavaDBRepo,
				Storage:           new(resource.MustParse("30Gi")),
				TokenSecretRef:    &mirrorv1alpha1.TokenSecretKeyRef{Name: externalToken},
				CABundleSecretRef: &mirrorv1alpha1.SecretKeyRef{Name: "scanner-ca", Key: caKey},
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tg, m := gatedFixture(mirrorv1alpha1.VulnerabilityGate{Enabled: true, Action: mirrorv1alpha1.GateActionBlock})
			if tc.target != nil {
				tc.target(tg)
			}
			cj, _ := renderGated(t, reconcilerWith(t), tg, m)
			checkGolden(t, "gated-"+tc.name, map[string]any{"cronJob": cj})
		})
	}
}

// checkGolden compares v as indented JSON with testdata/<name>.golden.json.
func checkGolden(t *testing.T, name string, v any) {
	t.Helper()
	got, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	file := filepath.Join("testdata", name+".golden.json")
	if *updateGolden {
		if err := os.WriteFile(file, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file) //nolint:gosec // fixed test data path
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("render differs from %s:\n%s", file, got)
	}
}

func TestRenderCronJobRetention(t *testing.T) {
	m := validMirror("render")
	tg := validTarget(m.Spec.TargetRef)
	cj, _ := renderUngated(t, tg, m)
	got := func(cj *batchv1.CronJob) [3]int32 {
		return [3]int32{*cj.Spec.JobTemplate.Spec.TTLSecondsAfterFinished, *cj.Spec.SuccessfulJobsHistoryLimit, *cj.Spec.FailedJobsHistoryLimit}
	}
	if g := got(cj); g != [3]int32{86400, 3, 3} {
		t.Fatalf("defaults = %v", g)
	}
	renderCronJob(cj, tg, m, syncImage, []byte("{}"), nil, nil, nil, JobRetention{TTLSeconds: 7200, SuccessfulHistory: 2, FailedHistory: 5}, false)
	if g := got(cj); g != [3]int32{7200, 2, 5} {
		t.Fatalf("custom = %v", g)
	}
}
