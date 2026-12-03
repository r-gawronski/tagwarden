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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/secure-systems-lab/go-securesystemslib/encrypted"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	mirrorv1alpha1 "github.com/r-gawronski/tagwarden/api/v1alpha1"
	"github.com/r-gawronski/tagwarden/internal/sbom"
	"github.com/r-gawronski/tagwarden/internal/syncspec"
)

const (
	signingKeyName = "sbom-signing-key"
	signingPhrase  = "correct-horse-battery"
	keyFile        = "cosign.key"
	phraseFile     = "cosign.password"
	pemPrivate     = "PRIVATE KEY"
	notAKey        = "not a key"
)

// signingKeys returns the PEM of a fresh P-256 key, plain and encrypted
// with signingPhrase the way "cosign generate-key-pair" does.
func signingKeys(t interface {
	Helper()
	Fatal(args ...any)
}) (plain, enc []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	e, err := encrypted.Encrypt(der, []byte(signingPhrase))
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: pemPrivate, Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED SIGSTORE PRIVATE KEY", Bytes: e})
}

func signingPolicy(passwordKey string) *mirrorv1alpha1.SBOMPolicy {
	return &mirrorv1alpha1.SBOMPolicy{Mode: mirrorv1alpha1.SBOMModeGenerate, Required: true,
		Signing: &mirrorv1alpha1.SBOMSigning{KeySecretRef: mirrorv1alpha1.SBOMKeyRef{Name: signingKeyName, Key: keyFile}, PasswordKey: passwordKey}}
}

func TestSigningKeyOf(t *testing.T) {
	plain, enc := signingKeys(t)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaDER, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
	rsaPEM := pem.EncodeToMemory(&pem.Block{Type: pemPrivate, Bytes: rsaDER})
	secret := func(data map[string][]byte) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: signingKeyName, Namespace: operatorNamespace}, Data: data}
	}
	for _, tc := range []struct {
		name   string
		secret *corev1.Secret
		pw     string
		reason string // "" means the key loads
	}{
		{"plain key", secret(map[string][]byte{keyFile: plain}), "", ""},
		{"encrypted key", secret(map[string][]byte{keyFile: enc, phraseFile: []byte(signingPhrase)}), phraseFile, ""},
		{"no Secret", nil, "", ReasonSecretNotFound},
		{"no key in the Secret", secret(map[string][]byte{"unrelated": plain}), "", ReasonInvalidSecret},
		{"no password key", secret(map[string][]byte{keyFile: enc}), phraseFile, ReasonInvalidSecret},
		{"wrong password", secret(map[string][]byte{keyFile: enc, phraseFile: []byte("nope")}), phraseFile, ReasonInvalidSecret},
		{"encrypted without password key", secret(map[string][]byte{keyFile: enc}), "", ReasonInvalidSecret},
		{"RSA key", secret(map[string][]byte{keyFile: rsaPEM}), "", ReasonInvalidSecret},
		{"garbage key", secret(map[string][]byte{keyFile: []byte("not a key")}), "", ReasonInvalidSecret},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sch := runtime.NewScheme()
			if err := clientgoscheme.AddToScheme(sch); err != nil {
				t.Fatal(err)
			}
			b := fake.NewClientBuilder().WithScheme(sch)
			if tc.secret != nil {
				b = b.WithObjects(tc.secret)
			}
			r := &ClusterMirrorTargetReconciler{Client: b.Build(), Namespace: operatorNamespace}
			k, err := r.signingKeyOf(context.Background(), signingPolicy(tc.pw))
			if err != nil || k == nil {
				t.Fatalf("key %+v, err %v", k, err)
			}
			if tc.reason == "" {
				if k.signer == nil || k.reason != "" {
					t.Fatalf("not loaded: %+v", k)
				}
				return
			}
			if k.signer != nil || k.reason != tc.reason {
				t.Fatalf("reason %q signer %v, want %q", k.reason, k.signer, tc.reason)
			}
			for _, secret := range []string{string(plain), string(enc), signingPhrase, "nope", string(rsaPEM)} {
				if strings.Contains(k.msg, secret) {
					t.Errorf("message leaks key material: %q", k.msg)
				}
			}
			if !strings.Contains(k.msg, signingKeyName) {
				t.Errorf("message does not name the Secret: %q", k.msg)
			}
		})
	}
	r := &ClusterMirrorTargetReconciler{Namespace: operatorNamespace}
	if k, err := r.signingKeyOf(context.Background(), &mirrorv1alpha1.SBOMPolicy{Mode: mirrorv1alpha1.SBOMModeGenerate}); k != nil || err != nil {
		t.Errorf("no signing: %v %v", k, err)
	}
}

func TestSBOMConditionAndStatusWithSigning(t *testing.T) {
	plain, _ := signingKeys(t)
	tg := sbomTarget("signed", signingPolicy(""), "shared")
	good := &signingKey{}
	var err error
	good.signer, err = loadForTest(plain)
	if err != nil {
		t.Fatal(err)
	}
	c := sbomCondition(tg, nil, suiteScanner, good)
	if c.Status != metav1.ConditionTrue || !strings.HasSuffix(c.Message, ", signing key "+good.signer.Fingerprint()) {
		t.Errorf("ready: %+v", c)
	}
	bad := &signingKey{reason: ReasonInvalidSecret, msg: "Secret sbom-signing-key key cosign.key is not a usable signing key"}
	c = sbomCondition(tg, nil, suiteScanner, bad)
	if c.Status != metav1.ConditionFalse || c.Reason != ReasonInvalidSecret || !strings.HasSuffix(c.Message, "; image mirrors get no CronJob") {
		t.Errorf("required, bad key: %+v", c)
	}
	opt := sbomTarget("optional", signingPolicy(""), "shared")
	opt.Spec.SBOM.Required = false
	if c = sbomCondition(opt, nil, suiteScanner, bad); !strings.HasSuffix(c.Message, "; SBOMs are generated without a signature") {
		t.Errorf("optional, bad key: %+v", c)
	}
	// A missing generator is reported first.
	if c = sbomCondition(tg, nil, ScannerConfig{}, bad); c.Reason != ReasonNotConfigured {
		t.Errorf("not configured and bad key: %+v", c)
	}

	// The status holds the public side only, and follows the key.
	if !setSBOMStatus(tg, good) || tg.Status.SBOM == nil || tg.Status.SBOM.SigningKeyFingerprint != good.signer.Fingerprint() ||
		!strings.HasPrefix(tg.Status.SBOM.SigningPublicKey, "-----BEGIN PUBLIC KEY-----") ||
		strings.Contains(tg.Status.SBOM.SigningPublicKey, "PRIVATE") {
		t.Fatalf("status = %+v", tg.Status.SBOM)
	}
	if setSBOMStatus(tg, good) {
		t.Error("status reported a change for the same key")
	}
	if !setSBOMStatus(tg, bad) || tg.Status.SBOM != nil {
		t.Errorf("a bad key must clear the status: %+v", tg.Status.SBOM)
	}
}

// TestSBOMRenderSigning checks that the key volume goes into the sync
// container only, and only when the Job signs.
func TestSBOMRenderSigning(t *testing.T) {
	m := validMirror("render")
	tg := validTarget(m.Spec.TargetRef)
	withSBOM(*signingPolicy(phraseFile))(tg)
	rec := reconcilerWith(t)

	cj, cm, spec := renderSBOM(t, rec, tg, m)
	pod := cj.Spec.JobTemplate.Spec.Template
	if spec.SBOM == nil || !spec.SBOM.Signing {
		t.Fatalf("spec sbom = %+v", spec.SBOM)
	}
	var vol *corev1.Volume
	for i := range pod.Spec.Volumes {
		if pod.Spec.Volumes[i].Name == signingVolumeName {
			vol = &pod.Spec.Volumes[i]
		}
	}
	if vol == nil || vol.Secret == nil || vol.Secret.SecretName != signingKeyName {
		t.Fatalf("volume = %+v", vol)
	}
	if got := vol.Secret.Items; len(got) != 2 || got[0] != (corev1.KeyToPath{Key: keyFile, Path: "key"}) ||
		got[1] != (corev1.KeyToPath{Key: phraseFile, Path: "password"}) {
		t.Errorf("items = %+v", got)
	}
	mounts := func(c corev1.Container) []corev1.VolumeMount {
		var out []corev1.VolumeMount
		for _, vm := range c.VolumeMounts {
			if vm.Name == signingVolumeName {
				out = append(out, vm)
			}
		}
		return out
	}
	if got := mounts(pod.Spec.Containers[0]); len(got) != 1 || got[0].MountPath != syncspec.SBOMSigningDir || !got[0].ReadOnly {
		t.Errorf("sync mounts = %+v", got)
	}
	for _, c := range pod.Spec.InitContainers {
		if got := mounts(c); len(got) != 0 {
			t.Errorf("sidecar %s mounts the signing key: %+v", c.Name, got)
		}
	}
	// No key material or Secret name in the spec ConfigMap.
	if strings.Contains(cm.Data[specKey], signingKeyName) || strings.Contains(cm.Data[specKey], keyFile) {
		t.Errorf("spec names the key: %s", cm.Data[specKey])
	}

	// Without signing the render is the render of a policy without signing.
	plain := validTarget(m.Spec.TargetRef)
	p := signingPolicy("")
	p.Signing = nil
	withSBOM(*p)(plain)
	cj2, _, spec2 := renderSBOM(t, rec, plain, m)
	if spec2.SBOM.Signing {
		t.Error("spec signs without a key")
	}
	for _, v := range cj2.Spec.JobTemplate.Spec.Template.Spec.Volumes {
		if v.Name == signingVolumeName {
			t.Error("volume without signing")
		}
	}

	// A hand edit that drops the volume is reverted.
	if !securityDrift(removeSigningVolume(pod.DeepCopy()), &pod) {
		t.Error("securityDrift misses the dropped signing volume")
	}
}

func removeSigningVolume(p *corev1.PodTemplateSpec) *corev1.PodTemplateSpec {
	vols := p.Spec.Volumes[:0]
	for _, v := range p.Spec.Volumes {
		if v.Name != signingVolumeName {
			vols = append(vols, v)
		}
	}
	p.Spec.Volumes = vols
	for i := range p.Spec.Containers {
		mounts := p.Spec.Containers[i].VolumeMounts[:0]
		for _, vm := range p.Spec.Containers[i].VolumeMounts {
			if vm.Name != signingVolumeName {
				mounts = append(mounts, vm)
			}
		}
		p.Spec.Containers[i].VolumeMounts = mounts
	}
	return p
}

// TestSBOMSidecarSigningProblem: a key the target controller could not use
// is never mounted. A required policy refuses the mirror, an optional one
// attaches unsigned SBOMs and says so.
func TestSBOMSidecarSigningProblem(t *testing.T) {
	m := validMirror("render")
	for _, required := range []bool{true, false} {
		tg := validTarget(m.Spec.TargetRef)
		p := signingPolicy("")
		p.Required = required
		withSBOM(*p)(tg)
		tg.Status.Conditions = []metav1.Condition{{Type: ConditionSBOMReady, Status: metav1.ConditionFalse,
			Reason: ReasonInvalidSecret, Message: "signing: Secret sbom-signing-key key cosign.key is not a usable signing key"}}
		s := syncSpec(tg, m, []string{deniedCIDR})
		sc, msg := sbomSidecar(tg, m, &s, nil, suiteScanner)
		if !strings.Contains(msg, "not a usable signing key") {
			t.Fatalf("required %t: message %q", required, msg)
		}
		if required != strings.Contains(msg, "images are not copied") {
			t.Errorf("required %t: message %q", required, msg)
		}
		if required {
			continue
		}
		if sc == nil || sc.signing != nil || s.SBOM == nil || s.SBOM.Signing {
			t.Errorf("optional policy signs with a bad key: %+v %+v", sc, s.SBOM)
		}
	}
	// A bad condition of another kind does not matter.
	tg := validTarget(m.Spec.TargetRef)
	withSBOM(*signingPolicy(""))(tg)
	meta.SetStatusCondition(&tg.Status.Conditions, metav1.Condition{Type: ConditionSBOMReady, Status: metav1.ConditionFalse, Reason: ReasonWeakerTargetOnRegistry, Message: "x"})
	s := syncSpec(tg, m, []string{deniedCIDR})
	if sc, msg := sbomSidecar(tg, m, &s, nil, suiteScanner); msg != "" || sc.signing == nil || !s.SBOM.Signing {
		t.Errorf("weaker target blocks signing: %q %+v", msg, sc)
	}
}

func loadForTest(pemKey []byte) (*sbom.Signer, error) { return sbom.LoadSigner(pemKey, nil) }
