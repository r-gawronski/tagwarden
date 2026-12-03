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
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	mirrorv1alpha1 "github.com/r-gawronski/tagwarden/api/v1alpha1"
	"github.com/r-gawronski/tagwarden/internal/helmrepo"
	"github.com/r-gawronski/tagwarden/internal/syncspec"
)

// ClusterMirrorTargetReconciler checks that the Secrets a ClusterMirrorTarget
// references exist and have the expected shape, and reports it in the Ready
// condition. Secret contents never leave this check.
type ClusterMirrorTargetReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder events.EventRecorder
	// Namespace is the operator namespace that holds the referenced Secrets.
	Namespace string
	// Scanner holds the manager's --trivy-* flags, the defaults for gated
	// targets and SBOM generators.
	Scanner ScannerConfig
	// DeniedCIDRs are refused as scanner addresses unless the scanner host
	// is a cluster Service name.
	DeniedCIDRs []netip.Prefix
	// ClusterDomain is the DNS domain of the cluster, used to qualify
	// cluster Service names of scanners. Defaults to cluster.local.
	ClusterDomain string

	// allowLoopback lets tests probe local servers.
	allowLoopback bool
	mu            sync.Mutex
	probes        map[string]probeResult
}

// probeResult is a cached /version answer of one scanner URL and CA.
type probeResult struct {
	at   time.Time
	info *versionInfo
	err  error
}

// +kubebuilder:rbac:groups=mirror.tagwarden.dev,resources=clustermirrortargets,verbs=get;list;watch
// +kubebuilder:rbac:groups=mirror.tagwarden.dev,resources=clustermirrortargets/status,verbs=get;update;patch
// +kubebuilder:rbac:groups="",namespace=system,resources=secrets,verbs=get;list;watch

// Reconcile sets the Ready condition of a ClusterMirrorTarget and, when
// enabled, the gate and SBOM conditions.
func (r *ClusterMirrorTargetReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var t mirrorv1alpha1.ClusterMirrorTarget
	if err := r.Get(ctx, req.NamespacedName, &t); err != nil {
		if apierrors.IsNotFound(err) {
			gateUnscanned.DeleteLabelValues(req.Name)
			sbomNotConfigured.DeleteLabelValues(req.Name)
			syncDuration.DeleteLabelValues(req.Name)
			trustedRootNotAfter.DeleteLabelValues(req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	cond := metav1.Condition{
		Type: ConditionReady, Status: metav1.ConditionTrue, Reason: ReasonReady,
		Message: "all referenced Secrets are valid", ObservedGeneration: t.Generation,
	}
	reason, msg, rootCond, err := r.problem(ctx, &t)
	if err != nil {
		return ctrl.Result{}, err
	}
	if reason != "" {
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, reason, msg
	}
	old := meta.FindStatusCondition(t.Status.Conditions, ConditionReady)
	newReason := reason != "" && (old == nil || old.Reason != reason)
	changed := meta.SetStatusCondition(&t.Status.Conditions, cond)

	var res ctrl.Result
	var changes []metav1.Condition
	if g := gateOf(&t); g != nil {
		sc, db, err := r.scanner(ctx, g)
		if err != nil {
			return ctrl.Result{}, err
		}
		for _, c := range []metav1.Condition{sc, db} {
			c.ObservedGeneration = t.Generation
			prev := meta.FindStatusCondition(t.Status.Conditions, c.Type)
			if prev == nil || prev.Status != c.Status || prev.Reason != c.Reason {
				changes = append(changes, c)
			}
			changed = meta.SetStatusCondition(&t.Status.Conditions, c) || changed
		}
		res.RequeueAfter = scannerProbeInterval
		if sc.Reason == ReasonNotConfigured {
			gateUnscanned.WithLabelValues(t.Name).Set(1)
		} else {
			gateUnscanned.DeleteLabelValues(t.Name)
		}
	} else {
		gateUnscanned.DeleteLabelValues(t.Name)
		changed = meta.RemoveStatusCondition(&t.Status.Conditions, ConditionScannerReady) || changed
		changed = meta.RemoveStatusCondition(&t.Status.Conditions, ConditionVulnerabilityDBReady) || changed
	}
	rootChange, rootChanged := setTrustedRoot(&t, rootCond, &res)
	changed = rootChanged || changed
	sbomChange, sbomChanged, err := r.setSBOMCondition(ctx, &t)
	if err != nil {
		return ctrl.Result{}, err
	}
	changed = sbomChanged || changed
	if t.Status.ObservedGeneration != t.Generation {
		t.Status.ObservedGeneration, changed = t.Generation, true
	}
	if !changed {
		return res, nil
	}
	if err := r.Status().Update(ctx, &t); err != nil {
		return statusUpdateFailed(ctx, err)
	}
	if newReason {
		r.Recorder.Eventf(&t, nil, corev1.EventTypeWarning, reason, "Reconcile", "%s", msg)
	}
	if c := sbomChange; c != nil {
		if c.Status == metav1.ConditionTrue {
			r.Recorder.Eventf(&t, nil, corev1.EventTypeNormal, c.Type, "Reconcile", "%s", c.Message)
		} else {
			r.Recorder.Eventf(&t, nil, corev1.EventTypeWarning, c.Reason, "Reconcile", "%s", c.Message)
		}
	}
	if c := rootChange; c != nil {
		if c.Status == metav1.ConditionTrue {
			r.Recorder.Eventf(&t, nil, corev1.EventTypeNormal, c.Type, "Reconcile", "%s", c.Message)
		} else {
			r.Recorder.Eventf(&t, nil, corev1.EventTypeWarning, c.Reason, "Reconcile", "%s", c.Message)
		}
	}
	for _, c := range changes {
		if c.Status == metav1.ConditionTrue {
			r.Recorder.Eventf(&t, nil, corev1.EventTypeNormal, c.Type, "Probe", "%s", c.Message)
		} else {
			r.Recorder.Eventf(&t, nil, corev1.EventTypeWarning, c.Reason, "Probe", "%s", c.Message)
		}
	}
	return res, nil
}

// setSBOMCondition sets SBOMReady and the not-configured gauge of t, or
// removes both when t has no SBOM policy. It returns the condition when
// its status or reason changed, for the Event, and whether t changed.
func (r *ClusterMirrorTargetReconciler) setSBOMCondition(ctx context.Context, t *mirrorv1alpha1.ClusterMirrorTarget) (*metav1.Condition, bool, error) {
	p := sbomOf(t)
	if p == nil {
		sbomNotConfigured.DeleteLabelValues(t.Name)
		removed := meta.RemoveStatusCondition(&t.Status.Conditions, ConditionSBOMReady)
		return nil, setSBOMStatus(t, nil) || removed, nil
	}
	key, err := r.signingKeyOf(ctx, p)
	if err != nil {
		return nil, false, err
	}
	var targets []mirrorv1alpha1.ClusterMirrorTarget
	if p.Required {
		var list mirrorv1alpha1.ClusterMirrorTargetList
		if err := r.List(ctx, &list); err != nil {
			return nil, false, err
		}
		targets = list.Items
	}
	c := sbomCondition(t, targets, r.Scanner, key)
	if c.Reason == ReasonNotConfigured {
		sbomNotConfigured.WithLabelValues(t.Name).Set(1)
	} else {
		sbomNotConfigured.DeleteLabelValues(t.Name)
	}
	var change *metav1.Condition
	if prev := meta.FindStatusCondition(t.Status.Conditions, c.Type); prev == nil || prev.Status != c.Status || prev.Reason != c.Reason {
		change = &c
	}
	changed := meta.SetStatusCondition(&t.Status.Conditions, c)
	return change, setSBOMStatus(t, key) || changed, nil
}

// setSBOMStatus publishes the public key of the signing key, or removes it
// when there is none or it cannot be used. It reports whether t changed.
func setSBOMStatus(t *mirrorv1alpha1.ClusterMirrorTarget, key *signingKey) bool {
	var want *mirrorv1alpha1.SBOMStatus
	if key != nil && key.signer != nil {
		want = &mirrorv1alpha1.SBOMStatus{SigningPublicKey: key.signer.PublicKeyPEM(), SigningKeyFingerprint: key.signer.Fingerprint()}
	}
	if equality.Semantic.DeepEqual(t.Status.SBOM, want) {
		return false
	}
	t.Status.SBOM = want
	return true
}

// scanner returns the ScannerReady and VulnerabilityDBReady conditions of
// a gate. It probes each scanner URL and CA at most once per interval, so
// status updates and many targets do not hammer a server that is down. It
// reads the CA Secret, never the token.
func (r *ClusterMirrorTargetReconciler) scanner(ctx context.Context, g *mirrorv1alpha1.VulnerabilityGate) (metav1.Condition, metav1.Condition, error) {
	maxAge := defaultMaxDBAge
	if g.MaxDBAge != nil {
		maxAge = g.MaxDBAge.Duration
	}
	now := time.Now()
	c, problem := effectiveScanner(g.Scanner, r.Scanner)
	if problem != "" {
		sc, db := scannerConditions(c, problem, nil, nil, maxAge, now)
		sc.Reason = ReasonNotConfigured
		return sc, db, nil
	}
	var ca []byte
	if g.Scanner != nil && g.Scanner.CABundleSecretRef != nil {
		ref := g.Scanner.CABundleSecretRef
		s, _, msg, err := r.secret(ctx, ref.Name)
		switch {
		case err != nil:
			return metav1.Condition{}, metav1.Condition{}, err
		case s == nil:
			problem = msg
		case !x509.NewCertPool().AppendCertsFromPEM(s.Data[ref.Key]):
			problem = fmt.Sprintf("Secret %s key %s holds no PEM certificate", s.Name, ref.Key)
		default:
			ca = s.Data[ref.Key]
		}
	}
	if problem != "" {
		sc, db := scannerConditions(c, problem, nil, nil, maxAge, now)
		return sc, db, nil
	}
	domain := r.ClusterDomain
	if domain == "" {
		domain = DefaultClusterDomain
	}
	probeURL, inCluster, err := syncspec.ScannerURL(c.URL, domain)
	if err != nil {
		sc, db := scannerConditions(c, "invalid scanner URL", nil, nil, maxAge, now)
		return sc, db, nil
	}
	key := probeURL + "\x00" + string(ca)
	r.mu.Lock()
	p, ok := r.probes[key]
	r.mu.Unlock()
	if !ok || now.Sub(p.at) >= scannerProbeInterval {
		p = probeResult{at: now}
		p.info, p.err = probeScanner(ctx, probeURL, ca, scannerAddrCheck(inCluster, r.DeniedCIDRs, r.allowLoopback))
		if p.err != nil {
			logf.FromContext(ctx).V(1).Info("Scanner probe failed", "url", probeURL, "error", capMessage(p.err.Error()))
		}
		r.mu.Lock()
		if r.probes == nil {
			r.probes = map[string]probeResult{}
		}
		for k, old := range r.probes {
			if now.Sub(old.at) >= scannerProbeInterval {
				delete(r.probes, k)
			}
		}
		r.probes[key] = p
		r.mu.Unlock()
	}
	sc, db := scannerConditions(c, "", p.info, p.err, maxAge, now)
	return sc, db, nil
}

// ambiguousSources refuses allowedSources of different registries that
// map to the same segment of the default target path, such as
// reg.example.internal:5000 and reg.example.internal-5000. Default paths
// stay unique per source only without such pairs (threat model T23).
func ambiguousSources(t *mirrorv1alpha1.ClusterMirrorTarget) (string, string) {
	seen := map[string]mirrorv1alpha1.RegistryHost{}
	for _, a := range t.Spec.AllowedSources {
		seg := registrySegment(a)
		if b, ok := seen[seg]; ok && syncspec.CanonicalRegistry(string(a)) != syncspec.CanonicalRegistry(string(b)) {
			return ReasonAmbiguousAllowedSources, fmt.Sprintf("allowedSources %s and %s both map to target path %s", b, a, seg)
		}
		seen[seg] = a
	}
	return "", ""
}

// duplicateSourceRegistries refuses two sourceCredentials or two
// sourceCABundles entries for one registry. The CRD keys the lists by the
// literal host, so the controller compares the canonical form (case, Docker
// Hub names).
func duplicateSourceRegistries(t *mirrorv1alpha1.ClusterMirrorTarget) (string, string) {
	dup := func(field string, hosts []mirrorv1alpha1.RegistryHost) (string, string) {
		seen := map[string]mirrorv1alpha1.RegistryHost{}
		for _, h := range hosts {
			c := syncspec.CanonicalRegistry(string(h))
			if prev, ok := seen[c]; ok {
				return ReasonInvalidSpec, fmt.Sprintf("%s has two entries for registry %s: %s and %s", field, c, prev, h)
			}
			seen[c] = h
		}
		return "", ""
	}
	creds := make([]mirrorv1alpha1.RegistryHost, 0, len(t.Spec.SourceCredentials))
	cas := make([]mirrorv1alpha1.RegistryHost, 0, len(t.Spec.SourceCABundles))
	for _, c := range t.Spec.SourceCredentials {
		creds = append(creds, c.Registry)
	}
	for _, c := range t.Spec.SourceCABundles {
		cas = append(cas, c.Registry)
	}
	if reason, msg := dup("sourceCredentials", creds); reason != "" {
		return reason, msg
	}
	if reason, msg := dup("sourceCABundles", cas); reason != "" {
		return reason, msg
	}
	// The CRD keys sourceVerification by the literal host and prefix.
	seen := map[string]bool{}
	for _, v := range t.Spec.SourceVerification {
		k := syncspec.CanonicalRegistry(string(v.Registry)) + "/" + v.RepositoryPrefix
		if seen[k] {
			return ReasonInvalidSpec, fmt.Sprintf("sourceVerification has two entries for %s", k)
		}
		seen[k] = true
	}
	return "", ""
}

// missingIdentity refuses cloud workload identity auth without the
// matching identity in spec.workloadIdentity.
func missingIdentity(t *mirrorv1alpha1.ClusterMirrorTarget) (string, string) {
	wi := t.Spec.WorkloadIdentity
	if usesAuth(t, syncspec.AuthAzureWorkloadIdentity) && (wi == nil || wi.Azure == nil) {
		return ReasonInvalidSpec, "azureWorkloadIdentity requires spec.workloadIdentity.azure"
	}
	if usesAuth(t, syncspec.AuthAWSWorkloadIdentity) && (wi == nil || wi.AWS == nil) {
		return ReasonInvalidSpec, "awsWorkloadIdentity requires spec.workloadIdentity.aws"
	}
	if usesAuth(t, syncspec.AuthGCPWorkloadIdentity) && (wi == nil || wi.GCP == nil) {
		return ReasonInvalidSpec, "gcpWorkloadIdentity requires spec.workloadIdentity.gcp"
	}
	return "", ""
}

// usesAuth reports whether the target push or any source entry uses the
// cloud provider.
func usesAuth(t *mirrorv1alpha1.ClusterMirrorTarget, provider string) bool {
	return targetAuth(t) == provider || slices.ContainsFunc(t.Spec.SourceCredentials,
		func(c mirrorv1alpha1.SourceCredential) bool { return sourceAuth(&c) == provider })
}

// sourceRefs returns the credentials and CA entries for a source
// registry, or nil. The first entry wins; duplicates make the target not Ready.
func sourceRefs(t *mirrorv1alpha1.ClusterMirrorTarget, registry string) (cred *mirrorv1alpha1.SourceCredential, ca *mirrorv1alpha1.SecretKeyRef) {
	c := syncspec.CanonicalRegistry(registry)
	for i := range t.Spec.SourceCredentials {
		if e := &t.Spec.SourceCredentials[i]; cred == nil && syncspec.CanonicalRegistry(string(e.Registry)) == c {
			cred = e
		}
	}
	for i := range t.Spec.SourceCABundles {
		if e := &t.Spec.SourceCABundles[i]; ca == nil && syncspec.CanonicalRegistry(string(e.Registry)) == c {
			ca = &e.SecretRef
		}
	}
	return cred, ca
}

// check returns a reason and message for the first invalid Secret, or an
// empty reason. Messages name Secrets and keys, never their content.
func (r *ClusterMirrorTargetReconciler) check(ctx context.Context, t *mirrorv1alpha1.ClusterMirrorTarget) (string, string, error) {
	type dockerRef struct {
		secret   string
		registry mirrorv1alpha1.RegistryHost
	}
	var docker []dockerRef
	if ref := t.Spec.CredentialsSecretRef; ref != nil {
		docker = append(docker, dockerRef{ref.Name, t.Spec.Registry})
	}
	for _, c := range t.Spec.SourceCredentials {
		if c.SecretRef != nil {
			docker = append(docker, dockerRef{c.SecretRef.Name, c.Registry})
		}
	}
	var (
		s           *corev1.Secret
		reason, msg string
		err         error
	)
	for _, d := range docker {
		if s, reason, msg, err = r.secret(ctx, d.secret); s == nil {
			return reason, msg, err
		}
		if s.Type != corev1.SecretTypeDockerConfigJson {
			return ReasonInvalidSecret, fmt.Sprintf("Secret %s is of type %s, want %s", s.Name, s.Type, corev1.SecretTypeDockerConfigJson), nil
		}
		if !hasAuth(s.Data[corev1.DockerConfigJsonKey], string(d.registry)) {
			return ReasonInvalidSecret, fmt.Sprintf("Secret %s has no auths entry for %s", s.Name, d.registry), nil
		}
	}
	cas := []*mirrorv1alpha1.SecretKeyRef{t.Spec.CABundleSecretRef}
	for i := range t.Spec.SourceCABundles {
		cas = append(cas, &t.Spec.SourceCABundles[i].SecretRef)
	}
	if p := t.Spec.Proxy; p != nil {
		cas = append(cas, p.CABundleSecretRef)
	}
	for _, ref := range cas {
		if ref == nil {
			continue
		}
		if s, reason, msg, err = r.secret(ctx, ref.Name); s == nil {
			return reason, msg, err
		}
		if !x509.NewCertPool().AppendCertsFromPEM(s.Data[ref.Key]) {
			return ReasonInvalidSecret, fmt.Sprintf("Secret %s key %s holds no PEM certificate", s.Name, ref.Key), nil
		}
	}
	for _, v := range t.Spec.SourceVerification {
		if v.HelmProvenance == nil {
			continue
		}
		ref := v.HelmProvenance.KeyringSecretRef
		if s, reason, msg, err = r.secret(ctx, ref.Name); s == nil {
			return reason, msg, err
		}
		if _, err := helmrepo.ParseKeyring(s.Data[ref.Key]); err != nil {
			return ReasonInvalidSecret, fmt.Sprintf("Secret %s key %s is not an OpenPGP public keyring: %v", s.Name, ref.Key, err), nil
		}
	}
	if ref := t.Spec.ClientCertSecretRef; ref != nil {
		if s, reason, msg, err = r.secret(ctx, ref.Name); s == nil {
			return reason, msg, err
		}
		if s.Type != corev1.SecretTypeTLS {
			return ReasonInvalidSecret, fmt.Sprintf("Secret %s is of type %s, want %s", s.Name, s.Type, corev1.SecretTypeTLS), nil
		}
	}
	if p := t.Spec.Proxy; p != nil && p.CredentialsSecretRef != nil {
		if s, reason, msg, err = r.secret(ctx, p.CredentialsSecretRef.Name); s == nil {
			return reason, msg, err
		}
		for _, k := range []string{corev1.BasicAuthUsernameKey, corev1.BasicAuthPasswordKey} {
			if len(s.Data[k]) == 0 {
				return ReasonInvalidSecret, fmt.Sprintf("Secret %s has no key %s", s.Name, k), nil
			}
		}
	}
	return "", "", nil
}

// secret returns the named Secret in the operator namespace, or nil with a
// reason when it does not exist.
func (r *ClusterMirrorTargetReconciler) secret(ctx context.Context, name string) (*corev1.Secret, string, string, error) {
	var s corev1.Secret
	err := r.Get(ctx, types.NamespacedName{Namespace: r.Namespace, Name: name}, &s)
	switch {
	case apierrors.IsNotFound(err):
		return nil, ReasonSecretNotFound, fmt.Sprintf("Secret %s not found in namespace %s", name, r.Namespace), nil
	case err != nil:
		return nil, "", "", err
	}
	return &s, "", "", nil
}

// hasAuth reports whether a dockerconfigjson has an auths entry for host.
// It matches keys the way the sync Job does and reads nothing but the keys.
func hasAuth(data []byte, host string) bool {
	var cfg struct {
		Auths map[string]json.RawMessage `json:"auths"`
	}
	if json.Unmarshal(data, &cfg) != nil {
		return false
	}
	for k := range cfg.Auths {
		if syncspec.CanonicalRegistry(syncspec.AuthKeyHost(k)) == syncspec.CanonicalRegistry(host) {
			return true
		}
	}
	return false
}

// referencesSecret reports whether t references the named Secret.
func referencesSecret(t *mirrorv1alpha1.ClusterMirrorTarget, name string) bool {
	var names []string
	if r := t.Spec.CredentialsSecretRef; r != nil {
		names = append(names, r.Name)
	}
	if r := t.Spec.CABundleSecretRef; r != nil {
		names = append(names, r.Name)
	}
	if r := t.Spec.ClientCertSecretRef; r != nil {
		names = append(names, r.Name)
	}
	if r := t.Spec.TrustedRoot; r != nil {
		names = append(names, r.SecretRef.Name)
	}
	for _, c := range t.Spec.SourceCredentials {
		if c.SecretRef != nil {
			names = append(names, c.SecretRef.Name)
		}
	}
	for _, c := range t.Spec.SourceCABundles {
		names = append(names, c.SecretRef.Name)
	}
	for _, v := range t.Spec.SourceVerification {
		if v.HelmProvenance != nil {
			names = append(names, v.HelmProvenance.KeyringSecretRef.Name)
		}
	}
	if g := gateOf(t); g != nil && g.Scanner != nil && g.Scanner.CABundleSecretRef != nil {
		names = append(names, g.Scanner.CABundleSecretRef.Name)
	}
	if p := sbomOf(t); p != nil && p.Signing != nil {
		names = append(names, p.Signing.KeySecretRef.Name)
	}
	if p := t.Spec.Proxy; p != nil {
		if p.CABundleSecretRef != nil {
			names = append(names, p.CABundleSecretRef.Name)
		}
		if p.CredentialsSecretRef != nil {
			names = append(names, p.CredentialsSecretRef.Name)
		}
	}
	return slices.Contains(names, name)
}

// targetsForSecret maps a Secret in the operator namespace to the targets
// that reference it.
func (r *ClusterMirrorTargetReconciler) targetsForSecret(ctx context.Context, obj client.Object) []reconcile.Request {
	if obj.GetNamespace() != r.Namespace {
		return nil
	}
	var list mirrorv1alpha1.ClusterMirrorTargetList
	if err := r.List(ctx, &list); err != nil {
		return nil
	}
	var reqs []reconcile.Request
	for i := range list.Items {
		if referencesSecret(&list.Items[i], obj.GetName()) {
			reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{Name: list.Items[i].Name}})
		}
	}
	return reqs
}

// SetupWithManager sets up the controller with the Manager.
func (r *ClusterMirrorTargetReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&mirrorv1alpha1.ClusterMirrorTarget{}).
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(r.targetsForSecret)).
		Watches(&mirrorv1alpha1.ClusterMirrorTarget{}, handler.EnqueueRequestsFromMapFunc(r.targetsWithRequiredSBOM),
			builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Named("clustermirrortarget").
		Complete(r)
}

// minPositive returns the smaller positive duration, or the other one.
func minPositive(a, b time.Duration) time.Duration {
	switch {
	case a <= 0:
		return b
	case b <= 0:
		return a
	}
	return min(a, b)
}

// setTrustedRoot sets or removes the TrustedRootReady condition of t, and
// schedules a look at notAfter, since an expiring root is time passing and
// no edit. It returns the condition when its status or reason changed, for
// the Event, and whether t changed.
func setTrustedRoot(t *mirrorv1alpha1.ClusterMirrorTarget, c *metav1.Condition, res *ctrl.Result) (*metav1.Condition, bool) {
	if c == nil {
		return nil, meta.RemoveStatusCondition(&t.Status.Conditions, ConditionTrustedRootReady)
	}
	var change *metav1.Condition
	if prev := meta.FindStatusCondition(t.Status.Conditions, c.Type); prev == nil || prev.Status != c.Status || prev.Reason != c.Reason {
		change = c
	}
	if ref := t.Spec.TrustedRoot; ref != nil && time.Now().Before(ref.NotAfter.Time) {
		res.RequeueAfter = minPositive(res.RequeueAfter, time.Until(ref.NotAfter.Time)+time.Second)
	}
	return change, meta.SetStatusCondition(&t.Status.Conditions, *c)
}

// problem returns the reason and message that make a target not Ready, empty
// when it is, and the TrustedRootReady condition of its keyless policies.
func (r *ClusterMirrorTargetReconciler) problem(ctx context.Context, t *mirrorv1alpha1.ClusterMirrorTarget) (string, string, *metav1.Condition, error) {
	reason, msg := ambiguousSources(t)
	if reason == "" {
		reason, msg = duplicateSourceRegistries(t)
	}
	if reason == "" {
		reason, msg = missingIdentity(t)
	}
	if reason == "" {
		if p := verificationPolicyProblem(t); p != "" {
			reason, msg = ReasonInvalidVerificationPolicy, p
		}
	}
	if reason == "" {
		var err error
		if reason, msg, err = r.check(ctx, t); err != nil {
			return "", "", nil, err
		}
	}
	rootCond, rootReason, err := r.trustedRootCondition(ctx, t, time.Now())
	if err != nil {
		return "", "", nil, err
	}
	// A root that is missing or unusable stops the mirrors that need it; an
	// expired one only fails keyless checks, and key checks keep working.
	if reason == "" && rootReason != "" {
		reason, msg = rootReason, rootCond.Message
	}
	return reason, msg, rootCond, nil
}
