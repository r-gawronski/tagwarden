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

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	mirrorv1 "github.com/r-gawronski/tagwarden/api/v1"
	"github.com/r-gawronski/tagwarden/internal/controller"
	"github.com/r-gawronski/tagwarden/internal/synccmd"
	// +kubebuilder:scaffold:imports
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")

	// version is set at build time with -ldflags "-X main.version=...".
	version = "dev"
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))

	utilruntime.Must(mirrorv1.AddToScheme(scheme))
	utilruntime.Must(apiextensionsv1.AddToScheme(scheme))
	// +kubebuilder:scaffold:scheme
}

// runSync runs the sync subcommand that sync Jobs start.
func runSync(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return synccmd.Run(ctx, args, os.Stdout, synccmd.TerminationLogPath)
}

var (
	trivyImageRe   = regexp.MustCompile(`@sha256:[a-f0-9]{64}$`)
	trivyVersionRe = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
)

// validateTrivy checks the Trivy flags. --trivy-image and --trivy-version
// are set together; they are the default SBOM generator and, with
// --trivy-url, the client of the in-chart gate server.
func validateTrivy(image, version, serverURL string) error {
	if image == "" && version == "" && serverURL == "" {
		return nil
	}
	if !trivyImageRe.MatchString(image) {
		return errors.New("--trivy-image must be pinned by digest (@sha256:<64 hex>)")
	}
	if !trivyVersionRe.MatchString(version) {
		return errors.New("--trivy-version must look like 0.76.1")
	}
	if serverURL == "" {
		return nil
	}
	u, err := url.Parse(serverURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("--trivy-url must be an http or https URL")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsRune(serverURL, '#') {
		return errors.New("--trivy-url must not contain credentials, a query or a fragment")
	}
	return nil
}

// validateTrivyTokenSecret checks --trivy-token-secret: optional, a Secret
// name, and only together with --trivy-url.
func validateTrivyTokenSecret(name, serverURL string) error {
	if name == "" {
		return nil
	}
	if serverURL == "" {
		return errors.New("--trivy-token-secret needs --trivy-url")
	}
	if errs := validation.IsDNS1123Subdomain(name); len(errs) > 0 {
		return fmt.Errorf("--trivy-token-secret: %s", strings.Join(errs, "; "))
	}
	return nil
}

// validateClusterDomain checks --cluster-domain: a lower-case DNS
// subdomain without a trailing dot.
func validateClusterDomain(d string) error {
	if errs := validation.IsDNS1123Subdomain(d); len(errs) > 0 {
		return fmt.Errorf("--cluster-domain: %s", strings.Join(errs, "; "))
	}
	return nil
}

// nolint:gocyclo
func main() {
	if len(os.Args) > 1 && os.Args[1] == "sync" {
		os.Exit(runSync(os.Args[2:]))
	}

	var metricsAddr string
	var metricsCertPath, metricsCertName, metricsCertKey string
	var enableLeaderElection bool
	var probeAddr string
	var secureMetrics bool
	var enableHTTP2 bool
	var tlsOpts []func(*tls.Config)
	var trivyImage, trivyVersion, trivyURL, trivyTokenSecret string
	var operatorNamespace, syncImage, deniedCIDRs, clusterDomain string
	var argoTracking, argoInstanceLabel string
	var scannerStartTimeout time.Duration
	var jobRetention controller.JobRetention
	var maxConcurrentReconciles int
	var maxRunningJobs int32
	flag.StringVar(&operatorNamespace, "operator-namespace", os.Getenv("POD_NAMESPACE"),
		"The namespace that holds sync CronJobs, Jobs and target Secrets. Defaults to $POD_NAMESPACE.")
	flag.StringVar(&syncImage, "sync-image", os.Getenv("SYNC_IMAGE"),
		"The image that runs sync Jobs, usually the manager image. Defaults to $SYNC_IMAGE.")
	flag.StringVar(&deniedCIDRs, "denied-cidrs", "",
		"Comma-separated CIDRs, such as the cluster pod and service CIDRs, that sources must not resolve to.")
	flag.StringVar(&argoTracking, "argocd-tracking", "",
		`Show sync CronJobs in the Argo CD app of their mirror: "inherit", or empty to turn it off.`)
	flag.StringVar(&argoInstanceLabel, "argocd-instance-label", controller.DefaultArgoCDInstanceLabel,
		"The label Argo CD uses for label tracking mode.")
	flag.StringVar(&trivyImage, "trivy-image", "",
		"Trivy image of the gate and the SBOM generator, pinned by digest. Set by the chart.")
	flag.StringVar(&trivyVersion, "trivy-version", "",
		"Trivy version of --trivy-image; the gate checks it against the server. Set by the chart.")
	flag.StringVar(&trivyURL, "trivy-url", "", "URL of the in-chart Trivy server. Set by the chart.")
	flag.StringVar(&trivyTokenSecret, "trivy-token-secret", "",
		"Secret in the operator namespace with the token of the in-chart Trivy server (key token). Set by the chart.")
	flag.DurationVar(&scannerStartTimeout, "scanner-start-timeout", controller.DefaultScannerStartTimeout,
		"How long the scanner sidecar of a gated sync Job may fail to start (pull error, crash loop) "+
			"before the Job is deleted and the failure reported.")
	flag.Func("job-ttl-seconds", "Seconds a finished sync Job is kept before it is deleted (default 86400, min 3600).",
		intFlag(&jobRetention.TTLSeconds, controller.DefaultJobTTLSeconds, controller.MinJobTTLSeconds))
	flag.Func("job-successful-history", "Successful sync Jobs kept per mirror (default 3, min 2).",
		intFlag(&jobRetention.SuccessfulHistory, controller.DefaultJobHistoryLimit, controller.MinJobHistoryLimit))
	flag.Func("job-failed-history", "Failed sync Jobs kept per mirror (default 3, min 2).",
		intFlag(&jobRetention.FailedHistory, controller.DefaultJobHistoryLimit, controller.MinJobHistoryLimit))
	flag.Func("max-running-jobs", "Most sync Jobs that run at once; the others wait. 0 (default) means no cap. "+
		"With a cap the manager is on the sync path: Jobs wait while it has no leader.",
		intFlag(&maxRunningJobs, 0, 0))
	flag.IntVar(&maxConcurrentReconciles, "max-concurrent-reconciles", 1,
		"Number of ArtifactMirrors reconciled at once. Applies to the ArtifactMirror controller only; must be at least 1.")
	flag.StringVar(&clusterDomain, "cluster-domain", controller.DefaultClusterDomain,
		"DNS domain of the cluster. Scanner Service names are dialed as <svc>.<ns>.svc.<domain>.")
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	flag.BoolVar(&secureMetrics, "metrics-secure", true,
		"If set, the metrics endpoint is served securely via HTTPS. Use --metrics-secure=false to use HTTP instead.")
	flag.StringVar(&metricsCertPath, "metrics-cert-path", "",
		"The directory that contains the metrics server certificate.")
	flag.StringVar(&metricsCertName, "metrics-cert-name", "tls.crt", "The name of the metrics server certificate file.")
	flag.StringVar(&metricsCertKey, "metrics-cert-key", "tls.key", "The name of the metrics server key file.")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics server")
	opts := zap.Options{
		Development: true,
	}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	if operatorNamespace == "" || syncImage == "" {
		setupLog.Error(nil, "--operator-namespace (or POD_NAMESPACE) and --sync-image (or SYNC_IMAGE) are required")
		os.Exit(1)
	}
	if argoTracking != "" && argoTracking != controller.ArgoCDTrackingInherit {
		setupLog.Error(nil, `--argocd-tracking must be empty or "inherit"`, "value", argoTracking)
		os.Exit(1)
	}
	if errs := validation.IsQualifiedName(argoInstanceLabel); len(errs) > 0 {
		setupLog.Error(nil, "Invalid --argocd-instance-label", "value", argoInstanceLabel, "reason", strings.Join(errs, "; "))
		os.Exit(1)
	}
	if maxConcurrentReconciles < 1 {
		setupLog.Error(nil, "--max-concurrent-reconciles must be at least 1", "value", maxConcurrentReconciles)
		os.Exit(1)
	}
	if err := validateClusterDomain(clusterDomain); err != nil {
		setupLog.Error(err, "Invalid --cluster-domain")
		os.Exit(1)
	}
	if err := validateTrivy(trivyImage, trivyVersion, trivyURL); err != nil {
		setupLog.Error(err, "Invalid vulnerability gate flags")
		os.Exit(1)
	}
	if err := validateTrivyTokenSecret(trivyTokenSecret, trivyURL); err != nil {
		setupLog.Error(err, "Invalid vulnerability gate flags")
		os.Exit(1)
	}
	if trivyURL != "" {
		setupLog.Info("Vulnerability gate scanner configured", "image", trivyImage, "version", trivyVersion, "url", trivyURL)
	} else if trivyImage != "" {
		setupLog.Info("Trivy image configured without a server", "image", trivyImage, "version", trivyVersion)
	}
	var denied []string
	var deniedPrefixes []netip.Prefix
	for c := range strings.SplitSeq(deniedCIDRs, ",") {
		if c = strings.TrimSpace(c); c == "" {
			continue
		}
		p, err := netip.ParsePrefix(c)
		if err != nil {
			setupLog.Error(err, "Invalid --denied-cidrs entry", "cidr", c)
			os.Exit(1)
		}
		denied = append(denied, c)
		deniedPrefixes = append(deniedPrefixes, p)
	}

	// if the enable-http2 flag is false (the default), http/2 should be disabled
	// due to its vulnerabilities. More specifically, disabling http/2 will
	// prevent from being vulnerable to the HTTP/2 Stream Cancellation and
	// Rapid Reset CVEs. For more information see:
	// - https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// - https://github.com/advisories/GHSA-4374-p667-p6c8
	disableHTTP2 := func(c *tls.Config) {
		setupLog.Info("Disabling HTTP/2")
		c.NextProtos = []string{"http/1.1"}
	}

	if !enableHTTP2 {
		tlsOpts = append(tlsOpts, disableHTTP2)
	}

	// Metrics endpoint is enabled in 'config/default/kustomization.yaml'. The Metrics options configure the server.
	// More info:
	// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.25.0/pkg/metrics/server
	// - https://book.kubebuilder.io/reference/metrics.html
	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: secureMetrics,
		TLSOpts:       tlsOpts,
	}

	if secureMetrics {
		// FilterProvider is used to protect the metrics endpoint with authn/authz.
		// These configurations ensure that only authorized users and service accounts
		// can access the metrics endpoint. The RBAC are configured in 'config/rbac/kustomization.yaml'. More info:
		// https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.25.0/pkg/metrics/filters#WithAuthenticationAndAuthorization
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	// If the certificate is not specified, controller-runtime will automatically
	// generate self-signed certificates for the metrics server. While convenient for development and testing,
	// this setup is not recommended for production.
	if len(metricsCertPath) > 0 {
		setupLog.Info("Initializing metrics certificate watcher using provided certificates",
			"metrics-cert-path", metricsCertPath, "metrics-cert-name", metricsCertName, "metrics-cert-key", metricsCertKey)

		metricsServerOptions.CertDir = metricsCertPath
		metricsServerOptions.CertName = metricsCertName
		metricsServerOptions.KeyName = metricsCertKey
	}

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsServerOptions,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "7cfdf066.tagwarden.dev",
		Cache:                  controller.CacheOptions(operatorNamespace),
		// Step down on shutdown so a second replica takes over in seconds,
		// not after LeaseDuration. Safe: main exits right after mgr.Start
		// returns and does no cleanup.
		LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {
		setupLog.Error(err, "Failed to start manager")
		os.Exit(1)
	}

	scanner := controller.ScannerConfig{
		URL: trivyURL, Image: trivyImage, Version: trivyVersion, TokenSecret: trivyTokenSecret,
	}
	if err := (&controller.ArtifactMirrorReconciler{
		Client:      mgr.GetClient(),
		APIReader:   mgr.GetAPIReader(),
		Scheme:      mgr.GetScheme(),
		Recorder:    controller.CapNotes(mgr.GetEventRecorder("tagwarden")),
		Namespace:   operatorNamespace,
		SyncImage:   syncImage,
		DeniedCIDRs: denied,

		ArgoCDTracking:      argoTracking,
		ArgoCDInstanceLabel: argoInstanceLabel,
		Scanner:             scanner,
		JobRetention:        jobRetention,
		ClusterDomain:       clusterDomain,
		ScannerStartTimeout: scannerStartTimeout,

		MaxConcurrentReconciles: maxConcurrentReconciles,
		MaxRunningJobs:          maxRunningJobs,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "artifactmirror")
		os.Exit(1)
	}
	if err := (&controller.AdmissionReconciler{
		Client:         mgr.GetClient(),
		APIReader:      mgr.GetAPIReader(),
		Namespace:      operatorNamespace,
		MaxRunningJobs: maxRunningJobs,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "jobadmission")
		os.Exit(1)
	}
	if err := (&controller.ClusterMirrorTargetReconciler{
		Recorder:      controller.CapNotes(mgr.GetEventRecorder("tagwarden")),
		Client:        mgr.GetClient(),
		Scheme:        mgr.GetScheme(),
		Namespace:     operatorNamespace,
		Scanner:       scanner,
		DeniedCIDRs:   deniedPrefixes,
		ClusterDomain: clusterDomain,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "clustermirrortarget")
		os.Exit(1)
	}
	if err := (&controller.AutoMirrorReconciler{
		Client:    mgr.GetClient(),
		APIReader: mgr.GetAPIReader(),
		Recorder:  controller.CapNotes(mgr.GetEventRecorder("tagwarden")),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "automirror")
		os.Exit(1)
	}
	if err := (&controller.VulnerabilityExceptionReconciler{
		Client:   mgr.GetClient(),
		Scheme:   mgr.GetScheme(),
		Recorder: controller.CapNotes(mgr.GetEventRecorder("tagwarden")),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "vulnerabilityexception")
		os.Exit(1)
	}
	// A plain Runnable runs on the leader only.
	if err := mgr.Add(&controller.StorageMigrator{Client: mgr.GetClient(), APIReader: mgr.GetAPIReader()}); err != nil {
		setupLog.Error(err, "Failed to add the storage migrator")
		os.Exit(1)
	}
	// +kubebuilder:scaffold:builder

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "Failed to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "Failed to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("Starting manager", "version", version)
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "Failed to run manager")
		os.Exit(1)
	}
}

// intFlag parses an int32 flag with a lower bound. The value starts at def.
func intFlag(dst *int32, def, minimum int32) func(string) error {
	*dst = def
	return func(v string) error {
		n, err := strconv.ParseInt(v, 10, 32)
		if err != nil || n < int64(minimum) {
			return fmt.Errorf("must be an integer of at least %d", minimum)
		}
		*dst = int32(n)
		return nil
	}
}
