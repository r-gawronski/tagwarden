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

// Package synccmd implements the sync subcommand that sync Jobs run. It
// never calls the Kubernetes API: it reads the spec and mounted files,
// writes one audit line per artifact to stdout and reports the result in
// the termination message.
package synccmd

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	stdsync "sync"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/r-gawronski/tagwarden/internal/helmrepo"
	"github.com/r-gawronski/tagwarden/internal/registry"
	"github.com/r-gawronski/tagwarden/internal/sync"
	"github.com/r-gawronski/tagwarden/internal/syncspec"
)

// TerminationLogPath is where Kubernetes reads the termination message.
const TerminationLogPath = "/dev/termination-log"

// maxTermination is the Kubernetes limit for a termination message.
const maxTermination = syncspec.MaxReportSize

type options struct {
	targetAuth, targetCA, proxyCA, clientCertDir string
	// sourceAuth and sourceCA are optional: a missing file means anonymous
	// pulls and no extra source root.
	sourceAuth, sourceCA string
	// sourceKeyring is the OpenPGP keyring of a HelmRepo source with
	// provenance checking.
	sourceKeyring string
	// azureToken is the projected ServiceAccount token for Azure workload identity.
	azureToken string
	// awsToken is the projected ServiceAccount token for AWS IRSA.
	awsToken string
	// awsSTS and awsECR replace the STS and ECR API endpoints that the
	// region gives. Only tests set them.
	awsSTS, awsECR string
	// gcpToken is the projected ServiceAccount token for Google Cloud
	// Workload Identity Federation.
	gcpToken string
	// gcpSTS and gcpIAM replace https://sts.googleapis.com and
	// https://iamcredentials.googleapis.com. Only tests set them.
	gcpSTS, gcpIAM string
	// allowLoopback lets loopback addresses pass the source checks. Only
	// tests set it, for in-process registries on 127.0.0.1; every other
	// internal address is still refused.
	allowLoopback bool
	// lookup resolves host names. Tests replace it.
	lookup func(ctx context.Context, host string) ([]net.IPAddr, error)
	// window bounds lookup and connection retries at the start of a run.
	window *registry.Window
	// trustedRoot is the mounted Sigstore trusted root; tests replace it.
	trustedRoot string
	// scanDir, layoutDir and scannerCA are the gate paths; tests replace them.
	scanDir, layoutDir, scannerCA string
	// sbomKey and sbomPassword are the SBOM signing key files; tests
	// replace them.
	sbomKey, sbomPassword string
}

// transientError marks an error that may pass on the next run.
type transientError struct{ error }

func (e transientError) Unwrap() error { return e.error }

// Run runs one sync and returns one of the syncspec exit codes.
func Run(ctx context.Context, args []string, stdout io.Writer, termPath string) int {
	o := options{
		targetAuth: syncspec.TargetAuthFile, targetCA: syncspec.TargetCAFile,
		proxyCA: syncspec.ProxyCAFile, clientCertDir: syncspec.ClientCertDir,
		sourceAuth: syncspec.SourceAuthFile, sourceCA: syncspec.SourceCAFile, sourceKeyring: syncspec.SourceKeyringFile,
		azureToken: syncspec.AzureTokenFile, awsToken: syncspec.AWSTokenFile, gcpToken: syncspec.GCPTokenFile,
		scanDir: syncspec.ScanDir, layoutDir: syncspec.LayoutDir, scannerCA: syncspec.ScannerCAFile,
		sbomKey: syncspec.SBOMSigningKeyFile, sbomPassword: syncspec.SBOMSigningPasswordFile,
		lookup:      net.DefaultResolver.LookupIPAddr,
		trustedRoot: syncspec.TrustedRootFile,
	}
	return run(ctx, args, stdout, termPath, o, os.Getenv)
}

func run(ctx context.Context, args []string, stdout io.Writer, termPath string, o options, getenv func(string) string) (code int) {
	defer func() {
		// The panic value may hold anything, so it is not reported.
		if recover() != nil {
			writeTermination(stdout, termPath, report{Errors: []string{"internal error"}})
			code = syncspec.ExitSyncFailed
		}
	}()
	spec, req, rescan, err := setup(ctx, args, o, getenv)
	if err != nil {
		writeTermination(stdout, termPath, report{Errors: []string{err.Error()}})
		if errors.As(err, new(transientError)) {
			return syncspec.ExitSyncFailed
		}
		return syncspec.ExitConfig
	}
	do := sync.Run
	if rescan {
		do = sync.Rescan
	}
	res, err := do(ctx, req)
	audit(stdout, spec, res, rescan)
	r := summarize(res)
	if spec.Gate != nil {
		gateSummary(&r, res, req.Gate.Fingerprint, rescan)
	}
	if req.SBOM != nil {
		sbomSummary(&r, res)
	}
	if spec.Verification != nil {
		verifySummary(&r, spec.Verification, res)
	}
	code = syncspec.ExitOK
	if err != nil {
		code = syncspec.ExitSyncFailed
		if notRetryable(ctx, err, res) {
			code = syncspec.ExitConfig
		}
		// Per-tag errors are already listed; keep run-level ones such as a
		// failed listing or a cancelled context.
		if len(res.Errors) == 0 || ctx.Err() != nil {
			r.Errors = append(r.Errors, err.Error())
		}
	}
	writeTermination(stdout, termPath, r)
	return code
}

// setup reads the flags, the spec and the mounted files. With --rescan
// the run re-scans the tags on the target instead of syncing; it needs a
// gated spec.
func setup(ctx context.Context, args []string, p options, getenv func(string) string) (syncspec.Spec, sync.Request, bool, error) {
	fl := flag.NewFlagSet("sync", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	specPath := fl.String("spec", syncspec.SpecFile, "path to the sync spec")
	rescan := fl.Bool("rescan", false, "re-scan the mirrored tags on the target")
	if err := fl.Parse(args); err != nil {
		return syncspec.Spec{}, sync.Request{}, false, err
	}
	if fl.NArg() > 0 {
		return syncspec.Spec{}, sync.Request{}, false, fmt.Errorf("unexpected arguments %q", fl.Args())
	}
	spec, req, err := load(ctx, *specPath, p, getenv)
	if err == nil && *rescan && spec.Gate == nil {
		err = errors.New("--rescan needs a gated spec")
	}
	if *rescan {
		// Re-scan Jobs do not generate SBOMs.
		req.SBOM = nil
	}
	return spec, req, *rescan, err
}

func load(ctx context.Context, specPath string, p options, getenv func(string) string) (syncspec.Spec, sync.Request, error) {
	f, err := os.Open(specPath) //nolint:gosec // the --spec flag of the Job, a fixed in-pod path
	if err != nil {
		return syncspec.Spec{}, sync.Request{}, err
	}
	defer func() { _ = f.Close() }()
	spec, err := syncspec.Decode(f)
	if err != nil {
		return syncspec.Spec{}, sync.Request{}, err
	}
	p.window = registry.NewWindow()
	p.lookup = cachedLookup(p.lookup, p.window)
	if err := checkSource(ctx, spec, p, getenv("HTTPS_PROXY") != ""); err != nil {
		return syncspec.Spec{}, sync.Request{}, err
	}
	srcT, dstT, err := transports(p, spec.DeniedPrefixes, getenv)
	if err != nil {
		return syncspec.Spec{}, sync.Request{}, err
	}
	var auth authn.Authenticator
	if spec.TargetAuth != "" {
		auth, err = cloudAuth(ctx, spec.TargetAuth, spec, p, dstT, spec.TargetRepo.Registry, "target")
		if spec.TargetAuth == syncspec.AuthGCPWorkloadIdentity {
			dstT = sameHostAuth{dstT, spec.TargetRepo.RegistryStr()}
		}
	} else {
		auth, err = dockerAuth(p.targetAuth, spec.TargetRepo.RegistryStr(), "target")
	}
	if err != nil {
		return syncspec.Spec{}, sync.Request{}, err
	}
	srcAuth := authn.Anonymous
	if spec.SourceAuth != "" {
		srcAuth, err = cloudAuth(ctx, spec.SourceAuth, spec, p, srcT, spec.SourceRepo.Registry, "source")
		if spec.SourceAuth == syncspec.AuthGCPWorkloadIdentity {
			srcT = sameHostAuth{srcT, spec.SourceRepo.RegistryStr()}
		}
	} else if _, serr := os.Stat(p.sourceAuth); !errors.Is(serr, fs.ErrNotExist) {
		srcAuth, err = dockerAuth(p.sourceAuth, spec.SourceRepo.RegistryStr(), "source")
	}
	if err != nil {
		return syncspec.Spec{}, sync.Request{}, err
	}
	var gate *sync.Gate
	if spec.Gate != nil {
		if gate, err = newGate(spec, p); err != nil {
			return syncspec.Spec{}, sync.Request{}, err
		}
	}
	var sb *sync.SBOM
	if spec.SBOM != nil {
		if sb, err = newSBOM(spec, p); err != nil {
			return syncspec.Spec{}, sync.Request{}, err
		}
	}
	var ver *sync.Verification
	if spec.Verification != nil {
		if ver, err = newVerification(spec.Verification, p); err != nil {
			return syncspec.Spec{}, sync.Request{}, err
		}
	}
	req := sync.Request{
		Verify:            ver,
		Gate:              gate,
		SBOM:              sb,
		Source:            spec.SourceRepo,
		Target:            spec.TargetRepo,
		Policy:            spec.Tags,
		RequiredPlatforms: spec.RequiredPlatforms,
		OnTagMutation:     spec.OnTagMutation,
		MaxTags:           spec.MaxTags,
		TargetName:        spec.Mirror.Target,
		MaxArtifactSize:   spec.MaxArtifactSize,
		SourceOpts:        []remote.Option{remote.WithTransport(srcT), remote.WithAuth(srcAuth), retryCodes},
		TargetOpts:        []remote.Option{remote.WithTransport(dstT), remote.WithAuth(auth), retryCodes},
	}
	if spec.Type == syncspec.TypeHelmRepo {
		if req.Helm, err = helmRepo(spec, srcT, srcAuth, p, req.MaxArtifactSize); err != nil {
			return syncspec.Spec{}, sync.Request{}, err
		}
	}
	for _, p := range spec.Prunable {
		req.Prunable = append(req.Prunable, sync.Artifact{Tag: p.Tag, Digest: p.Digest})
	}
	if spec.TargetFlavor == syncspec.FlavorHarbor {
		req.DeleteTag = registry.HarborDeleteTag(dstT, auth, spec.TargetRepo)
	}
	return spec, req, nil
}

// helmRepo sets up the source of a HelmRepo spec: the source transport, basic
// auth for the repository host and the provenance keyring.
func helmRepo(spec syncspec.Spec, srcT http.RoundTripper, auth authn.Authenticator, p options, maxChart int64) (*helmrepo.Repo, error) {
	r, err := helmrepo.New(spec.SourceRepo.RegistryStr(), spec.SourceRepo.RepositoryStr(), srcT)
	if err != nil {
		return nil, err
	}
	cfg, err := auth.Authorization()
	switch {
	case err != nil:
		return nil, fmt.Errorf("source credentials: %w", err)
	case cfg.IdentityToken != "" || cfg.RegistryToken != "":
		return nil, errors.New("source credentials: a Helm repository takes a username and password, not a token")
	}
	r.Username, r.Password, r.MaxChartBytes = cfg.Username, cfg.Password, maxChart
	if spec.Provenance {
		b, err := os.ReadFile(p.sourceKeyring) //nolint:gosec // fixed in-pod path
		if err != nil {
			return nil, fmt.Errorf("provenance keyring: %w", err)
		}
		if r.Keyring, err = helmrepo.ParseKeyring(b); err != nil {
			return nil, fmt.Errorf("provenance keyring: %w", err)
		}
	}
	return r, nil
}

// retryCodes is the library default without 429 and 503, which the
// transport retries itself and honours Retry-After for. Leaving them in
// would multiply the attempts against a registry that is throttling.
var retryCodes = remote.WithRetryStatusCodes(
	http.StatusRequestTimeout, http.StatusInternalServerError, http.StatusBadGateway,
	http.StatusGatewayTimeout, 499, 522,
)

// dockerAuth reads the credentials for host from a dockerconfigjson file;
// what names the registry role in errors. Only static auths are read:
// credsStore and credHelpers would run binaries. Docker Hub names match
// each other. Errors never quote the file content.
func dockerAuth(path, host, what string) (authn.Authenticator, error) {
	b, err := os.ReadFile(path) //nolint:gosec // fixed in-pod path
	if err != nil {
		return nil, fmt.Errorf("%s credentials: %w", what, err)
	}
	var cfg struct {
		Auths map[string]struct {
			Auth, Username, Password, IdentityToken, RegistryToken string
		} `json:"auths"`
	}
	if json.Unmarshal(b, &cfg) != nil {
		return nil, fmt.Errorf("%s credentials: not a valid dockerconfigjson", what)
	}
	// Prefer the key that is exactly the host, else the first matching key
	// in sorted order, so the choice never depends on map order.
	keys := slices.Sorted(maps.Keys(cfg.Auths))
	same := func(a, b string) bool { return syncspec.CanonicalRegistry(a) == syncspec.CanonicalRegistry(b) }
	i := slices.IndexFunc(keys, func(k string) bool { return same(k, host) })
	if i < 0 {
		i = slices.IndexFunc(keys, func(k string) bool { return same(syncspec.AuthKeyHost(k), host) })
	}
	if i >= 0 {
		a := cfg.Auths[keys[i]]
		c := authn.AuthConfig{
			Username: a.Username, Password: a.Password,
			IdentityToken: a.IdentityToken, RegistryToken: a.RegistryToken,
		}
		if a.Auth != "" {
			dec, err := base64.StdEncoding.DecodeString(a.Auth)
			user, pass, ok := strings.Cut(string(dec), ":")
			if err != nil || !ok {
				return nil, fmt.Errorf("%s credentials: invalid auth for %s", what, host)
			}
			c.Username, c.Password = user, pass
		}
		return authn.FromConfig(c), nil
	}
	return nil, fmt.Errorf("%s credentials: no entry for %s", what, host)
}

// transports builds the source and target transports. The source trusts
// the proxy CA and the source CA; the target trusts the proxy CA and its
// own CA and presents the client certificate.
func transports(p options, denied []netip.Prefix, getenv func(string) string) (src, dst http.RoundTripper, err error) {
	proxyCA, err := readOptional(p.proxyCA)
	if err != nil {
		return nil, nil, err
	}
	targetCA, err := readOptional(p.targetCA)
	if err != nil {
		return nil, nil, err
	}
	// Only the proxy from the spec applies, never a lowercase or HTTP_PROXY
	// variable that the image or node happens to set.
	o := registry.Options{CAPEM: proxyCA, NoEnvProxy: true, Window: p.window}
	user, pass := getenv(syncspec.ProxyUserEnv), getenv(syncspec.ProxyPasswordEnv)
	if proxy := getenv("HTTPS_PROXY"); proxy != "" {
		// Never quote the URL: it may hold credentials.
		if o.ProxyURL, err = url.Parse(proxy); err != nil {
			return nil, nil, errors.New("HTTPS_PROXY is not a valid URL")
		}
		if noProxy := getenv("NO_PROXY"); noProxy != "" {
			o.NoProxy = []string{noProxy}
		}
		o.ProxyUser, o.ProxyPassword = user, pass
	} else if user != "" || pass != "" {
		return nil, nil, errors.New("proxy credentials are set but HTTPS_PROXY is not")
	}
	sourceCA, err := readOptional(p.sourceCA)
	if err != nil {
		return nil, nil, err
	}
	so := o
	if len(sourceCA) > 0 {
		so.CAPEM = append(append(slices.Clone(o.CAPEM), '\n'), sourceCA...)
	}
	so.CheckHost = func(ctx context.Context, host string, proxied bool) error {
		return p.checkHost(ctx, host, proxied, denied)
	}
	so.CheckDial = func(a netip.Addr) error { return p.checkAddrs([]netip.Addr{a}, denied) }
	if src, err = registry.NewTransport(so); err != nil {
		return nil, nil, fmt.Errorf("source transport: %w", err)
	}

	if len(targetCA) > 0 {
		o.CAPEM = append(append(o.CAPEM, '\n'), targetCA...)
	}
	cert, err := readOptional(filepath.Join(p.clientCertDir, "tls.crt"))
	if err != nil {
		return nil, nil, err
	}
	key, err := readOptional(filepath.Join(p.clientCertDir, "tls.key"))
	if err != nil {
		return nil, nil, err
	}
	if cert != nil || key != nil {
		c, err := tls.X509KeyPair(cert, key)
		if err != nil {
			return nil, nil, fmt.Errorf("client certificate: %w", err)
		}
		o.ClientCert = &c
	}
	if dst, err = registry.NewTransport(o); err != nil {
		return nil, nil, fmt.Errorf("target transport: %w", err)
	}
	return src, dst, nil
}

// checkSource refuses a source registry that the target does not allow or
// that is an internal address (threat model T6, T16). It runs before any
// registry call; the source transport repeats the address check on every
// request and connection.
func checkSource(ctx context.Context, spec syncspec.Spec, o options, proxied bool) error {
	host := spec.SourceRepo.RegistryStr()
	if !syncspec.AllowedSource(host, spec.AllowedSources) {
		return fmt.Errorf("source: registry %s is not in allowedSources", host)
	}
	name := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		name = h
	}
	if err := o.checkHost(ctx, strings.Trim(name, "[]"), proxied, spec.DeniedPrefixes); err != nil {
		return fmt.Errorf("source: %w", err)
	}
	return nil
}

// checkHost refuses a host name or literal address that resolves to an
// internal address. A proxy resolves names itself and its ACL is the
// control there, so a name the Job cannot resolve passes when the request
// is proxied. Without a proxy a lookup error is transient.
func (o options) checkHost(ctx context.Context, name string, proxied bool, denied []netip.Prefix) error {
	if a, err := netip.ParseAddr(name); err == nil {
		return o.checkAddrs([]netip.Addr{a}, denied)
	}
	ips, err := o.lookup(ctx, name)
	switch {
	case err != nil && proxied:
		return nil
	case err != nil:
		return transientError{fmt.Errorf("resolve %s: %w", name, err)}
	}
	addrs := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip.IP); ok {
			addrs = append(addrs, a)
		}
	}
	if err := o.checkAddrs(addrs, denied); err != nil {
		return fmt.Errorf("%s %w", name, err)
	}
	return nil
}

// cachedLookup resolves each host once per run, so every request to a host
// is checked against the same answer. During the startup window a
// temporary error, such as a resolver rejected until the pod's
// NetworkPolicy is programmed, is retried and not cached, so the next
// request tries again. Behind a proxy a lookup error passes, so a cached
// race failure would skip the check for the whole run.
func cachedLookup(lookup func(context.Context, string) ([]net.IPAddr, error), w *registry.Window) func(context.Context, string) ([]net.IPAddr, error) {
	type answer struct {
		ips []net.IPAddr
		err error
	}
	var mu stdsync.Mutex
	cache := map[string]answer{}
	return func(ctx context.Context, host string) ([]net.IPAddr, error) {
		var a answer
		err := registry.Retry(ctx, w, registry.TemporaryDNS, func() error {
			mu.Lock()
			defer mu.Unlock()
			var ok bool
			if a, ok = cache[host]; !ok {
				a.ips, a.err = lookup(ctx, host)
				if !registry.TemporaryDNS(a.err) || !w.Open() {
					cache[host] = a
				}
			}
			return a.err
		})
		return a.ips, err
	}
}

// checkAddrs refuses an address that syncspec.CheckAddr refuses. Only
// tests set allowLoopback.
func (o options) checkAddrs(addrs []netip.Addr, denied []netip.Prefix) error {
	for _, a := range addrs {
		if o.allowLoopback && a.Unmap().IsLoopback() {
			continue
		}
		if err := syncspec.CheckAddr(a, denied); err != nil {
			return err
		}
	}
	return nil
}

// readOptional returns nil for a missing file and an error for one that
// exists but cannot be read.
func readOptional(path string) ([]byte, error) {
	b, err := os.ReadFile(path) //nolint:gosec // fixed in-pod paths
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

type auditLine struct {
	TS        string `json:"ts"`
	Mirror    string `json:"mirror"`
	Source    string `json:"source"`
	Target    string `json:"target"`
	Action    string `json:"action"`
	Referrers int    `json:"referrers"`
	// UpstreamDigest is set for a mutation-ignored line.
	UpstreamDigest string `json:"upstreamDigest,omitempty"`
	Error          string `json:"error,omitempty"`
	// Scan is set for a tag the gate scanned.
	Scan *auditScan `json:"scan,omitempty"`
	// SkippedReferrers are referrers the gate did not copy.
	SkippedReferrers []string `json:"skippedReferrers,omitempty"`
	// Untag is what a re-scan did with a tag with findings.
	Untag string `json:"untag,omitempty"`
	// SBOM is set for a tag of a mirror with an SBOM policy.
	SBOM *auditSBOM `json:"sbom,omitempty"`
	// ChartDigest is the sha256 of the .tgz of a classic Helm chart and
	// Provenance its signature check: verified, unsigned or unchecked.
	ChartDigest string `json:"chartDigest,omitempty"`
	Provenance  string `json:"provenance,omitempty"`
	// Signature is set for a tag of a mirror with a cosign policy.
	Signature *auditSignature `json:"signature,omitempty"`
}

// audit writes one JSON line per selected tag, newest first. Every tag a
// re-scan read from the target has action rescan.
func audit(w io.Writer, spec syncspec.Spec, res sync.Result, rescan bool) {
	type entry struct {
		a      sync.Artifact
		action string
	}
	byTag := map[string]entry{}
	add := func(as []sync.Artifact, action string) {
		for _, a := range as {
			byTag[a.Tag] = entry{a, action}
		}
	}
	// Later lists win: an overwritten tag is in Copied and Mutated.
	add(res.Unverified, "unverified")
	add(res.Skipped, "skipped")
	add(res.Copied, "copied")
	add(res.Mutated, "mutated")
	add(res.Blocked, "blocked")
	add(res.Untagged, "skipped")
	add(res.Failed, "failed")
	errs := map[string]string{}
	for _, e := range res.Errors {
		if tag, msg, ok := strings.Cut(e, ": "); ok {
			errs[tag] = msg
		}
	}
	enc := json.NewEncoder(w)
	for _, tag := range res.Selected {
		e, ok := byTag[tag]
		if !ok {
			continue
		}
		l := auditLine{
			TS:        e.a.Finished.UTC().Format(time.RFC3339Nano),
			Mirror:    spec.Mirror.Namespace + "/" + spec.Mirror.Name,
			Source:    spec.SourceRepo.String() + ":" + tag,
			Target:    spec.TargetRepo.String() + ":" + tag,
			Action:    e.action,
			Referrers: e.a.Referrers,
			Error:     errs[tag],
			Scan:      newAuditScan(spec.Gate, e.a.Scan),
			Untag:     string(e.a.Untag),
			SBOM:      newAuditSBOM(spec.SBOM, e.a.SBOM),
			Signature: newAuditSignature(spec.Verification, e.a.Signature, e.action != "unverified"),

			ChartDigest: e.a.ChartDigest,
			Provenance:  e.a.Provenance,

			SkippedReferrers: e.a.SkippedReferrers,
		}
		if rescan && e.action != "failed" {
			l.Action = "rescan"
		}
		switch {
		case e.a.UpstreamDigest != "":
			// The target keeps its digest; the source moved on.
			l.Action, l.UpstreamDigest = "mutation-ignored", e.a.UpstreamDigest
			l.Source += "@" + e.a.UpstreamDigest
			l.Target += "@" + e.a.Digest
		case e.a.Digest != "" && spec.Type != syncspec.TypeHelmRepo:
			l.Source += "@" + e.a.Digest
		case e.a.Digest != "":
			// The chart has no source digest: the OCI chart is built here.
			l.Target += "@" + e.a.Digest
		}
		_ = enc.Encode(l)
	}
}

type (
	syncedTag = syncspec.SyncedTag
	report    = syncspec.Report
)

// summarize lists the tags on the target after the run, newest first.
func summarize(res sync.Result) report {
	digests := map[string]string{}
	for _, a := range append(res.Skipped, res.Copied...) {
		digests[a.Tag] = a.Digest
	}
	r := report{
		Copied: len(res.Copied), Skipped: len(res.Skipped), Mutated: len(res.Mutated), Failed: len(res.Failed),
		Synced: []syncedTag{},
		Errors: res.Errors,
	}
	copied := map[string]bool{}
	for _, a := range res.Copied {
		copied[a.Tag] = true
	}
	for _, tag := range res.Selected {
		if d, ok := digests[tag]; ok {
			r.Synced = append(r.Synced, syncedTag{Tag: tag, Digest: d, Copied: copied[tag]})
		}
	}
	for _, a := range res.Pruned {
		r.Pruned = append(r.Pruned, syncedTag{Tag: a.Tag, Digest: a.Digest})
	}
	for _, a := range res.Dropped {
		r.Dropped = append(r.Dropped, syncedTag{Tag: a.Tag, Digest: a.Digest})
	}
	if st := res.Stats; st != nil {
		r.Selection = &syncspec.Selection{
			Listed: st.Listed, Filtered: st.Filtered, NotSemver: st.NotSemver, Prerelease: st.Prerelease,
			OutOfRange: st.OutOfRange, Trimmed: st.Trimmed, Selected: st.Selected, Missing: len(st.Missing),
			MissingTags: st.Missing[:min(len(st.Missing), syncspec.MaxMissingTags)],
		}
	}
	return r
}

// Errors kept first when the report must be truncated, their cap, and the
// most their JSON may take.
const (
	keptErrors   = 2
	keptErrorLen = 1024
	maxKeptJSON  = maxTermination * 3 / 4
)

// encode marshals r within maxTermination bytes. When r does not fit, it
// keeps the first errors cut to keptErrorLen bytes, then as many synced
// tags as fit, then as many further errors as fit, and flags what it cut.
func encode(r report) []byte {
	if r.V == 0 {
		r.V = syncspec.ReportVersion
	}
	if r.Synced == nil {
		r.Synced = []syncedTag{}
	}
	marshal := func(r report) []byte {
		b, _ := json.Marshal(r)
		return b
	}
	fits := func(r report) bool { return len(marshal(r)) <= maxTermination }
	if fits(r) {
		return marshal(r)
	}
	errs, synced := r.Errors, r.Synced
	head, cutAny := keepFirst(errs)
	r.ErrorsTruncated = r.ErrorsTruncated || cutAny
	rest := errs[len(head):]
	withRest := func(k int) []string { return append(slices.Clip(head), rest[:k]...) }

	r.Errors = head
	judged, acceptedBy := r.Judged, r.AcceptedBy
	r.Judged, r.AcceptedBy = nil, nil
	// Gate findings go before synced tags: pod Events depend on them.
	// Each truncation flag is set before the cut is measured, so the flag
	// itself always fits.
	if findings := r.TagFindings; len(findings) > 0 {
		r.Synced = []syncedTag{}
		if !fits(r) {
			r.FindingsTruncated = true
			r.TagFindings = findings[:largest(len(findings), func(k int) bool { r.TagFindings = findings[:k]; return fits(r) })]
		}
		r.Synced = synced
	}
	// Unverified tag names are cut before the synced tags; the counts stay.
	if vr := r.Verification; vr != nil && !fits(r) {
		c, all := *vr, vr.Tags
		r.Verification = &c
		c.Tags = all[:largest(len(all), func(k int) bool { c.Tags = all[:k]; return fits(r) })]
	}
	// SBOM failures are cut before the synced tags; their count stays.
	if failures := r.SBOMFailures; !fits(r) {
		r.SBOMFailures = failures[:largest(len(failures), func(k int) bool { r.SBOMFailures = failures[:k]; return fits(r) })]
	}
	if !fits(r) {
		r.Truncated = true
		r.Synced = synced[:largest(len(synced), func(k int) bool { r.Synced = synced[:k]; return fits(r) })]
	}
	// Pruned and dropped tags are small and kept ahead of the synced tags:
	// they are cut only when no synced tag is left. Those that do not fit stay in the controller's record and are checked again
	// next run; a pruned tag is gone by then and is dropped the second time.
	if pruned, dropped := r.Pruned, r.Dropped; !fits(r) {
		r.PrunedTruncated = true
		r.Pruned = pruned[:largest(len(pruned), func(k int) bool { r.Pruned = pruned[:k]; return fits(r) })]
		r.Dropped = dropped[:largest(len(dropped), func(k int) bool { r.Dropped = dropped[:k]; return fits(r) })]
	}
	// The missing tag names are the last to lose; their count stays.
	if sel := r.Selection; sel != nil && !fits(r) {
		c := *sel
		c.MissingTags = nil
		r.Selection = &c
	}
	// Entries that do not fit are left for a later run: they are neither
	// recorded nor announced yet.
	if r.AcceptedBy = acceptedBy; !fits(r) {
		r.AcceptedBy = acceptedBy[:largest(len(acceptedBy), func(k int) bool { r.AcceptedBy = acceptedBy[:k]; return fits(r) })]
	}
	// Judged tags that do not fit are only scanned again next run.
	if r.Judged = judged; !fits(r) {
		r.JudgedTruncated = true
		r.Judged = judged[:largest(len(judged), func(k int) bool { r.Judged = judged[:k]; return fits(r) })]
	}
	if r.Errors = withRest(len(rest)); !fits(r) {
		r.ErrorsTruncated = true
		r.Errors = withRest(largest(len(rest), func(k int) bool { r.Errors = withRest(k); return fits(r) }))
	}
	return marshal(r)
}

// keepFirst cuts the first keptErrors errors to keptErrorLen bytes. JSON
// escaping can make a string six times longer, so it halves the cut until
// the kept errors take at most maxKeptJSON bytes.
func keepFirst(errs []string) (head []string, cutAny bool) {
	for n := keptErrorLen; ; n /= 2 {
		head, cutAny = head[:0], false
		for _, e := range errs[:min(keptErrors, len(errs))] {
			c := syncspec.Cut(e, n)
			cutAny = cutAny || c != e
			head = append(head, c)
		}
		if b, _ := json.Marshal(head); len(b) <= maxKeptJSON || n == 0 {
			return head, cutAny
		}
	}
}

// largest returns the largest k in [0, n] for which ok(k) holds, assuming
// ok is monotonic.
func largest(n int, ok func(int) bool) int {
	lo, hi := 0, n
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if ok(mid) {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return lo
}

// writeTermination writes the report in a single write. Without a path,
// for example when run by hand, it does nothing.
func writeTermination(stdout io.Writer, path string, r report) {
	if path == "" {
		return
	}
	if err := os.WriteFile(path, encode(r), 0o600); err != nil {
		_ = json.NewEncoder(stdout).Encode(map[string]string{"ts": time.Now().UTC().Format(time.RFC3339), "error": err.Error()})
	}
}
