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

package syncspec

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	mirrorv1 "github.com/r-gawronski/tagwarden/api/v1"
	"github.com/r-gawronski/tagwarden/internal/vuln"
)

// Fixed paths of a gated sync pod. The sync container and the scanner
// sidecar share them; nothing in them comes from tenant input.
const (
	// LayoutDir holds the OCI layout of the artifact being scanned. The
	// sidecar mounts its volume read-only.
	LayoutDir = "/work/layout"
	// ScanDir is the volume for requests, reports, the sidecar's TMPDIR
	// and, with javaDB PerJob, the Trivy cache.
	ScanDir = "/scan"
	// ScannerCAFile is the optional CA bundle of an https Trivy server.
	ScannerCAFile = "/var/run/tagwarden/scanner-ca/ca.crt"
)

// Sidecar protocol, relative to ScanDir. For a manifest digest
// sha256:<hex> the sync container removes out/<hex>.json and out/<hex>.exit,
// then creates req/<hex>.ready. The sidecar removes the .ready file, runs
// the Trivy client on LayoutDir@sha256:<hex>, writes the report to
// out/<hex>.json and then, last, the exit code to out/<hex>.exit. An SBOM
// request is req/<hex>.<format>, with format cyclonedx or spdx-json, and
// its answer out/<hex>.<format>.json and out/<hex>.<format>.exit. At start
// the sidecar writes `trivy version --format json` to version.json.
const (
	ScanReqDir      = "req"
	ScanOutDir      = "out"
	ScanCacheDir    = "cache"
	ScanVersionFile = "version.json"
	// JavaDBDir is where the Java DB is extracted, relative to ScanDir. Trivy
	// reads it from <cache dir>/java-db.
	JavaDBDir = ScanCacheDir + "/java-db"
)

// Environment of the scanner sidecar. The controller sets every value from
// the target's gate (platform input) and vuln.ReportTemplate; the script
// quotes them, so no value is ever parsed as shell.
const (
	ScannerURLEnv      = "TAGWARDEN_SCANNER_URL"
	ScannerTimeoutEnv  = "TAGWARDEN_SCANNER_TIMEOUT" // a Go duration, for example 10m0s
	ScannerJavaDBEnv   = "TAGWARDEN_JAVA_DB"         // Disabled or PerJob
	ScannerTemplateEnv = "TAGWARDEN_REPORT_TEMPLATE"
)

// SidecarScript is the fixed shell loop of the scanner and SBOM sidecar,
// run with /bin/sh -c. It handles one request at a time and only names that
// are 64 lower-case hex characters with a known suffix: .ready asks for a
// vulnerability scan (ignored without TAGWARDEN_SCANNER_URL), .cyclonedx
// and .spdx-json for an SBOM (ignored without TAGWARDEN_SBOM_TIMEOUT). The
// SBOM format comes from a case on the suffix, never from file content. The
// token comes from TRIVY_TOKEN. The hex check lists the characters: a range
// such as [0-9a-f] depends on the locale and can match upper case. The sync
// container can write the working directory /scan, so --config and
// --ignorefile point at /dev/null: a planted trivy.yaml or .trivyignore
// there is never read. SBOM generation needs no network and no
// vulnerability DB; --cache-backend memory keeps the layer cache out of the
// scan volume.
const SidecarScript = `set -u
cd /scan || exit 1
mkdir -p req out cache
trivy version --format json > version.json.tmp 2>/dev/null && mv -f version.json.tmp version.json
java='--skip-files=**/*.jar,**/*.war,**/*.ear,**/*.par'
if [ "${TAGWARDEN_JAVA_DB:-}" = PerJob ]; then java='--cache-dir=/scan/cache'; fi
ca=''
if [ -f /var/run/tagwarden/scanner-ca/ca.crt ]; then ca='--cacert=/var/run/tagwarden/scanner-ca/ca.crt'; fi
while :; do
  for r in req/*; do
    [ -f "$r" ] || continue
    n=${r#req/}
    rm -f "$r"
    h=${n%%.*}
    case ${n#"$h"} in
      .ready) [ -n "${TAGWARDEN_SCANNER_URL:-}" ] || continue; f='' ;;
      .cyclonedx) [ -n "${TAGWARDEN_SBOM_TIMEOUT:-}" ] || continue; f=cyclonedx ;;
      .spdx-json) [ -n "${TAGWARDEN_SBOM_TIMEOUT:-}" ] || continue; f=spdx-json ;;
      *) continue ;;
    esac
    case $h in *[!0123456789abcdef]*) continue ;; esac
    [ ${#h} -eq 64 ] || continue
    if [ -z "$f" ]; then
      o=out/$h
      trivy image --server "$TAGWARDEN_SCANNER_URL" --token-header Trivy-Token \
        --input "/work/layout@sha256:$h" --scanners vuln \
        --skip-db-update --skip-java-db-update --skip-version-check --disable-telemetry \
        --timeout "$TAGWARDEN_SCANNER_TIMEOUT" --config /dev/null --ignorefile /dev/null "$java" $ca \
        --format template --template "$TAGWARDEN_REPORT_TEMPLATE" > "$o.json"
    else
      o=out/$h.$f
      trivy image --input "/work/layout@sha256:$h" --format "$f" \
        --skip-db-update --skip-java-db-update --offline-scan --skip-version-check \
        --disable-telemetry --cache-backend memory --timeout "$TAGWARDEN_SBOM_TIMEOUT" \
        --config /dev/null --ignorefile /dev/null "$java" > "$o.json"
    fi
    echo $? > "$o.exit.tmp"
    mv -f "$o.exit.tmp" "$o.exit"
  done
  sleep 1
done
`

// Gate scan error reasons and the run-level gate state, as in
// status.findings scanError and the VulnerabilityGate condition.
const (
	GateOK                 = "ok"
	GateDBStale            = "DBStale"
	GateScannerUnavailable = "ScannerUnavailable"
	GateVersionMismatch    = "VersionMismatch"
	GateScanFailed         = "ScanFailed"
)

// Gate is the vulnerability gate of a generated mirror, resolved by the
// controller to plain data. It holds no secret values.
type Gate struct {
	Action         mirrorv1.GateAction        `json:"action"`
	Severity       mirrorv1.SeverityThreshold `json:"severity"`
	IgnoreUnfixed  bool                       `json:"ignoreUnfixed,omitempty"`
	IncludeUnknown bool                       `json:"includeUnknown,omitempty"`
	OnScanError    mirrorv1.GateAction        `json:"onScanError"`
	MaxDBAge       metav1.Duration            `json:"maxDBAge"`
	Scanner        GateScanner                `json:"scanner"`
	// Exceptions are the active VulnerabilityExceptions for this mirror.
	Exceptions []GateException `json:"exceptions,omitempty"`
	// Judged lists the (tag, digest) pairs this mirror has a final verdict
	// for (passed, accepted or findings) from earlier gated runs, as the
	// Jobs reported them in Report.Judged. A tag on the target that is not
	// judged is scanned, so tags copied before the gate or during a scan
	// error are reported too. Never derive it from status.synced: a tag on
	// the target is not a tag that was judged.
	Judged []JudgedTag `json:"judged,omitempty"`
	// JudgedFingerprint is the policy fingerprint Judged was produced
	// under (Report.JudgedFingerprint). When it differs from the current
	// Fingerprint, the Job ignores Judged and judges every tag again.
	JudgedFingerprint string `json:"judgedFingerprint,omitempty"`
	// RescanInterval, when set, bounds how long a judged pair holds: a
	// pair judged longer ago, or without JudgedAt, is scanned again. It
	// also enables re-scan Jobs.
	RescanInterval metav1.Duration `json:"rescanInterval,omitzero"`
	// OnVulnerableTag is what a re-scan does with a tag that has findings.
	OnVulnerableTag mirrorv1.OnVulnerableTag `json:"onVulnerableTag,omitempty"`
	// Untaggable lists the tags a re-scan may delete under Untag: tags this
	// mirror recorded on the target that no other mirror of the target
	// repository selects (the prune rules of threat model T13).
	Untaggable []string `json:"untaggable,omitempty"`
}

// JudgedTag is a judged pair and when the controller recorded it.
type JudgedTag struct {
	Tag      string    `json:"tag"`
	Digest   string    `json:"digest"`
	JudgedAt time.Time `json:"judgedAt,omitzero"`
}

// GateScanner is the Trivy server and client of the gate.
type GateScanner struct {
	// URL is normalised by ScannerURL: a cluster Service host is
	// <svc>.<ns>.svc.<clusterDomain>. with a trailing dot.
	URL string `json:"url"`
	// InCluster means URL is a cluster Service name, so the pod and service
	// CIDRs may be dialled for it. Loopback, link-local and metadata
	// addresses are always refused.
	InCluster bool `json:"inCluster,omitempty"`
	// Version is the client version, pinned with Image. The server must
	// have the same major.minor.
	Version string `json:"version"`
	// Image is the client image, for the audit line only.
	Image   string              `json:"image,omitempty"`
	Timeout metav1.Duration     `json:"timeout"`
	JavaDB  mirrorv1.JavaDBMode `json:"javaDB"`
	// JavaDBRepository is <registry>/<repository>:<tag> in the target
	// registry, required with JavaDB PerJob.
	JavaDBRepository string `json:"javaDBRepository,omitempty"`
}

// GateException is one VulnerabilityException.
type GateException struct {
	Name            string      `json:"name"`
	Namespaces      []string    `json:"namespaces"`
	Repository      string      `json:"repository"`
	Digests         []string    `json:"digests,omitempty"`
	Vulnerabilities []string    `json:"vulnerabilities,omitempty"`
	Expires         metav1.Time `json:"expires"`
}

// ScannerDefaults are the manager's scanner settings for fields the target
// leaves empty.
type ScannerDefaults struct {
	URL, Version, Image string
}

// Gate defaults, as in the CRD.
const (
	DefaultMaxDBAge       = 72 * time.Hour
	DefaultScannerTimeout = 10 * time.Minute
)

// NewGate maps a target's gate, the manager defaults, the exceptions that
// apply to the mirror and the judged pairs onto the spec. It is the only
// place that reads the API gate types for the Job. The scanner URL is
// normalised with ScannerURL for clusterDomain, so the Job and the sidecar
// use the same host as the controller's probe.
func NewGate(g *mirrorv1.VulnerabilityGate, d ScannerDefaults, clusterDomain string, excs []mirrorv1.VulnerabilityException, judged []JudgedTag, judgedFingerprint string) (*Gate, error) {
	out := &Gate{
		Action: mirrorv1.GateActionReport, Severity: mirrorv1.SeverityThresholdCritical,
		IgnoreUnfixed: g.IgnoreUnfixed, IncludeUnknown: g.IncludeUnknown,
		OnScanError: mirrorv1.GateActionReport,
		MaxDBAge:    metav1.Duration{Duration: DefaultMaxDBAge},
		Scanner: GateScanner{
			URL: d.URL, Version: d.Version, Image: d.Image,
			Timeout: metav1.Duration{Duration: DefaultScannerTimeout},
			JavaDB:  mirrorv1.JavaDBDisabled,
		},
		Judged: judged, JudgedFingerprint: judgedFingerprint,
		OnVulnerableTag: g.OnVulnerableTag,
	}
	if g.RescanInterval != nil {
		out.RescanInterval = *g.RescanInterval
	}
	if g.Action != "" {
		out.Action = g.Action
	}
	if g.Severity != "" {
		out.Severity = g.Severity
	}
	if g.OnScanError != "" {
		out.OnScanError = g.OnScanError
	}
	if g.MaxDBAge != nil {
		out.MaxDBAge = *g.MaxDBAge
	}
	if s := g.Scanner; s != nil {
		if s.URL != "" {
			out.Scanner.URL = s.URL
		}
		if s.Image != "" {
			out.Scanner.Image, out.Scanner.Version = s.Image, s.Version
		}
		if s.Timeout != nil {
			out.Scanner.Timeout = *s.Timeout
		}
		if s.JavaDB != "" {
			out.Scanner.JavaDB = s.JavaDB
		}
		out.Scanner.JavaDBRepository = s.JavaDBRepository
	}
	u, inCluster, err := ScannerURL(out.Scanner.URL, clusterDomain)
	if err != nil {
		return nil, fmt.Errorf("scanner url: %w", err)
	}
	out.Scanner.URL, out.Scanner.InCluster = u, inCluster
	for _, e := range excs {
		out.Exceptions = append(out.Exceptions, GateException{
			Name: e.Name, Namespaces: e.Spec.Namespaces, Repository: e.Spec.Repository,
			Digests: e.Spec.Digests, Vulnerabilities: e.Spec.Vulnerabilities, Expires: e.Spec.Expires,
		})
	}
	return out, nil
}

// Policy maps the gate onto the verdict policy.
func (g *Gate) Policy() vuln.Policy {
	sev, _ := vuln.ParseSeverity(string(g.Severity)) // validated by Decode
	return vuln.Policy{
		Action: vuln.Action(g.Action), Severity: sev,
		IgnoreUnfixed: g.IgnoreUnfixed, IncludeUnknown: g.IncludeUnknown,
		OnScanError: vuln.Action(g.OnScanError),
	}
}

// VulnExceptions maps the exceptions onto the verdict input.
func (g *Gate) VulnExceptions() []vuln.Exception {
	out := make([]vuln.Exception, 0, len(g.Exceptions))
	for _, e := range g.Exceptions {
		out = append(out, vuln.Exception{
			Name: e.Name, Namespaces: e.Namespaces, Repository: e.Repository,
			Digests: e.Digests, Vulnerabilities: e.Vulnerabilities, Expires: e.Expires.Time,
		})
	}
	return out
}

// Fingerprint is a stable hash of everything that decides a verdict: the
// policy, the exceptions active at now (with their scope and expiry), the
// scanner major.minor and the javaDB mode. A judged verdict holds only
// under the same fingerprint, so an expired or removed exception, a
// stricter policy, a scanner upgrade or turning on the Java DB makes every
// tag be judged again.
func (g *Gate) Fingerprint(now time.Time) string {
	var excs []GateException
	for _, e := range g.Exceptions {
		if !now.Before(e.Expires.Time) {
			continue
		}
		e.Namespaces, e.Digests, e.Vulnerabilities = slices.Sorted(slices.Values(e.Namespaces)),
			slices.Sorted(slices.Values(e.Digests)), slices.Sorted(slices.Values(e.Vulnerabilities))
		e.Expires = metav1.NewTime(e.Expires.UTC())
		excs = append(excs, e)
	}
	slices.SortFunc(excs, func(a, b GateException) int { return strings.Compare(a.Name, b.Name) })
	v := strings.SplitN(g.Scanner.Version, ".", 3)
	b, _ := json.Marshal(struct {
		Action, Severity, OnScanError string
		IgnoreUnfixed, IncludeUnknown bool
		Scanner, JavaDB               string
		Exceptions                    []GateException
	}{string(g.Action), string(g.Severity), string(g.OnScanError), g.IgnoreUnfixed, g.IncludeUnknown,
		strings.Join(v[:min(2, len(v))], "."), string(g.Scanner.JavaDB), excs})
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

// HexSHA256 matches a lowercase hex SHA-256: a digest hex or a fingerprint.
var HexSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

var (
	versionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	vulnIDPattern  = regexp.MustCompile(`^[A-Z]+-[0-9A-Za-z-]{1,64}$`)
)

// VulnID reports whether id fits the ID pattern of status and reports.
func VulnID(id string) bool { return vulnIDPattern.MatchString(id) }

func (g *Gate) validate(target name.Repository) error {
	for _, a := range []mirrorv1.GateAction{g.Action, g.OnScanError} {
		if a != mirrorv1.GateActionReport && a != mirrorv1.GateActionBlock {
			return fmt.Errorf("unknown action %q", a)
		}
	}
	if _, err := vuln.ParseSeverity(string(g.Severity)); err != nil {
		return err
	}
	if g.MaxDBAge.Duration <= 0 {
		return errors.New("maxDBAge: must be positive")
	}
	if err := g.Scanner.validate(target); err != nil {
		return fmt.Errorf("scanner.%w", err)
	}
	for _, e := range g.Exceptions {
		if e.Name == "" || len(e.Namespaces) == 0 || e.Repository == "" {
			return errors.New("exceptions: name, namespaces and repository are required")
		}
		for _, d := range e.Digests {
			if !digestPattern.MatchString(d) {
				return fmt.Errorf("exceptions: %s: invalid digest", e.Name)
			}
		}
	}
	if g.JudgedFingerprint != "" && !HexSHA256.MatchString(g.JudgedFingerprint) {
		return errors.New("judgedFingerprint: must be 64 hex characters")
	}
	for _, r := range g.Judged {
		if !tagPattern.MatchString(r.Tag) || !digestPattern.MatchString(r.Digest) {
			return errors.New("judged: invalid entry")
		}
	}
	if g.RescanInterval.Duration < 0 {
		return errors.New("rescanInterval: must not be negative")
	}
	switch g.OnVulnerableTag {
	case "", mirrorv1.OnVulnerableTagReport:
	case mirrorv1.OnVulnerableTagUntag:
		if g.Action != mirrorv1.GateActionBlock {
			return errors.New("onVulnerableTag: Untag needs action Block")
		}
	default:
		return fmt.Errorf("onVulnerableTag: unknown value %q", g.OnVulnerableTag)
	}
	for _, t := range g.Untaggable {
		if !tagPattern.MatchString(t) {
			return errors.New("untaggable: invalid tag")
		}
	}
	return nil
}

// Holds reports whether the judged pair j still holds at now: always
// without a rescan interval, else only when it was judged within it.
func (g *Gate) Holds(j JudgedTag, now time.Time) bool {
	return g.RescanInterval.Duration <= 0 || !j.JudgedAt.IsZero() && now.Sub(j.JudgedAt) <= g.RescanInterval.Duration
}

func (s GateScanner) validate(target name.Repository) error {
	u, err := url.Parse(s.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return errors.New("url: must be an http or https URL without a path")
	}
	if !versionPattern.MatchString(s.Version) {
		return errors.New("version: must be <major>.<minor>.<patch>")
	}
	if s.Timeout.Duration <= 0 || s.Timeout.Duration > time.Hour {
		return errors.New("timeout: must be positive and at most 1h")
	}
	return validateJavaDB(s.JavaDB, s.JavaDBRepository, target)
}
