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

// Package helmrepo reads a classic Helm repository (an HTTPS server with an
// index.yaml) and builds the OCI form of one chart version. It talks HTTP
// only through the source transport it is given, so the host and address
// checks of that transport apply to every request and redirect.
package helmrepo

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"runtime/debug"
	"strings"
	"time"

	"sigs.k8s.io/yaml"
)

// Limits from the threat model (T21).
const (
	// MaxIndexBytes caps the decoded index.yaml.
	MaxIndexBytes = 16 << 20
	// DefaultMaxChartBytes caps a chart download when the target sets no
	// maxArtifactSize.
	DefaultMaxChartBytes = 32 << 20
	// MaxProvBytes caps a .prov file.
	MaxProvBytes = 64 << 10
	// MaxIndexNodes bounds the structure of an index. Bytes alone do not
	// bound memory: a dense flow sequence of 16 MiB costs about 190 B per
	// node and would need over 1 GiB. A realistic 16 MiB index has about
	// 740,000 structural bytes; the limit allows twice that, at most about
	// 290 MiB of heap.
	MaxIndexNodes = 1_500_000
	maxRedirects  = 10
	// requestTimeout bounds one download, redirects included.
	requestTimeout = 5 * time.Minute
)

// Repo is one chart of one classic repository.
type Repo struct {
	// IndexURL is https://<host>/<path>/index.yaml.
	IndexURL *url.URL
	// Chart is the chart name, the last segment of the source repository.
	Chart string
	// Username and Password are sent as basic auth to the repository host
	// only, never to a redirect target or another chart host.
	Username, Password string
	// MaxChartBytes lowers the chart download cap below DefaultMaxChartBytes.
	// Zero keeps the default; a positive value can only lower it.
	MaxChartBytes int64
	// Keyring, when not empty, requires a valid .prov for every chart.
	Keyring Keyring

	client *http.Client
}

// New returns the Repo for registry (host[:port]) and repository
// (<repository path>/<chart>). rt is the source transport.
func New(registry, repository string, rt http.RoundTripper) (*Repo, error) {
	dir, chart := path.Split(repository)
	if registry == "" || chart == "" || strings.ContainsAny(registry, "/@?#") {
		return nil, fmt.Errorf("helm repository: invalid source %s/%s", registry, repository)
	}
	r := &Repo{
		IndexURL: &url.URL{Scheme: "https", Host: registry, Path: "/" + dir + "index.yaml"},
		Chart:    chart,
	}
	r.client = &http.Client{
		Transport:     &hostAuth{next: rt, host: r.IndexURL.Host, repo: r},
		CheckRedirect: checkRedirect,
		Timeout:       requestTimeout,
	}
	return r, nil
}

// hostAuth adds basic auth to requests for the repository host. Go's own
// redirect handling would also keep a header for subdomains, so the header is
// added here, per request, instead.
type hostAuth struct {
	next http.RoundTripper
	host string
	repo *Repo
}

func (h *hostAuth) RoundTrip(req *http.Request) (*http.Response, error) {
	if h.repo.Username != "" && sameHost(req.URL.Host, h.host) {
		req = req.Clone(req.Context())
		req.SetBasicAuth(h.repo.Username, h.repo.Password)
	}
	return h.next.RoundTrip(req)
}

func sameHost(a, b string) bool {
	return strings.EqualFold(strings.TrimSuffix(a, ":443"), strings.TrimSuffix(b, ":443"))
}

func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}
	return checkURL(req.URL)
}

// checkURL refuses anything but https without userinfo.
func checkURL(u *url.URL) error {
	switch {
	case u.Scheme != "https":
		return fmt.Errorf("%s is not an https URL", redact(u))
	case u.User != nil:
		return fmt.Errorf("%s has credentials in the URL", redact(u))
	case u.Hostname() == "":
		return fmt.Errorf("%s has no host", redact(u))
	}
	return nil
}

// redact is the URL without userinfo and query, safe for messages.
func redact(u *url.URL) string {
	c := *u
	c.User, c.RawQuery, c.Fragment = nil, "", ""
	return c.String()
}

// errNotFound marks a 404.
var errNotFound = errors.New("not found")

// get reads the decoded body of u, at most limit bytes.
func (r *Repo) get(ctx context.Context, u *url.URL, limit int64) ([]byte, error) {
	if err := checkURL(u); err != nil {
		return nil, err
	}
	// A nil body keeps the request rewindable, so the source transport can
	// retry a dial that fails while the pod's NetworkPolicy is programmed.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := r.client.Do(req)
	if err != nil {
		// Never quote the error of net/http: it holds the full URL.
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err
		}
		return nil, fmt.Errorf("GET %s: %w", redact(u), err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, fmt.Errorf("GET %s: %w", redact(u), errNotFound)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("GET %s: status %d", redact(u), resp.StatusCode)
	}
	body := io.Reader(resp.Body)
	// The transport undoes the gzip it asked for; a server that gzips anyway
	// is decoded here so the limit counts decoded bytes.
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") && !resp.Uncompressed {
		zr, err := gzip.NewReader(body)
		if err != nil {
			return nil, fmt.Errorf("GET %s: %w", redact(u), err)
		}
		defer func() { _ = zr.Close() }()
		body = zr
	}
	b, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", redact(u), err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("GET %s: %w", redact(u), errTooLarge{limit})
	}
	return b, nil
}

type errTooLarge struct{ limit int64 }

func (e errTooLarge) Error() string { return fmt.Sprintf("larger than %d bytes", e.limit) }

// Version is one chart version of the index.
type Version struct {
	// Version is the chart version as the index spells it.
	Version string
	// Tag is the OCI tag: Version with + replaced by _, like helm push.
	Tag string
	// Digest is the sha256 of the .tgz, hex, from the index.
	Digest string
	// URL is the absolute chart URL.
	URL *url.URL
	// Err is why this version cannot be mirrored; set at listing time.
	Err error
}

// ociTag is what an OCI registry accepts as a tag.
var ociTag = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)

// TagOf is the OCI tag of a chart version.
func TagOf(version string) string { return strings.ReplaceAll(version, "+", "_") }

// VersionOf is the chart version of an OCI tag made by TagOf. Chart versions
// are semver, which has no underscore, so the change is lossless.
func VersionOf(tag string) string { return strings.ReplaceAll(tag, "_", "+") }

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

type indexFile struct {
	APIVersion string                     `json:"apiVersion"`
	Entries    map[string]json.RawMessage `json:"entries"`
}

type indexEntry struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Digest  string   `json:"digest"`
	URLs    []string `json:"urls"`
}

// Versions fetches index.yaml once and lists the versions of the chart.
// Versions that cannot be mirrored carry Err; versions whose tag is not a
// valid OCI tag are left out. maxVersions caps the list (zero: no cap).
func (r *Repo) Versions(ctx context.Context, maxVersions int) ([]Version, error) {
	data, err := r.get(ctx, r.IndexURL, MaxIndexBytes)
	if _, ok := errors.AsType[errTooLarge](err); ok {
		return nil, fmt.Errorf("index.yaml of %s is larger than %d MiB", redact(r.IndexURL), MaxIndexBytes>>20)
	}
	if err != nil {
		return nil, err
	}
	if n := structuralBytes(data); n > MaxIndexNodes {
		return nil, fmt.Errorf("index.yaml of %s is too complex: %d structural characters, the limit is %d",
			redact(r.IndexURL), n, MaxIndexNodes)
	}
	// The YAML tree of a large index is several times its size. Collect
	// more eagerly while it lives, so the peak stays well inside the
	// memory limit of the sync container.
	defer debug.SetGCPercent(debug.SetGCPercent(25))
	var idx indexFile
	if err := yaml.Unmarshal(data, &idx); err != nil {
		return nil, fmt.Errorf("index.yaml of %s: %w", redact(r.IndexURL), err)
	}
	if idx.APIVersion != "v1" {
		return nil, fmt.Errorf("index.yaml of %s: apiVersion is %q, want v1", redact(r.IndexURL), idx.APIVersion)
	}
	raw, ok := idx.Entries[r.Chart]
	if !ok {
		return nil, nil
	}
	var entries []indexEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("index.yaml of %s: entries of %s: %w", redact(r.IndexURL), r.Chart, err)
	}
	if maxVersions > 0 && len(entries) > maxVersions {
		return nil, fmt.Errorf("index.yaml of %s lists more than %d versions of %s, the limit (maxListedTags)", redact(r.IndexURL), maxVersions, r.Chart)
	}
	seen := map[string]int{}
	var out []Version
	for _, e := range entries {
		tag := TagOf(e.Version)
		if !ociTag.MatchString(tag) {
			continue
		}
		if i, dup := seen[e.Version]; dup {
			out[i].Err = fmt.Errorf("version %s is listed more than once in the index", e.Version)
			continue
		}
		seen[e.Version] = len(out)
		v := Version{Version: e.Version, Tag: tag}
		v.Digest, v.URL, v.Err = r.resolve(e)
		out = append(out, v)
	}
	return out, nil
}

// structuralBytes counts the bytes that start a YAML node: line breaks,
// commas, colons and flow brackets. It is a cheap upper bound of the nodes.
func structuralBytes(b []byte) int {
	n := 0
	for _, c := range b {
		switch c {
		case '\n', ',', ':', '[', ']', '{', '}':
			n++
		}
	}
	return n
}

// resolve checks the digest and URL of an index entry.
func (r *Repo) resolve(e indexEntry) (string, *url.URL, error) {
	d := strings.TrimPrefix(strings.ToLower(e.Digest), "sha256:")
	switch {
	case e.Digest == "":
		return "", nil, fmt.Errorf("index entry %s %s has no digest", r.Chart, e.Version)
	case !sha256Hex.MatchString(d):
		return "", nil, fmt.Errorf("index entry %s %s has a digest that is not a sha256", r.Chart, e.Version)
	case len(e.URLs) == 0:
		return "", nil, fmt.Errorf("index entry %s %s has no urls", r.Chart, e.Version)
	}
	ref, err := url.Parse(e.URLs[0])
	if err != nil {
		return "", nil, fmt.Errorf("index entry %s %s has an invalid url", r.Chart, e.Version)
	}
	u := r.IndexURL.ResolveReference(ref)
	if err := checkURL(u); err != nil {
		return "", nil, fmt.Errorf("index entry %s %s: %w", r.Chart, e.Version, err)
	}
	return d, u, nil
}

// Chart is a downloaded chart version.
type Chart struct {
	Version Version
	// ChartName is the chart name of Chart.yaml, equal to Repo.Chart.
	ChartName string
	// TGZ is the chart archive, sha256 equal to Version.Digest.
	TGZ []byte
	// ChartYAML is the Chart.yaml inside the archive.
	ChartYAML []byte
	// Prov is the .prov file; nil when the repository has none.
	Prov []byte
	// Provenance is "verified" or "unchecked" (no .prov, or no keyring).
	Provenance string
}

// Provenance outcomes in Chart.Provenance and the audit line.
const (
	ProvenanceVerified  = "verified"
	ProvenanceUnsigned  = "unsigned"
	ProvenanceUnchecked = "unchecked"
)

// Fetch downloads a version, checks its bytes against the index digest and
// Chart.yaml against the index entry, reads the .prov and, with a keyring,
// verifies it. Nothing is pushed by Fetch.
func (r *Repo) Fetch(ctx context.Context, v Version) (*Chart, error) {
	if v.Err != nil {
		return nil, v.Err
	}
	// The .tgz is held in memory, so maxArtifactSize can only lower the cap.
	limit := int64(DefaultMaxChartBytes)
	if r.MaxChartBytes > 0 {
		limit = min(limit, r.MaxChartBytes)
	}
	tgz, err := r.get(ctx, v.URL, limit)
	if err != nil {
		return nil, fmt.Errorf("download chart: %w", err)
	}
	sum := sha256.Sum256(tgz)
	if hex.EncodeToString(sum[:]) != v.Digest {
		return nil, fmt.Errorf("chart digest mismatch: %s has sha256 %x, the index says %s", redact(v.URL), sum, v.Digest)
	}
	cy, err := chartYAML(tgz)
	if err != nil {
		return nil, err
	}
	var meta struct{ Name, Version string }
	if err := yaml.Unmarshal(cy, &meta); err != nil {
		return nil, fmt.Errorf("invalid Chart.yaml: %w", err)
	}
	if meta.Name != r.Chart || meta.Version != v.Version {
		return nil, fmt.Errorf("the chart says it is %s %s, the index entry is %s %s", meta.Name, meta.Version, r.Chart, v.Version)
	}
	c := &Chart{Version: v, ChartName: meta.Name, TGZ: tgz, ChartYAML: cy, Provenance: ProvenanceUnchecked}
	pu := *v.URL
	pu.Path += ".prov"
	if pu.RawPath != "" {
		pu.RawPath += ".prov"
	}
	switch prov, err := r.get(ctx, &pu, MaxProvBytes); {
	case err == nil:
		c.Prov = prov
	case errors.Is(err, errNotFound):
		// Unsigned: the classic repository has no .prov for this chart.
		c.Provenance = ProvenanceUnsigned
	default:
		// Pushing without the .prov would publish another manifest than
		// the next run does.
		return nil, fmt.Errorf("download provenance: %w", err)
	}
	if len(r.Keyring) > 0 {
		if err := r.Keyring.Verify(c, time.Now()); err != nil {
			return nil, err
		}
		c.Provenance = ProvenanceVerified
	} else if c.Prov != nil {
		c.Provenance = ProvenanceUnchecked
	}
	return c, nil
}
