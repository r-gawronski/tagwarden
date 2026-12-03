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

package helmrepo

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r-gawronski/tagwarden/internal/registry"
)

const (
	chartName = "app"
	tgzName   = "app-1.0.0.tgz"
)

// maxIndexHeapMiB is the heap one 16 MiB index may add: the sync container
// has 512Mi and the Go runtime, the HTTP stack and the chart need the rest.
const maxIndexHeapMiB = 300

// chartTGZ builds a chart archive with the given Chart.yaml in <dir>/.
func chartTGZ(t testing.TB, dir, chartYAML string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	name := dir + "/Chart.yaml"
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(chartYAML)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(chartYAML)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func simpleChart(t testing.TB, name, version string) []byte {
	return chartTGZ(t, name, fmt.Sprintf("apiVersion: v2\nname: %s\nversion: %s\ndescription: test\n", name, version))
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// fake is a TLS Helm repository. Paths map to bodies; handlers override.
type fake struct {
	*httptest.Server
	mu       sync.Mutex
	files    map[string][]byte
	handlers map[string]http.HandlerFunc
	seen     []*http.Request
}

func newFake(t testing.TB) *fake {
	f := &fake{files: map[string][]byte{}, handlers: map[string]http.HandlerFunc{}}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.seen = append(f.seen, r.Clone(context.Background()))
		h, body := f.handlers[r.URL.Path], f.files[r.URL.Path]
		f.mu.Unlock()
		switch {
		case h != nil:
			h(w, r)
		case body != nil:
			_, _ = w.Write(body)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fake) host() string { return strings.TrimPrefix(f.URL, "https://") }

func (f *fake) requests(path string) (n int, auth []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.seen {
		if r.URL.Path == path {
			n++
			auth = append(auth, r.Header.Get("Authorization"))
		}
	}
	return n, auth
}

func (f *fake) repo(t testing.TB, repository string) *Repo {
	r, err := New(f.host(), repository, f.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// index renders an index.yaml with one entry per version for the chart.
func index(chart string, entries ...string) []byte {
	return []byte("apiVersion: v1\nentries:\n  " + chart + ":\n" + strings.Join(entries, "") + "generated: \"2026-01-01T00:00:00Z\"\n")
}

func entry(chart, version, digest string, urls ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "  - name: %s\n    version: %s\n", chart, version)
	if digest != "" {
		fmt.Fprintf(&b, "    digest: %s\n", digest)
	}
	if len(urls) > 0 {
		b.WriteString("    urls:\n")
		for _, u := range urls {
			fmt.Fprintf(&b, "    - %s\n", u)
		}
	}
	return b.String()
}

func TestNewSplitsRepositoryPath(t *testing.T) {
	r, err := New("charts.example.com", "stable/sub/app", http.DefaultTransport)
	if err != nil {
		t.Fatal(err)
	}
	if r.IndexURL.String() != "https://charts.example.com/stable/sub/index.yaml" || r.Chart != "app" {
		t.Errorf("got %s, %s", r.IndexURL, r.Chart)
	}
	r, _ = New("charts.example.com:8443", "app", http.DefaultTransport)
	if r.IndexURL.String() != "https://charts.example.com:8443/index.yaml" || r.Chart != "app" {
		t.Errorf("root repository: got %s, %s", r.IndexURL, r.Chart)
	}
	if _, err := New("charts.example.com", "stable/", http.DefaultTransport); err == nil {
		t.Error("an empty chart name was accepted")
	}
}

func TestVersionsRelativeAndAbsoluteURLs(t *testing.T) {
	f := newFake(t)
	tgz := simpleChart(t, chartName, "1.0.0")
	f.files["/stable/index.yaml"] = index(chartName,
		entry(chartName, "1.0.0", sum(tgz), "charts/app-1.0.0.tgz"),
		entry(chartName, "1.1.0+build.5", sum(tgz), "https://other.example.com/app-1.1.0.tgz"),
		entry(chartName, "2.0.0", "sha256:"+strings.ToUpper(sum(tgz)), "/abs/app-2.0.0.tgz"))
	vs, err := f.repo(t, "stable/app").Versions(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 3 {
		t.Fatalf("got %d versions", len(vs))
	}
	for i, want := range []string{"/stable/charts/app-1.0.0.tgz", "https://other.example.com/app-1.1.0.tgz", "/abs/app-2.0.0.tgz"} {
		if vs[i].Err != nil {
			t.Errorf("%s: %v", vs[i].Version, vs[i].Err)
			continue
		}
		got := vs[i].URL.String()
		if i == 1 && got != want || i != 1 && vs[i].URL.Path != want {
			t.Errorf("%s: url %s, want %s", vs[i].Version, got, want)
		}
	}
	if vs[1].Tag != "1.1.0_build.5" || VersionOf(vs[1].Tag) != vs[1].Version {
		t.Errorf("tag %q", vs[1].Tag)
	}
	if vs[2].Digest != sum(tgz) {
		t.Errorf("digest prefix and case not normalised: %s", vs[2].Digest)
	}
}

func TestVersionsEntryErrors(t *testing.T) {
	f := newFake(t)
	d := strings.Repeat("a", 64)
	f.files["/index.yaml"] = index(chartName,
		entry(chartName, "1.0.0", "", "app-1.0.0.tgz"),
		entry(chartName, "1.0.1", "nothex", "app.tgz"),
		entry(chartName, "1.0.2", d),
		entry(chartName, "1.0.3", d, "http://insecure.example.com/app.tgz"),
		entry(chartName, "1.0.4", d, "https://user:pw@charts.example.com/app.tgz"),
		entry(chartName, "1.0.5", d, "a.tgz"),
		entry(chartName, "1.0.5", d, "b.tgz"),
		entry(chartName, "1.0.6", d, "ok.tgz"),
		entry(chartName, "Not_A+Tag!", d, "x.tgz"))
	vs, err := f.repo(t, "app").Versions(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, v := range vs {
		msg := ""
		if v.Err != nil {
			msg = v.Err.Error()
		}
		got[v.Version] = msg
	}
	for version, want := range map[string]string{
		"1.0.0": "has no digest", "1.0.1": "not a sha256", "1.0.2": "has no urls",
		"1.0.3": "not an https URL", "1.0.4": "credentials in the URL", "1.0.5": "more than once", "1.0.6": "",
	} {
		g, ok := got[version]
		if !ok || (want == "" && g != "") || !strings.Contains(g, want) {
			t.Errorf("%s: %q, want substring %q", version, g, want)
		}
	}
	if _, ok := got["Not_A+Tag!"]; ok {
		t.Error("a version that is no OCI tag was listed")
	}
}

func TestVersionsIndexProblems(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)
	f.files["/v2/index.yaml"] = []byte("apiVersion: v2\nentries: {}\n")
	if _, err := f.repo(t, "v2/app").Versions(ctx, 0); err == nil || !strings.Contains(err.Error(), "want v1") {
		t.Errorf("apiVersion v2: %v", err)
	}
	if vs, err := f.repo(t, "other/app").Versions(ctx, 0); err == nil {
		t.Errorf("a missing index gave %v", vs)
	}
	f.files["/n/index.yaml"] = index("someone-else", entry("someone-else", "1.0.0", strings.Repeat("a", 64), "a.tgz"))
	if vs, err := f.repo(t, "n/app").Versions(ctx, 0); err != nil || len(vs) != 0 {
		t.Errorf("chart not in the index: %v, %v", vs, err)
	}
	f.files["/many/index.yaml"] = index(chartName,
		entry(chartName, "1.0.0", strings.Repeat("a", 64), "a.tgz"),
		entry(chartName, "1.0.1", strings.Repeat("a", 64), "a.tgz"))
	if _, err := f.repo(t, "many/app").Versions(ctx, 1); err == nil || !strings.Contains(err.Error(), "more than 1 versions") {
		t.Errorf("maxVersions: %v", err)
	}
	f.handlers["/err/index.yaml"] = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }
	if _, err := f.repo(t, "err/app").Versions(ctx, 0); err == nil || !strings.Contains(err.Error(), "status 500") {
		t.Errorf("500: %v", err)
	}
}

func TestIndexSizeCap(t *testing.T) {
	f := newFake(t)
	pad := bytes.Repeat([]byte("# pad\n"), MaxIndexBytes/6+10)
	body := append(index(chartName), pad...)
	f.files["/plain/index.yaml"] = body
	f.handlers["/gz/index.yaml"] = func(w http.ResponseWriter, r *http.Request) {
		// Small on the wire, over the cap once decoded.
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = zw.Write(body)
		_ = zw.Close()
	}
	for _, p := range []string{"plain/app", "gz/app"} {
		_, err := f.repo(t, p).Versions(context.Background(), 0)
		if err == nil || !strings.Contains(err.Error(), "is larger than 16 MiB") {
			t.Errorf("%s: %v", p, err)
		}
	}
}

func TestAliasBomb(t *testing.T) {
	f := newFake(t)
	var b strings.Builder
	b.WriteString("apiVersion: v1\nentries: {}\na: &a [x,x,x,x,x,x,x,x,x,x]\n")
	prev := "a"
	for i := range 12 {
		cur := fmt.Sprintf("b%d", i)
		fmt.Fprintf(&b, "%s: &%s [*%s,*%s,*%s,*%s,*%s,*%s,*%s,*%s,*%s,*%s]\n", cur, cur, prev, prev, prev, prev, prev, prev, prev, prev, prev, prev)
		prev = cur
	}
	f.files["/index.yaml"] = []byte(b.String())
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := f.repo(t, "app").Versions(context.Background(), 0)
	runtime.ReadMemStats(&after)
	if err == nil {
		t.Error("an alias bomb was accepted")
	}
	if grown := after.TotalAlloc - before.TotalAlloc; grown > 256<<20 {
		t.Errorf("parsing the bomb allocated %d MiB", grown>>20)
	}
}

// A 16 MiB index must parse within the 512Mi limit of the sync container.
func TestLargeIndexMemory(t *testing.T) {
	var b strings.Builder
	b.WriteString("apiVersion: v1\nentries:\n")
	d := strings.Repeat("a", 64)
	for c := 0; b.Len() < MaxIndexBytes-(64<<10); c++ {
		fmt.Fprintf(&b, "  chart%d:\n", c)
		for v := range 20 {
			fmt.Fprintf(&b, "  - name: chart%d\n    version: 1.0.%d\n    description: %s\n    digest: %s\n    urls:\n    - chart%d-1.0.%d.tgz\n", c, v, strings.Repeat("x", 80), d, c, v)
		}
	}
	b.WriteString("  " + chartName + ":\n" + entry(chartName, "1.0.0", d, "app.tgz"))
	if b.Len() > MaxIndexBytes {
		t.Fatalf("test index is %d bytes", b.Len())
	}
	measureIndex(t, b.String())
}

// The densest index the node limit allows: a flow sequence of 1,500,000 nodes.
func TestDenseIndexAtLimitMemory(t *testing.T) {
	// "1," adds one separator; the header lines add a few.
	body := "apiVersion: v1\nentries: {}\nx: [" + strings.Repeat("1,", MaxIndexNodes-10) + "1]\n"
	measureIndex(t, body)
}

// measureIndex parses an index with one version of the chart and checks the
// peak heap growth against the budget.
func measureIndex(t *testing.T, index string) {
	t.Helper()
	f := newFake(t)
	f.files["/index.yaml"] = []byte(index)
	r := f.repo(t, "app")
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	stop, peak := make(chan struct{}), make(chan uint64)
	go func() {
		var top uint64
		for {
			select {
			case <-stop:
				peak <- top
				return
			default:
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				top = max(top, m.HeapInuse)
				time.Sleep(time.Millisecond)
			}
		}
	}()
	vs, err := r.Versions(context.Background(), 0)
	close(stop)
	top := <-peak
	if err != nil || len(vs) > 1 {
		t.Fatalf("%v, %v", vs, err)
	}
	grown := (max(top, base.HeapInuse) - base.HeapInuse) >> 20
	t.Logf("%d bytes of index: peak heap grew by %d MiB", len(index), grown)
	if grown > uint64(maxIndexHeapMiB) {
		t.Errorf("parsing the index grew the heap by %d MiB, over the budget of %d MiB", grown, maxIndexHeapMiB)
	}
}

func fetchFixture(t *testing.T, f *fake, mutate func(tgz []byte) []byte) (*Repo, Version) {
	t.Helper()
	const version = "1.0.0"
	tgz := simpleChart(t, chartName, version)
	f.files["/app-"+version+".tgz"] = tgz
	if mutate != nil {
		f.files["/app-"+version+".tgz"] = mutate(tgz)
	}
	f.files["/index.yaml"] = index(chartName, entry(chartName, version, sum(tgz), "app-"+version+".tgz"))
	r := f.repo(t, "app")
	vs, err := r.Versions(context.Background(), 0)
	if err != nil || len(vs) != 1 {
		t.Fatalf("%v, %v", vs, err)
	}
	return r, vs[0]
}

func TestFetch(t *testing.T) {
	f := newFake(t)
	r, v := fetchFixture(t, f, nil)
	c, err := r.Fetch(context.Background(), v)
	if err != nil {
		t.Fatal(err)
	}
	if sum(c.TGZ) != v.Digest || c.Prov != nil || c.Provenance != ProvenanceUnsigned || c.ChartName != chartName {
		t.Errorf("unexpected chart: prov %v %s", c.Prov != nil, c.Provenance)
	}
	f.files["/app-1.0.0.tgz.prov"] = []byte("anything")
	if c, err = r.Fetch(context.Background(), v); err != nil || string(c.Prov) != "anything" || c.Provenance != ProvenanceUnchecked {
		t.Errorf("without a keyring a .prov is kept unchecked: %v, %s", err, c.Provenance)
	}
}

func TestFetchRefusals(t *testing.T) {
	ctx := context.Background()
	f := newFake(t)

	r, v := fetchFixture(t, f, func(b []byte) []byte { return append(slicesClone(b), 0) })
	if _, err := r.Fetch(ctx, v); err == nil || !strings.Contains(err.Error(), "chart digest mismatch") {
		t.Errorf("tampered chart: %v", err)
	}

	r, v = fetchFixture(t, f, nil)
	r.MaxChartBytes = 100
	if _, err := r.Fetch(ctx, v); err == nil || !strings.Contains(err.Error(), "larger than 100 bytes") {
		t.Errorf("chart over the cap: %v", err)
	}

	r.MaxChartBytes = 0
	// Chart.yaml of another chart or version than the index entry.
	for name, tgz := range map[string][]byte{
		"name":    simpleChart(t, "other", "1.0.0"),
		"version": simpleChart(t, chartName, "9.9.9"),
	} {
		f.files["/app-1.0.0.tgz"] = tgz
		f.files["/index.yaml"] = index(chartName, entry(chartName, "1.0.0", sum(tgz), "app-1.0.0.tgz"))
		vs, _ := r.Versions(ctx, 0)
		if _, err := r.Fetch(ctx, vs[0]); err == nil || !strings.Contains(err.Error(), "the index entry is") {
			t.Errorf("%s mismatch: %v", name, err)
		}
	}

	// No Chart.yaml at depth one.
	for name, tgz := range map[string][]byte{
		"none":   dropChartYAML(),
		"nested": chartTGZ(t, "app/sub", "name: app\nversion: 1.0.0\n"),
		"flat":   chartTGZ(t, ".", "name: app\nversion: 1.0.0\n"),
	} {
		f.files["/app-1.0.0.tgz"] = tgz
		f.files["/index.yaml"] = index(chartName, entry(chartName, "1.0.0", sum(tgz), "app-1.0.0.tgz"))
		vs, _ := r.Versions(ctx, 0)
		if _, err := r.Fetch(ctx, vs[0]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// Provenance 500 and too large fail the tag; 404 is "unsigned".
	r, v = fetchFixture(t, f, nil)
	f.handlers["/app-1.0.0.tgz.prov"] = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }
	if _, err := r.Fetch(ctx, v); err == nil || !strings.Contains(err.Error(), "status 500") {
		t.Errorf(".prov 500: %v", err)
	}
	f.handlers["/app-1.0.0.tgz.prov"] = func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("x"), MaxProvBytes+1))
	}
	if _, err := r.Fetch(ctx, v); err == nil || !strings.Contains(err.Error(), "larger than 65536 bytes") {
		t.Errorf(".prov too large: %v", err)
	}
}

func slicesClone(b []byte) []byte { return append([]byte(nil), b...) }

// dropChartYAML returns an archive with a different file instead of Chart.yaml.
func dropChartYAML() []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	_ = tw.WriteHeader(&tar.Header{Name: "app/values.yaml", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("a:"))
	_ = tw.Close()
	_ = zw.Close()
	return buf.Bytes()
}

func TestGzipBomb(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	big := int64(maxScan) + 1<<20
	_ = tw.WriteHeader(&tar.Header{Name: "app/big.bin", Mode: 0o644, Size: big, Typeflag: tar.TypeReg})
	chunk := make([]byte, 1<<20)
	for n := int64(0); n < big; n += int64(len(chunk)) {
		_, _ = tw.Write(chunk)
	}
	_ = tw.Close()
	_ = zw.Close()
	_, err := chartYAML(buf.Bytes())
	if err == nil || !strings.Contains(err.Error(), "before Chart.yaml") {
		t.Errorf("gzip bomb: %v", err)
	}
	if _, err := chartYAML([]byte("not gzip")); err == nil {
		t.Error("garbage accepted")
	}
	huge := chartTGZ(t, "app", strings.Repeat("a: b\n", maxChartYAML/5+10))
	if _, err := chartYAML(huge); err == nil || !strings.Contains(err.Error(), "Chart.yaml is larger") {
		t.Errorf("huge Chart.yaml: %v", err)
	}
}

func TestBasicAuthOnlyForRepositoryHost(t *testing.T) {
	other := newFake(t)
	f := newFake(t)
	tgz := simpleChart(t, chartName, "1.0.0")
	other.files["/app.tgz"] = tgz
	f.handlers["/redirect.tgz"] = func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/app.tgz", http.StatusFound)
	}
	f.files["/index.yaml"] = index(chartName, entry(chartName, "1.0.0", sum(tgz), "redirect.tgz"))
	// Same transport trusts both test servers.
	pool := f.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	pool.AddCert(other.Certificate())
	r := f.repo(t, "app")
	r.Username, r.Password = "user", "secret"
	vs, err := r.Versions(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Fetch(context.Background(), vs[0]); err != nil {
		t.Fatal(err)
	}
	if _, auth := f.requests("/index.yaml"); len(auth) != 1 || !strings.HasPrefix(auth[0], "Basic ") {
		t.Errorf("index request auth: %v", auth)
	}
	if n, auth := f.requests("/redirect.tgz"); n != 1 || !strings.HasPrefix(auth[0], "Basic ") {
		t.Errorf("chart on the repository host: %d, %v", n, auth)
	}
	if n, auth := other.requests("/app.tgz"); n != 1 || auth[0] != "" {
		t.Errorf("redirect target got credentials: %d, %q", n, auth)
	}
}

func TestRedirectRules(t *testing.T) {
	f := newFake(t)
	tgz := simpleChart(t, chartName, "1.0.0")
	f.files["/app.tgz"] = tgz
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(tgz) }))
	defer plain.Close()
	f.handlers["/to-http.tgz"] = func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/app.tgz", http.StatusFound)
	}
	f.handlers["/userinfo.tgz"] = func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://u:p@"+f.host()+"/app.tgz", http.StatusFound)
	}
	f.handlers["/loop.tgz"] = func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/loop.tgz", http.StatusFound) }
	r := f.repo(t, "app")
	for name, want := range map[string]string{
		"to-http.tgz": "not an https URL", "userinfo.tgz": "credentials in the URL", "loop.tgz": "redirects",
	} {
		u, _ := url.Parse(f.URL + "/" + name)
		if _, err := r.get(context.Background(), u, 1<<20); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
	}
}

func TestErrorsNeverQuoteQueryOrUserinfo(t *testing.T) {
	f := newFake(t)
	r := f.repo(t, "app")
	u, _ := url.Parse(f.URL + "/missing.tgz?token=SECRET")
	_, err := r.get(context.Background(), u, 10)
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("error leaks the query: %v", err)
	}
	u, _ = url.Parse("https://user:SECRET@" + f.host() + "/x")
	if _, err = r.get(context.Background(), u, 10); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("error leaks userinfo: %v", err)
	}
}

func TestBuildOCIIsDeterministic(t *testing.T) {
	tgz := simpleChart(t, chartName, "1.0.0")
	mk := func(prov []byte) *OCI {
		c := &Chart{TGZ: tgz, Prov: prov, ChartYAML: []byte("version: 1.0.0\nname: app\napiVersion: v2\n")}
		o, err := BuildOCI(c)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	a, b := mk(nil), mk(nil)
	if a.Digest != b.Digest || !bytes.Equal(a.Manifest, b.Manifest) {
		t.Error("two builds differ")
	}
	if len(a.Blobs) != 2 || len(mk([]byte("p")).Blobs) != 3 || mk([]byte("p")).Digest == a.Digest {
		t.Error("the .prov layer is not part of the manifest")
	}
	var m struct {
		MediaType string
		Config    struct{ MediaType string }
		Layers    []struct{ MediaType, Digest string }
	}
	if err := json.Unmarshal(mk([]byte("p")).Manifest, &m); err != nil {
		t.Fatal(err)
	}
	if m.MediaType != "application/vnd.oci.image.manifest.v1+json" || m.Config.MediaType != ConfigMediaType ||
		len(m.Layers) != 2 || m.Layers[0].MediaType != ChartMediaType || m.Layers[0].Digest != "sha256:"+sum(tgz) ||
		m.Layers[1].MediaType != ProvMediaType {
		t.Errorf("unexpected manifest %+v", m)
	}
	if strings.Contains(string(a.Manifest), "annotations") || strings.Contains(string(a.Manifest), "created") {
		t.Error("manifest has annotations or a creation time")
	}
}

// The Helm code reaches the network only through the source transport, so
// its address checks apply to the index and to chart hosts.
func TestSourceTransportChecksApply(t *testing.T) {
	f := newFake(t)
	f.files["/index.yaml"] = index(chartName)
	pemCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.Certificate().Raw})
	for name, o := range map[string]registry.Options{
		"host check": {CAPEM: pemCA, NoEnvProxy: true, CheckHost: func(context.Context, string, bool) error { return errors.New("internal address refused") }},
		"dial check": {CAPEM: pemCA, NoEnvProxy: true, CheckDial: func(netip.Addr) error { return errors.New("internal address refused") }},
	} {
		rt, err := registry.NewTransport(o)
		if err != nil {
			t.Fatal(err)
		}
		r, _ := New(f.host(), "app", rt)
		if _, err := r.Versions(context.Background(), 0); err == nil || !strings.Contains(err.Error(), "internal address refused") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

type rewindProbe struct{ rewindable bool }

func (p *rewindProbe) RoundTrip(r *http.Request) (*http.Response, error) {
	p.rewindable = r.Body == nil || r.GetBody != nil
	return nil, errors.New("stop")
}

// The source transport retries a failed dial only for requests it can
// rewind; a GET with http.NoBody is not one.
func TestRequestsAreRewindable(t *testing.T) {
	p := &rewindProbe{}
	r, _ := New("charts.example.com", "app", p)
	_, _ = r.Versions(context.Background(), 0)
	if !p.rewindable {
		t.Error("requests cannot be retried by the source transport")
	}
}

// A dense flow sequence is small in bytes and large in nodes.
func TestIndexNodeLimit(t *testing.T) {
	f := newFake(t)
	f.files["/index.yaml"] = []byte("apiVersion: v1\nentries: {}\nx: [" + strings.Repeat("1,", MaxIndexNodes) + "1]\n")
	if len(f.files["/index.yaml"]) > MaxIndexBytes {
		t.Fatal("test index is over the byte cap")
	}
	_, err := f.repo(t, "app").Versions(context.Background(), 0)
	if err == nil || !strings.Contains(err.Error(), "too complex") {
		t.Errorf("dense index: %v", err)
	}
}

// maxArtifactSize can lower the chart cap but not raise it above 32 MiB.
func TestChartCapIsAtMost32MiB(t *testing.T) {
	f := newFake(t)
	r, v := fetchFixture(t, f, nil)
	f.files["/app-1.0.0.tgz"] = make([]byte, DefaultMaxChartBytes+1)
	r.MaxChartBytes = 1 << 40
	if _, err := r.Fetch(context.Background(), v); err == nil || !strings.Contains(err.Error(), "larger than 33554432 bytes") {
		t.Errorf("chart over 32 MiB: %v", err)
	}
}
