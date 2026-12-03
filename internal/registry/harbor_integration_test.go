//go:build harbor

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

package registry

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// Run against a real Harbor with a throwaway project and robot account:
//
//	TAGWARDEN_HARBOR_URL=harbor.example.internal   (host, no scheme)
//	TAGWARDEN_HARBOR_USER='robot$tw4'
//	TAGWARDEN_HARBOR_PASSWORD=...
//	TAGWARDEN_HARBOR_PROJECT=tw4-untag-test
//	TAGWARDEN_HARBOR_CA=/path/ca.pem               (optional)
//	TAGWARDEN_HARBOR_NOTAGDELETE_USER / _PASSWORD  (optional: a robot without
//	                                                tag delete, enables the 403 step)
//	TAGWARDEN_HARBOR_ADMIN_USER / _PASSWORD        (optional: a project admin,
//	                                                enables the 412 step)
//
//	go test -tags harbor -run TestHarborIntegration -v ./internal/registry
//
// The robot needs repository pull and push, artifact read, tag create and
// tag delete. It must not hold artifact delete. Test repositories stay under
// the tw4- prefix; delete the project afterwards.
func TestHarborIntegration(t *testing.T) {
	host := os.Getenv("TAGWARDEN_HARBOR_URL")
	user := os.Getenv("TAGWARDEN_HARBOR_USER")
	pass := os.Getenv("TAGWARDEN_HARBOR_PASSWORD")
	project := os.Getenv("TAGWARDEN_HARBOR_PROJECT")
	if host == "" || user == "" || pass == "" || project == "" {
		t.Skip("TAGWARDEN_HARBOR_URL, _USER, _PASSWORD and _PROJECT are not all set")
	}
	host = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(host, "https://"), "http://"), "/")
	var ca []byte
	if p := os.Getenv("TAGWARDEN_HARBOR_CA"); p != "" {
		var err error
		if ca, err = os.ReadFile(p); err != nil {
			t.Fatal(err)
		}
	}
	rt, err := NewTransport(Options{CAPEM: ca})
	if err != nil {
		t.Fatal(err)
	}
	auth := authn.FromConfig(authn.AuthConfig{Username: user, Password: pass})
	ctx := context.Background()

	suffix := make([]byte, 4)
	_, _ = rand.Read(suffix)
	repoName := host + "/" + project + "/tw4-" + hex.EncodeToString(suffix) + "/app"
	repo, err := name.NewRepository(repoName)
	if err != nil {
		t.Fatal(err)
	}
	opts := []remote.Option{remote.WithAuth(auth), remote.WithTransport(rt), remote.WithContext(ctx)}

	push := func(tag string) v1.Hash {
		t.Helper()
		img, err := random.Image(1024, 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := remote.Write(repo.Tag(tag), img, opts...); err != nil {
			t.Fatalf("push %s: %v", tag, err)
		}
		d, err := img.Digest()
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	resolve := func(tag string) (string, error) {
		desc, err := remote.Head(repo.Tag(tag), opts...)
		if err != nil {
			return "", err
		}
		return desc.Digest.String(), nil
	}

	// Two tags on one digest.
	d1 := push("vuln")
	if err := remote.Tag(repo.Tag("keep"), mustImage(t, repo, d1, opts), opts...); err != nil {
		t.Fatalf("tag keep: %v", err)
	}
	del := HarborDeleteTag(rt, auth, repo)

	t.Run("deletes only the tag", func(t *testing.T) {
		if err := del(ctx, "vuln", d1.String()); err != nil {
			t.Fatalf("delete vuln: %v", err)
		}
		if _, err := resolve("vuln"); err == nil {
			t.Error("vuln still resolves")
		}
		if got, err := resolve("keep"); err != nil || got != d1.String() {
			t.Errorf("keep = %q, %v; want %s", got, err, d1)
		}
		if _, err := remote.Head(repo.Digest(d1.String()), opts...); err != nil {
			t.Errorf("artifact is gone: %v", err)
		}
	})

	t.Run("mismatched digest is not found and changes nothing", func(t *testing.T) {
		d2 := push("keep") // moves keep to a new digest
		err := del(ctx, "keep", d1.String())
		if !errors.Is(err, ErrTagNotFound) {
			t.Fatalf("err = %v, want ErrTagNotFound", err)
		}
		if got, err := resolve("keep"); err != nil || got != d2.String() {
			t.Errorf("keep = %q, %v; want %s", got, err, d2)
		}
	})

	t.Run("robot without tag delete gets 403", func(t *testing.T) {
		ru, rp := os.Getenv("TAGWARDEN_HARBOR_NOTAGDELETE_USER"), os.Getenv("TAGWARDEN_HARBOR_NOTAGDELETE_PASSWORD")
		if ru == "" || rp == "" {
			t.Skip("TAGWARDEN_HARBOR_NOTAGDELETE_USER and _PASSWORD not set")
		}
		d, err := resolve("keep")
		if err != nil {
			t.Fatal(err)
		}
		ro := authn.FromConfig(authn.AuthConfig{Username: ru, Password: rp})
		err = HarborDeleteTag(rt, ro, repo)(ctx, "keep", d)
		if err == nil || !strings.Contains(err.Error(), "(HTTP 403)") {
			t.Fatalf("err = %v, want HTTP 403", err)
		}
		if _, err := resolve("keep"); err != nil {
			t.Errorf("keep is gone: %v", err)
		}
	})

	t.Run("immutable tag gets 412", func(t *testing.T) {
		au, ap := os.Getenv("TAGWARDEN_HARBOR_ADMIN_USER"), os.Getenv("TAGWARDEN_HARBOR_ADMIN_PASSWORD")
		if au == "" || ap == "" {
			t.Skip("TAGWARDEN_HARBOR_ADMIN_USER and _PASSWORD not set")
		}
		d, err := resolve("keep")
		if err != nil {
			t.Fatal(err)
		}
		base := "https://" + host + "/api/v2.0/projects/" + project + "/immutabletagrules"
		call := func(method, url string, body string) (*http.Response, error) {
			req, _ := http.NewRequestWithContext(ctx, method, url, bytes.NewBufferString(body))
			req.SetBasicAuth(au, ap)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Is-Resource-Name", "true")
			return (&http.Client{Transport: rt}).Do(req)
		}
		rule := `{"disabled":false,"action":"immutable","template":"immutable_template",` +
			`"scope_selectors":{"repository":[{"kind":"doublestar","decoration":"repoMatches","pattern":"**"}]},` +
			`"tag_selectors":[{"kind":"doublestar","decoration":"matches","pattern":"keep"}]}`
		resp, err := call(http.MethodPost, base, rule)
		if err != nil {
			t.Fatalf("create immutability rule: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create immutability rule: HTTP %d", resp.StatusCode)
		}
		// Delete only the rule this test created, named by the Location header.
		ruleURL := resp.Header.Get("Location")
		if strings.HasPrefix(ruleURL, "/") {
			ruleURL = "https://" + host + ruleURL
		}
		if !strings.Contains(resp.Header.Get("Location"), "/immutabletagrules/") {
			t.Fatalf("no rule location in the response: %q", resp.Header.Get("Location"))
		}
		t.Cleanup(func() {
			if resp, err := call(http.MethodDelete, ruleURL, ""); err == nil {
				_ = resp.Body.Close()
			}
		})
		err = del(ctx, "keep", d)
		if err == nil || !strings.Contains(err.Error(), "(HTTP 412)") {
			t.Fatalf("err = %v, want HTTP 412 (check which code Harbor uses)", err)
		}
		if _, err := resolve("keep"); err != nil {
			t.Errorf("keep is gone: %v", err)
		}
	})

	t.Run("wrong password gets 401", func(t *testing.T) {
		bad := authn.FromConfig(authn.AuthConfig{Username: user, Password: pass + "x"})
		err := HarborDeleteTag(rt, bad, repo)(ctx, "keep", d1.String())
		if err == nil || !strings.Contains(err.Error(), "(HTTP 401)") {
			t.Fatalf("err = %v, want HTTP 401", err)
		}
	})
}

// mustImage fetches the image behind a digest so a second tag can point at it.
func mustImage(t *testing.T, repo name.Repository, d v1.Hash, opts []remote.Option) v1.Image {
	t.Helper()
	img, err := remote.Image(repo.Digest(d.String()), opts...)
	if err != nil {
		t.Fatalf("fetch %s: %v", d, err)
	}
	return img
}
