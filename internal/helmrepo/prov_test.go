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
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func newKey(t testing.TB, created time.Time, lifetime uint32) *openpgp.Entity {
	t.Helper()
	cfg := &packet.Config{Time: func() time.Time { return created }, KeyLifetimeSecs: lifetime}
	e, err := openpgp.NewEntity("Chart Signer", "", "signer@example.internal", cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// signProv makes a helm-style .prov: metadata, "...", files, signed at when.
func signProv(t testing.TB, e *openpgp.Entity, files map[string]string, when time.Time) []byte {
	t.Helper()
	var msg strings.Builder
	msg.WriteString("apiVersion: v2\nname: app\nversion: 1.0.0\n\n...\nfiles:\n")
	for k, v := range files {
		fmt.Fprintf(&msg, "  %s: %s\n", k, v)
	}
	var out bytes.Buffer
	w, err := clearsign.Encode(&out, e.PrivateKey, &packet.Config{Time: func() time.Time { return when }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(msg.String())); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func publicRing(t testing.TB, es ...*openpgp.Entity) (armored, binary []byte) {
	t.Helper()
	var bin, arm bytes.Buffer
	aw, err := armor.Encode(&arm, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		if err := e.Serialize(&bin); err != nil {
			t.Fatal(err)
		}
		if err := e.Serialize(aw); err != nil {
			t.Fatal(err)
		}
	}
	_ = aw.Close()
	return arm.Bytes(), bin.Bytes()
}

func provChart(t testing.TB, digestOverride string) *Chart {
	tgz := simpleChart(t, chartName, "1.0.0")
	u, _ := url.Parse("https://charts.example.com/app-1.0.0.tgz")
	d := sum(tgz)
	_ = digestOverride
	return &Chart{Version: Version{Version: "1.0.0", Digest: d, URL: u}, ChartName: chartName, TGZ: tgz}
}

func TestParseKeyring(t *testing.T) {
	e := newKey(t, time.Now(), 0)
	arm, bin := publicRing(t, e)
	for name, data := range map[string][]byte{"armored": arm, "binary": bin} {
		if kr, err := ParseKeyring(data); err != nil || len(kr) != 1 {
			t.Errorf("%s: %v, %d keys", name, err, len(kr))
		}
	}
	for name, data := range map[string][]byte{"empty": nil, "garbage": []byte("not a key"), "huge": make([]byte, maxKeyringBytes+1)} {
		if _, err := ParseKeyring(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestVerify(t *testing.T) {
	now := time.Now()
	good := newKey(t, now.Add(-48*time.Hour), 0)
	other := newKey(t, now.Add(-48*time.Hour), 0)
	expired := newKey(t, now.Add(-48*time.Hour), 3600)
	revoked := newKey(t, now.Add(-48*time.Hour), 0)
	if err := revoked.RevokeKey(packet.NoReason, "", &packet.Config{Time: func() time.Time { return now.Add(-time.Hour) }}); err != nil {
		t.Fatal(err)
	}
	ring := func(es ...*openpgp.Entity) Keyring {
		_, bin := publicRing(t, es...)
		kr, err := ParseKeyring(bin)
		if err != nil {
			t.Fatal(err)
		}
		return kr
	}
	c := provChart(t, "")
	sig := "sha256:" + c.Version.Digest
	files := func(m map[string]string) map[string]string { return m }
	past := now.Add(-24 * time.Hour)

	tests := []struct {
		name string
		ring Keyring
		prov []byte
		want error
	}{
		{"good", ring(good), signProv(t, good, files(map[string]string{tgzName: sig}), now), nil},
		{"good, other key in the ring", ring(other, good), signProv(t, good, files(map[string]string{tgzName: sig}), now), nil},
		{"an unrelated file is listed too", ring(good), signProv(t, good, files(map[string]string{tgzName: sig, "other.tgz": "sha256:00"}), now), nil},
		{"missing", ring(good), nil, ErrProvenanceMissing},
		{"wrong key", ring(other), signProv(t, good, files(map[string]string{tgzName: sig}), now), ErrProvenanceInvalid},
		{"expired key", ring(expired), signProv(t, expired, files(map[string]string{tgzName: sig}), past), ErrProvenanceInvalid},
		{"revoked key", ring(revoked), signProv(t, revoked, files(map[string]string{tgzName: sig}), past), ErrProvenanceInvalid},
		{"digest mismatch", ring(good), signProv(t, good, files(map[string]string{tgzName: "sha256:" + strings.Repeat("0", 64)}), now), ErrProvenanceDigestMismatch},
		{"file not listed", ring(good), signProv(t, good, files(map[string]string{"other-1.0.0.tgz": sig}), now), ErrProvenanceInvalid},
		{"not clear-signed", ring(good), []byte("files:\n  app-1.0.0.tgz: " + sig), ErrProvenanceInvalid},
	}
	for _, tc := range tests {
		c.Prov = tc.prov
		err := tc.ring.Verify(c, now)
		if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}

	// A tampered signed body no longer verifies.
	c.Prov = signProv(t, good, map[string]string{tgzName: sig}, now)
	c.Prov = bytes.Replace(c.Prov, []byte("name: app"), []byte("name: bad"), 1)
	if err := ring(good).Verify(c, now); !errors.Is(err, ErrProvenanceInvalid) {
		t.Errorf("tampered body: %v", err)
	}
}

// The chart URL name is signed too: a repository may name the file freely.
func TestVerifyUsesURLBaseName(t *testing.T) {
	now := time.Now()
	k := newKey(t, now.Add(-time.Hour), 0)
	_, bin := publicRing(t, k)
	ring, _ := ParseKeyring(bin)
	c := provChart(t, "")
	c.Version.URL, _ = url.Parse("https://dl.example.com/releases/app-v1.tgz")
	c.Prov = signProv(t, k, map[string]string{"app-v1.tgz": "sha256:" + c.Version.Digest}, now)
	if err := ring.Verify(c, now); err != nil {
		t.Error(err)
	}
}

func TestFetchWithKeyring(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	good, other := newKey(t, now.Add(-time.Hour), 0), newKey(t, now.Add(-time.Hour), 0)
	f := newFake(t)
	r, v := fetchFixture(t, f, nil)
	_, bin := publicRing(t, good)
	var err error
	if r.Keyring, err = ParseKeyring(bin); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Fetch(ctx, v); !errors.Is(err, ErrProvenanceMissing) {
		t.Errorf("unsigned chart under a keyring: %v", err)
	}
	sig := map[string]string{tgzName: "sha256:" + v.Digest}
	f.files["/app-1.0.0.tgz.prov"] = signProv(t, other, sig, now)
	if _, err := r.Fetch(ctx, v); !errors.Is(err, ErrProvenanceInvalid) {
		t.Errorf("signed by another key: %v", err)
	}
	f.files["/app-1.0.0.tgz.prov"] = signProv(t, good, sig, now)
	c, err := r.Fetch(ctx, v)
	if err != nil || c.Provenance != ProvenanceVerified {
		t.Fatalf("%v, %+v", err, c)
	}
	o, err := BuildOCI(c)
	if err != nil || len(o.Blobs) != 3 {
		t.Errorf("%v, %d blobs", err, len(o.Blobs))
	}
	_ = http.StatusOK
}
