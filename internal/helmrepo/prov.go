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
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"sigs.k8s.io/yaml"
)

// Provenance failures. The Job reports them as the tag error; key material
// never appears in them.
var (
	ErrProvenanceMissing        = errors.New("ProvenanceMissing: chart is not signed (the repository has no .prov file)")
	ErrProvenanceInvalid        = errors.New("ProvenanceInvalid")
	ErrProvenanceDigestMismatch = errors.New("ProvenanceDigestMismatch")
)

// maxKeyringBytes caps a keyring file.
const maxKeyringBytes = 4 << 20

// Keyring is an OpenPGP public keyring.
type Keyring []*openpgp.Entity

// ParseKeyring reads a binary or ASCII-armored public keyring.
func ParseKeyring(data []byte) (Keyring, error) {
	if len(data) > maxKeyringBytes {
		return nil, fmt.Errorf("keyring is larger than %d MiB", maxKeyringBytes>>20)
	}
	kr, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	if err != nil {
		var err2 error
		if kr, err2 = openpgp.ReadKeyRing(bytes.NewReader(data)); err2 != nil {
			return nil, errors.New("keyring is neither an armored nor a binary OpenPGP public keyring")
		}
	}
	if len(kr) == 0 {
		return nil, errors.New("keyring holds no keys")
	}
	return Keyring(kr), nil
}

// Verify checks the .prov of c as helm verify does, and in addition requires
// a signing key that is neither expired nor revoked at now. The signature
// must verify against the keyring and name the sha256 of the .tgz.
func (k Keyring) Verify(c *Chart, now time.Time) error {
	if c.Prov == nil {
		return ErrProvenanceMissing
	}
	block, _ := clearsign.Decode(c.Prov)
	if block == nil {
		return fmt.Errorf("%w: the .prov file is not an OpenPGP clear-signed message", ErrProvenanceInvalid)
	}
	cfg := &packet.Config{Time: func() time.Time { return now }}
	signer, err := openpgp.CheckDetachedSignature(openpgp.EntityList(k), bytes.NewReader(block.Bytes), block.ArmoredSignature.Body, cfg)
	if err != nil {
		return fmt.Errorf("%w: signature does not verify against the keyring: %v", ErrProvenanceInvalid, err)
	}
	if len(signer.Revocations) > 0 {
		return fmt.Errorf("%w: the signing key is revoked", ErrProvenanceInvalid)
	}
	if _, ok := signer.SigningKey(now); !ok {
		return fmt.Errorf("%w: the signing key is expired or revoked", ErrProvenanceInvalid)
	}
	// The signed text is the chart metadata, a "\n...\n" line, then files.
	_, files, ok := strings.Cut(string(block.Plaintext), "\n...\n")
	if !ok {
		return fmt.Errorf("%w: no files section in the signed message", ErrProvenanceInvalid)
	}
	var parsed struct {
		Files map[string]string `json:"files"`
	}
	if err := yaml.Unmarshal([]byte(files), &parsed); err != nil {
		return fmt.Errorf("%w: files section: %v", ErrProvenanceInvalid, err)
	}
	want := "sha256:" + c.Version.Digest
	names := []string{path.Base(c.Version.URL.Path), c.ChartName + "-" + c.Version.Version + ".tgz"}
	found := false
	for _, n := range names {
		got, ok := parsed.Files[n]
		if !ok {
			continue
		}
		found = true
		if got != want {
			return fmt.Errorf("%w: the signed digest of %s is %s, the chart is %s", ErrProvenanceDigestMismatch, n, got, want)
		}
	}
	if !found {
		return fmt.Errorf("%w: the signed files do not list %s", ErrProvenanceInvalid, names[0])
	}
	return nil
}
