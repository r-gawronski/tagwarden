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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"sigs.k8s.io/yaml"
)

// Helm OCI media types.
const (
	ConfigMediaType = "application/vnd.cncf.helm.config.v1+json"
	ChartMediaType  = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"
	ProvMediaType   = "application/vnd.cncf.helm.chart.provenance.v1.prov"
)

// OCI is the OCI form of a chart: blobs to upload and the manifest. The
// build is deterministic: the same .tgz and .prov bytes give the same
// manifest digest on every run. It differs from a manual helm push, which
// adds a creation time; compare charts by the .tgz digest.
type OCI struct {
	// Blobs are the config and layers, in manifest order.
	Blobs []v1.Layer
	// Manifest is the raw manifest and Digest its sha256.
	Manifest []byte
	Digest   v1.Hash
}

// RawManifest and MediaType make OCI a remote.Taggable for a manifest put.
func (o *OCI) RawManifest() ([]byte, error) { return o.Manifest, nil }

// MediaType is the manifest media type.
func (o *OCI) MediaType() (types.MediaType, error) { return types.OCIManifestSchema1, nil }

// BuildOCI builds the OCI chart of c. The config is Chart.yaml as JSON with
// sorted keys; the layers are the .tgz bytes, then the .prov if there is one.
func BuildOCI(c *Chart) (*OCI, error) {
	cfg, err := yaml.YAMLToJSON(c.ChartYAML)
	if err != nil {
		return nil, fmt.Errorf("invalid Chart.yaml: %w", err)
	}
	if !json.Valid(cfg) {
		return nil, errors.New("chart metadata is not valid JSON")
	}
	parts := []struct {
		data []byte
		mt   types.MediaType
	}{{cfg, ConfigMediaType}, {c.TGZ, ChartMediaType}}
	if c.Prov != nil {
		parts = append(parts, struct {
			data []byte
			mt   types.MediaType
		}{c.Prov, ProvMediaType})
	}
	o := &OCI{}
	var descs []v1.Descriptor
	for _, p := range parts {
		sum := sha256.Sum256(p.data)
		descs = append(descs, v1.Descriptor{
			MediaType: p.mt, Size: int64(len(p.data)),
			Digest: v1.Hash{Algorithm: "sha256", Hex: hex.EncodeToString(sum[:])},
		})
		o.Blobs = append(o.Blobs, static.NewLayer(p.data, p.mt))
	}
	m := v1.Manifest{SchemaVersion: 2, MediaType: types.OCIManifestSchema1, Config: descs[0], Layers: descs[1:]}
	if o.Manifest, err = json.Marshal(m); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(o.Manifest)
	o.Digest = v1.Hash{Algorithm: "sha256", Hex: hex.EncodeToString(sum[:])}
	return o, nil
}
