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
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

const (
	// maxChartYAML caps Chart.yaml.
	maxChartYAML = 1 << 20
	// maxScan caps the decompressed bytes read to find Chart.yaml, so a
	// gzip bomb cannot burn the Job.
	maxScan = 256 << 20
)

// chartYAML returns Chart.yaml of a chart archive: the entry <dir>/Chart.yaml
// at depth one.
func chartYAML(tgz []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		return nil, fmt.Errorf("chart archive: %w", err)
	}
	defer func() { _ = zr.Close() }()
	lim := &io.LimitedReader{R: zr, N: maxScan}
	tr := tar.NewReader(lim)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("chart archive has no Chart.yaml")
		}
		if err != nil {
			if lim.N <= 0 {
				return nil, fmt.Errorf("chart archive: more than %d MiB before Chart.yaml", maxScan>>20)
			}
			return nil, fmt.Errorf("chart archive: %w", err)
		}
		dir, file := path.Split(strings.TrimPrefix(h.Name, "./"))
		if h.Typeflag != tar.TypeReg || file != "Chart.yaml" || strings.Count(strings.Trim(dir, "/"), "/") != 0 || dir == "" {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxChartYAML+1))
		if err != nil {
			return nil, fmt.Errorf("chart archive: %w", err)
		}
		if len(b) > maxChartYAML {
			return nil, fmt.Errorf("the Chart.yaml is larger than %d MiB", maxChartYAML>>20)
		}
		return b, nil
	}
}
