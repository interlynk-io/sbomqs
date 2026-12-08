// Copyright 2026 Interlynk.io
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package registry

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/interlynk-io/sbomqs/v2/pkg/sbom"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadProfileConfigFileBSIV21Dependencies(t *testing.T) {
	const config = `
profiles:
  - key: bsi-v2.1
    features:
      - key: comp_depth
        required: true
`
	path := filepath.Join(t.TempDir(), "profile.yaml")
	require.NoError(t, os.WriteFile(path, []byte(config), 0o600))

	profiles, err := ReadProfileConfigFile(path)
	require.NoError(t, err)
	require.Len(t, profiles, 1)
	require.Len(t, profiles[0].Features, 1)

	const bom = `{
	  "bomFormat": "CycloneDX",
	  "specVersion": "1.6",
	  "version": 1,
	  "metadata": {"component": {"type": "application", "name": "app", "bom-ref": "app"}},
	  "components": [{"type": "library", "name": "lib", "bom-ref": "lib"}],
	  "dependencies": [{"ref": "app", "dependsOn": ["lib"]}]
	}`
	doc, err := sbom.NewSBOMDocumentFromBytes(context.Background(), []byte(bom), sbom.Signature{})
	require.NoError(t, err)

	got := profiles[0].Features[0].Evaluate(doc)
	assert.Equal(t, 5.0, got.Score)
	assert.Contains(t, got.Desc, "completeness indication missing")
}
