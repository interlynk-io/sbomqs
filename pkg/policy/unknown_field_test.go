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

package policy_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/interlynk-io/sbomqs/v2/pkg/policy"
	"github.com/interlynk-io/sbomqs/v2/pkg/sbom"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const minimalSBOM = `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "version": 1,
  "metadata": {"component": {"type": "application", "name": "app", "bom-ref": "app"}},
  "components": [{"type": "library", "name": "a", "licenses": [{"license": {"id": "GPL-3.0-only"}}]}]
}`

func evaluateOnMinimalSBOM(t *testing.T, p policy.Policy) (policy.PolicyResult, error) {
	t.Helper()
	ctx := context.Background()

	doc, err := sbom.NewSBOMDocument(ctx, strings.NewReader(minimalSBOM), sbom.Signature{})
	require.NoError(t, err)

	extractor := policy.NewExtractor(doc)
	extractor.MapFieldWithFunction(ctx)

	return policy.EvaluatePolicyAgainstSBOMs(ctx, p, doc, extractor)
}

func TestUnknownFieldIsAnError(t *testing.T) {
	for _, policyType := range []string{"whitelist", "blacklist", "required"} {
		for _, field := range []string{"licence", "sbom_creator"} {
			t.Run(policyType+" "+field, func(t *testing.T) {
				_, err := evaluateOnMinimalSBOM(t, policy.Policy{
					Name:   "typo",
					Type:   policyType,
					Action: "fail",
					Rules:  []policy.Rule{{Field: field, Values: []string{"GPL-3.0-only"}}},
				})
				assert.ErrorContains(t, err, `unknown field "`+field+`"`)
			})
		}
	}
}

func TestFieldNameIgnoresCase(t *testing.T) {
	result, err := evaluateOnMinimalSBOM(t, policy.Policy{
		Name:   "case",
		Type:   "blacklist",
		Action: "fail",
		Rules:  []policy.Rule{{Field: "License", Values: []string{"GPL-3.0-only"}}},
	})
	require.NoError(t, err)
	assert.Equal(t, "fail", result.OverallResult)
}

func TestSamplePoliciesUseSupportedFields(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "testdata", "policy", "*.yaml"))
	require.NoError(t, err)
	require.NotEmpty(t, files)

	for _, file := range files {
		policies, err := policy.LoadPoliciesFromFile(file)
		require.NoError(t, err, file)

		for _, p := range policies {
			_, err := evaluateOnMinimalSBOM(t, p)
			assert.NoError(t, err, "%s: %s", file, p.Name)
		}
	}
}
