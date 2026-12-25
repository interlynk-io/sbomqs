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
	"strings"
	"testing"

	"github.com/interlynk-io/sbomqs/v2/pkg/policy"
	"github.com/interlynk-io/sbomqs/v2/pkg/sbom"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRequiredFieldWithoutContent checks that a required field with only empty
// values is reported as missing.
func TestRequiredFieldWithoutContent(t *testing.T) {
	const cdx = `{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, `

	testCases := []struct {
		name     string
		field    string
		sbom     string
		expected string
		values   []string
	}{
		{
			name:     "no primary component",
			field:    "sbom_pc",
			sbom:     cdx + `"components": [{"type": "library", "name": "a"}]}`,
			expected: "fail",
		},
		{
			name:     "primary component",
			field:    "sbom_pc",
			sbom:     cdx + `"metadata": {"component": {"type": "application", "name": "app", "bom-ref": "app-ref"}}}`,
			expected: "pass",
			values:   []string{"app", "app-ref"},
		},
		{
			name:     "component author without name and email",
			field:    "author",
			sbom:     cdx + `"components": [{"type": "library", "name": "a", "authors": [{"phone": "1"}]}]}`,
			expected: "fail",
		},
		{
			name:     "component author with only a name",
			field:    "author",
			sbom:     cdx + `"components": [{"type": "library", "name": "a", "authors": [{"name": "Jane"}]}]}`,
			expected: "pass",
			values:   []string{"Jane"},
		},
		{
			name:     "component checksum without content",
			field:    "checksum",
			sbom:     cdx + `"components": [{"type": "library", "name": "a", "hashes": [{"alg": "SHA-256", "content": ""}]}]}`,
			expected: "fail",
		},
		{
			name:     "tool without name",
			field:    "sbom_tool",
			sbom:     cdx + `"metadata": {"tools": {"components": [{"type": "application", "name": ""}]}}}`,
			expected: "fail",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()

			doc, err := sbom.NewSBOMDocument(ctx, strings.NewReader(tc.sbom), sbom.Signature{})
			require.NoError(t, err)

			extractor := policy.NewExtractor(doc)
			extractor.MapFieldWithFunction(ctx)

			p := policy.Policy{
				Name:   "required",
				Type:   "required",
				Action: "fail",
				Rules:  []policy.Rule{{Field: tc.field}},
			}
			result, err := policy.EvaluatePolicyAgainstSBOMs(ctx, p, doc, extractor)
			require.NoError(t, err)

			assert.Equal(t, tc.expected, result.OverallResult)
			require.Len(t, result.RuleResults, 1)
			assert.Equal(t, tc.values, result.RuleResults[0].ActualValues)
		})
	}
}
