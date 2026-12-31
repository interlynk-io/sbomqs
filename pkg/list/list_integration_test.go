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

package list_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/interlynk-io/sbomqs/v2/pkg/list"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestListCycloneDXDependencyRecords(t *testing.T) {
	for _, fixture := range []struct {
		extension string
		bom       string
	}{
		{
			extension: "json",
			bom: `{
				"bomFormat": "CycloneDX",
				"specVersion": "1.6",
				"version": 1,
				"metadata": {
					"component": {"type": "application", "bom-ref": "app", "name": "App"}
				},
				"components": [
					{"type": "library", "bom-ref": "bridge", "name": "Bridge"},
					{"type": "library", "bom-ref": "linked-leaf", "name": "Linked leaf"},
					{"type": "library", "bom-ref": "isolated", "name": "Isolated"},
					{"type": "library", "bom-ref": "detached-parent", "name": "Detached parent"},
					{"type": "library", "bom-ref": "ref-only", "name": "Ref only"},
					{"type": "library", "bom-ref": "target-only", "name": "Target only"},
					{"type": "library", "bom-ref": "omitted", "name": "Omitted"}
				],
				"dependencies": [
					{"ref": "app", "dependsOn": ["bridge", "target-only"]},
					{"ref": "bridge", "dependsOn": ["linked-leaf"]},
					{"ref": "linked-leaf", "dependsOn": []},
					{"ref": "isolated", "dependsOn": []},
					{"ref": "detached-parent", "dependsOn": ["ref-only"]},
					{"ref": "ref-only"}
				]
			}`,
		},
		{
			extension: "xml",
			bom: `<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
				<metadata>
					<component type="application" bom-ref="app"><name>App</name></component>
				</metadata>
				<components>
					<component type="library" bom-ref="bridge"><name>Bridge</name></component>
					<component type="library" bom-ref="linked-leaf"><name>Linked leaf</name></component>
					<component type="library" bom-ref="isolated"><name>Isolated</name></component>
					<component type="library" bom-ref="detached-parent"><name>Detached parent</name></component>
					<component type="library" bom-ref="ref-only"><name>Ref only</name></component>
					<component type="library" bom-ref="target-only"><name>Target only</name></component>
					<component type="library" bom-ref="omitted"><name>Omitted</name></component>
				</components>
				<dependencies>
					<dependency ref="app">
						<dependency ref="bridge"/>
						<dependency ref="target-only"/>
					</dependency>
					<dependency ref="bridge">
						<dependency ref="linked-leaf"/>
					</dependency>
					<dependency ref="linked-leaf"/>
					<dependency ref="isolated"/>
					<dependency ref="detached-parent">
						<dependency ref="ref-only"/>
					</dependency>
					<dependency ref="ref-only"/>
				</dependencies>
			</bom>`,
		},
	} {
		t.Run(fixture.extension, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dependencies.cdx."+fixture.extension)
			require.NoError(t, os.WriteFile(path, []byte(fixture.bom), 0o600))

			for _, profile := range []string{"", "bsiv11", "bsiv20", "bsiv21"} {
				name := profile
				app, bridge, detached, leaf := "2 direct deps: bridge, target-only", "1 direct deps: linked-leaf", "1 direct deps: ref-only", "leaf node (0 direct deps)"
				if profile == "" {
					name = "generic"
					app, bridge, detached, leaf = "2 direct deps: Bridge, Target only", "1 direct deps: Linked leaf", "1 direct deps: Ref only", "leaf component"
				}

				t.Run(name, func(t *testing.T) {
					params := &list.Params{Path: []string{path}, Profile: profile, Features: []string{"comp_depth"}, Show: true}
					present, err := list.ComponentsListResult(t.Context(), params)
					require.NoError(t, err)
					require.NotNil(t, present)
					assert.Equal(t, 8, present.TotalComponents)
					assert.ElementsMatch(t, []list.ComponentResult{
						{Name: "App", Values: app},
						{Name: "Bridge", Values: bridge},
						{Name: "Linked leaf", Values: leaf},
						{Name: "Isolated", Values: "orphan component: 0 declared direct dependencies"},
						{Name: "Detached parent", Values: "orphan component: " + detached},
						{Name: "Ref only", Values: "orphan component: 0 declared direct dependencies"},
					}, present.Components)

					params.Missing = true
					missing, err := list.ComponentsListResult(t.Context(), params)
					require.NoError(t, err)
					require.NotNil(t, missing)
					assert.ElementsMatch(t, []list.ComponentResult{
						{Name: "Target only", Values: "dependencies unknown (no dependency record)"},
						{Name: "Omitted", Values: "orphan component: dependencies unknown (no dependency record)"},
					}, missing.Components)
				})
			}
		})
	}
}

func TestListCycloneDXDependencyRecordsWithoutPrimary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "no-primary.cdx.json")
	require.NoError(t, os.WriteFile(path, []byte(`{
		"bomFormat": "CycloneDX",
		"specVersion": "1.6",
		"version": 1,
		"components": [{"type": "library", "bom-ref": "lib", "name": "Library"}],
		"dependencies": [{"ref": "lib", "dependsOn": []}]
	}`), 0o600))

	result, err := list.ComponentsListResult(t.Context(), &list.Params{
		Path: []string{path}, Features: []string{"comp_depth"}, Show: true,
	})
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, []list.ComponentResult{
		{Name: "Library", Values: "0 declared direct dependencies"},
	}, result.Components)
}

// ListTestCase represents a single list command integration test
type ListTestCase struct {
	Name                          string
	SBOMFile                      string
	Feature                       string
	Profile                       string
	Missing                       bool
	ExpectedPresentComponentCount int // expected number of components that have the feature present
	ExpectedAbsentComponentCount  int // expected number of components that do not have the feature
	ExpectedTotalComponents       int // total components in the SBOM (for sanity-checking fixture structure)
}

// TestListIntegrationForSPDX3_Generic tests generic (non-profile) features
func TestListIntegrationForSPDX3_Generic(t *testing.T) {
	base := filepath.Join("..", "..", "testdata", "fixtures")

	testCases := []ListTestCase{
		// ============================================================================
		// COMPONENT FIELDS - PRESENT (using spdx3-perfect-score.json)
		// ============================================================================

		// Component name - PRESENT
		{
			Name:                          "Component name - PRESENT in perfect score",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_name",
			ExpectedPresentComponentCount: 2,
		},

		// Component version - PRESENT
		{
			Name:                          "Component version - PRESENT in perfect score",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_version",
			ExpectedPresentComponentCount: 2,
		},
		// Component version - ABSENT
		{
			Name:                         "Component version - ABSENT in no-version",
			SBOMFile:                     filepath.Join(base, "spdx3-no-version.json"),
			Feature:                      "comp_version",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
		},

		// Component supplier - PRESENT
		{
			Name:                          "Component supplier - PRESENT in perfect score",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_supplier",
			ExpectedPresentComponentCount: 2,
		},
		// Component supplier - ABSENT
		{
			Name:                         "Component supplier - ABSENT in no-supplier",
			SBOMFile:                     filepath.Join(base, "spdx3-no-supplier.json"),
			Feature:                      "comp_supplier",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
		},

		// Component checksums - PRESENT
		{
			Name:                          "Component checksums - PRESENT in perfect score",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_checksums",
			ExpectedPresentComponentCount: 2,
		},
		// Component checksums - ABSENT
		{
			Name:                         "Component checksums - ABSENT in no-checksum",
			SBOMFile:                     filepath.Join(base, "spdx3-no-checksum.json"),
			Feature:                      "comp_checksums",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
		},

		// Component PURL - PRESENT
		{
			Name:                          "Component PURL - PRESENT in perfect score",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_purl",
			ExpectedPresentComponentCount: 2,
		},
		// Component PURL - ABSENT
		{
			Name:                         "Component PURL - ABSENT in no-unique-id",
			SBOMFile:                     filepath.Join(base, "spdx3-no-unique-id.json"),
			Feature:                      "comp_purl",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
		},

		// Component CPE - PRESENT
		{
			Name:                          "Component CPE - PRESENT in perfect score",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_cpe",
			ExpectedPresentComponentCount: 2,
		},
		// Component CPE - ABSENT
		{
			Name:                         "Component CPE - ABSENT in no-cpe",
			SBOMFile:                     filepath.Join(base, "spdx3-no-cpe.json"),
			Feature:                      "comp_cpe",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
		},

		// Component copyright - PRESENT
		{
			Name:                          "Component copyright - PRESENT in perfect score",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_copyright",
			ExpectedPresentComponentCount: 2,
		},
		// Component copyright - ABSENT
		{
			Name:                         "Component copyright - ABSENT in no-copyright",
			SBOMFile:                     filepath.Join(base, "spdx3-no-copyright.json"),
			Feature:                      "comp_copyright",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
		},

		// Component type (primary_purpose) - PRESENT
		{
			Name:                          "Component type - PRESENT in perfect score",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_primary_purpose",
			ExpectedPresentComponentCount: 2,
		},
		// Component type - ABSENT
		{
			Name:                         "Component type - ABSENT in no-type",
			SBOMFile:                     filepath.Join(base, "spdx3-no-type.json"),
			Feature:                      "comp_primary_purpose",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
		},

		// Component unique IDs (PURL + CPE) - PRESENT
		{
			Name:                          "Component unique IDs - PRESENT in perfect score",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_uniq_ids",
			ExpectedPresentComponentCount: 2,
		},
		// Component unique IDs - ABSENT
		{
			Name:                         "Component unique IDs - ABSENT in no-unique-id",
			SBOMFile:                     filepath.Join(base, "spdx3-no-unique-id.json"),
			Feature:                      "comp_uniq_ids",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
		},

		// Component licenses (all) - PRESENT
		{
			Name:                          "Component licenses - PRESENT in perfect score",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_licenses",
			ExpectedPresentComponentCount: 2,
		},

		// Component concluded license - PRESENT
		{
			Name:                          "Component concluded license - PRESENT in perfect score",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_concluded_license",
			ExpectedPresentComponentCount: 2,
		},

		// Component declared license - PRESENT
		{
			Name:                          "Component declared license - PRESENT in perfect score",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_declared_license",
			ExpectedPresentComponentCount: 2,
		},

		// Component all licenses (comp_all_licenses) - PRESENT
		{
			Name:                          "Component all licenses - PRESENT in perfect score",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_all_licenses",
			ExpectedPresentComponentCount: 2,
		},

		// ============================================================================
		// DOCUMENT FIELDS - PRESENT (using spdx3-perfect-score.json)
		// ============================================================================

		// Document authors - PRESENT
		{
			Name:                          "Document authors - PRESENT in perfect score",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_authors",
			ExpectedPresentComponentCount: 1,
		},
		// Document authors - ABSENT
		{
			Name:                         "Document authors - ABSENT in no-authors",
			SBOMFile:                     filepath.Join(base, "spdx3-no-authors.json"),
			Feature:                      "sbom_authors",
			Missing:                      true,
			ExpectedAbsentComponentCount: 1,
		},

		// Document timestamp - PRESENT
		{
			Name:                          "Document timestamp - PRESENT in perfect score",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_creation_timestamp",
			ExpectedPresentComponentCount: 1,
		},
		// Document timestamp - ABSENT
		{
			Name:                         "Document timestamp - ABSENT in no-timestamp",
			SBOMFile:                     filepath.Join(base, "spdx3-no-timestamp.json"),
			Feature:                      "sbom_creation_timestamp",
			Missing:                      true,
			ExpectedAbsentComponentCount: 1,
		},

		// Document tool (creator_and_version) - PRESENT
		{
			Name:                          "Document tool - PRESENT in perfect score",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_creator_and_version",
			ExpectedPresentComponentCount: 1,
		},
		// Document tool - ABSENT
		{
			Name:                         "Document tool - ABSENT in no-tool",
			SBOMFile:                     filepath.Join(base, "spdx3-no-tool.json"),
			Feature:                      "sbom_creator_and_version",
			Missing:                      true,
			ExpectedAbsentComponentCount: 1,
		},

		// Document spec version - PRESENT
		{
			Name:                          "Document spec version - PRESENT in perfect score",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_spec_version",
			ExpectedPresentComponentCount: 1,
		},

		// Document spec - PRESENT
		{
			Name:                          "Document spec - PRESENT (spdx)",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_spec",
			ExpectedPresentComponentCount: 1,
		},

		// Document spec file format - PRESENT
		{
			Name:                          "Document spec file format - PRESENT (json)",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_spec_file_format",
			ExpectedPresentComponentCount: 1,
		},

		// Document URI (namespace) - PRESENT
		{
			Name:                          "Document URI - PRESENT in perfect score",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_uri",
			ExpectedPresentComponentCount: 1,
		},

		// Document dependencies - PRESENT
		{
			Name:                          "Document dependencies - PRESENT in with-dependencies",
			SBOMFile:                      filepath.Join(base, "spdx3-with-dependencies.json"),
			Feature:                       "sbom_dependencies",
			ExpectedPresentComponentCount: 1,
		},
		// Document dependencies - ABSENT
		{
			Name:                         "Document dependencies - ABSENT in no-dependencies",
			SBOMFile:                     filepath.Join(base, "spdx3-no-dependencies.json"),
			Feature:                      "sbom_dependencies",
			Missing:                      true,
			ExpectedAbsentComponentCount: 1,
		},
	}

	runListTestCases(t, testCases)
}

// TestListIntegrationForSPDX3_NTIA tests NTIA profile features
func TestListIntegrationForSPDX3_NTIA(t *testing.T) {
	base := filepath.Join("..", "..", "testdata", "fixtures")

	testCases := []ListTestCase{
		// NTIA profile - Component fields
		{
			Name:                          "NTIA profile - comp_name PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_name",
			Profile:                       "ntia-2021",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "NTIA profile - comp_supplier PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_supplier",
			Profile:                       "ntia-2021",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "NTIA profile - comp_uniq_id PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_uniq_id",
			Profile:                       "ntia-2021",
			ExpectedPresentComponentCount: 2,
		},
		// NTIA profile - Document fields
		{
			Name:                          "NTIA profile - sbom_authors PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_authors",
			Profile:                       "ntia-2021",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "NTIA profile - sbom_timestamp PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_timestamp",
			Profile:                       "ntia-2021",
			ExpectedPresentComponentCount: 1,
		},
		// NTIA profile - ABSENT cases
		{
			Name:                         "NTIA profile - comp_supplier ABSENT",
			SBOMFile:                     filepath.Join(base, "spdx3-no-supplier.json"),
			Feature:                      "comp_supplier",
			Profile:                      "ntia-2021",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
		},
	}

	runListTestCases(t, testCases)
}

// TestListIntegrationForSPDX3_BSIv21 tests BSI v2.1 profile features
func TestListIntegrationForSPDX3_BSIv21(t *testing.T) {
	base := filepath.Join("..", "..", "testdata", "fixtures")

	testCases := []ListTestCase{
		// BSI v2.1 profile - Component fields
		{
			Name:                          "BSI v2.1 profile - comp_name PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_name",
			Profile:                       "bsiv21",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v2.1 profile - comp_version PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_version",
			Profile:                       "bsiv21",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v2.1 profile - comp_deployable_hash PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-with-deployable-hash.json"),
			Feature:                       "comp_deployable_hash",
			Profile:                       "bsiv21",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v2.1 profile - comp_source_code_url PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_source_code_url",
			Profile:                       "bsiv21",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v2.1 profile - comp_source_code_url via source artifact",
			SBOMFile:                      filepath.Join(base, "spdx3-with-source-artifact-source-code.json"),
			Feature:                       "comp_source_code_url",
			Profile:                       "bsiv21",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v2.1 profile - comp_executable_prop PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-with-executable-prop.json"),
			Feature:                       "comp_executable_prop",
			Profile:                       "bsiv21",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                         "BSI v2.1 profile - comp_executable_prop ABSENT",
			SBOMFile:                     filepath.Join(base, "spdx3-no-checksum.json"),
			Feature:                      "comp_executable_prop",
			Profile:                      "bsiv21",
			Missing:                      true,
			ExpectedAbsentComponentCount: 1,
		},
		{
			Name:                          "BSI v2.1 profile - comp_archive_prop PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-with-archive-prop.json"),
			Feature:                       "comp_archive_prop",
			Profile:                       "bsiv21",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                         "BSI v2.1 profile - comp_archive_prop ABSENT",
			SBOMFile:                     filepath.Join(base, "spdx3-no-checksum.json"),
			Feature:                      "comp_archive_prop",
			Profile:                      "bsiv21",
			Missing:                      true,
			ExpectedAbsentComponentCount: 1,
		},
		{
			Name:                          "BSI v2.1 profile - comp_structured_prop PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-with-structured-prop.json"),
			Feature:                       "comp_structured_prop",
			Profile:                       "bsiv21",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                         "BSI v2.1 profile - comp_structured_prop ABSENT",
			SBOMFile:                     filepath.Join(base, "spdx3-no-checksum.json"),
			Feature:                      "comp_structured_prop",
			Profile:                      "bsiv21",
			Missing:                      true,
			ExpectedAbsentComponentCount: 1,
		},
		{
			Name:                          "BSI v2.1 profile - comp_download_url PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_download_url",
			Profile:                       "bsiv21",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v2.1 profile - comp_download_url via binary artifact",
			SBOMFile:                      filepath.Join(base, "spdx3-with-binary-artifact-download.json"),
			Feature:                       "comp_download_url",
			Profile:                       "bsiv21",
			ExpectedPresentComponentCount: 2,
		},
		// BSI v2.1 profile - Document fields
		{
			Name:                          "BSI v2.1 profile - comp_original_licenses PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_original_licenses",
			Profile:                       "bsiv21",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                         "BSI v2.1 profile - comp_original_licenses ABSENT",
			SBOMFile:                     filepath.Join(base, "spdx3-no-original-license.json"),
			Feature:                      "comp_original_licenses",
			Profile:                      "bsiv21",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
		},
		{
			Name:                          "BSI v2.1 profile - comp_effective_license PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-with-effective-license.json"),
			Feature:                       "comp_effective_license",
			Profile:                       "bsiv21",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                         "BSI v2.1 profile - comp_effective_license ABSENT",
			SBOMFile:                     filepath.Join(base, "spdx3-no-original-license.json"),
			Feature:                      "comp_effective_license",
			Profile:                      "bsiv21",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
		},
		{
			Name:                          "BSI v2.1 profile - comp_source_hash PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-with-source-code-hash.json"),
			Feature:                       "comp_source_hash",
			Profile:                       "bsiv21",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                         "BSI v2.1 profile - comp_source_hash ABSENT",
			SBOMFile:                     filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                      "comp_source_hash",
			Profile:                      "bsiv21",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
		},
		{
			Name:                          "BSI v2.1 profile - comp_security_txt_url PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-with-security-txt.json"),
			Feature:                       "comp_security_txt_url",
			Profile:                       "bsiv21",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                         "BSI v2.1 profile - comp_security_txt_url ABSENT",
			SBOMFile:                     filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                      "comp_security_txt_url",
			Profile:                      "bsiv21",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
		},
		{
			Name:                          "BSI v2.1 profile - sbom_creator PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_creator",
			Profile:                       "bsiv21",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "BSI v2.1 profile - sbom_timestamp PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_timestamp",
			Profile:                       "bsiv21",
			ExpectedPresentComponentCount: 1,
		},
		// BSI v2.1 profile - ABSENT cases
		{
			Name:                         "BSI v2.1 profile - sbom_timestamp ABSENT",
			SBOMFile:                     filepath.Join(base, "spdx3-no-timestamp.json"),
			Feature:                      "sbom_timestamp",
			Profile:                      "bsiv21",
			Missing:                      true,
			ExpectedAbsentComponentCount: 1,
		},
		{
			Name:                          "BSI v2.1 profile - sbom_bomlinks PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-with-bom-links.json"),
			Feature:                       "sbom_bomlinks",
			Profile:                       "bsiv21",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                         "BSI v2.1 profile - sbom_bomlinks ABSENT",
			SBOMFile:                     filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                      "sbom_bomlinks",
			Profile:                      "bsiv21",
			Missing:                      true,
			ExpectedAbsentComponentCount: 1,
		},
		{
			Name:                         "BSI v2.1 profile - comp_deployable_hash ABSENT",
			SBOMFile:                     filepath.Join(base, "spdx3-no-checksum.json"),
			Feature:                      "comp_deployable_hash",
			Profile:                      "bsiv21",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
		},
		// BSI v2.1 profile - sbom_completeness (new feature)
		{
			Name:                          "BSI v2.1 profile - sbom_completeness PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_completeness",
			Profile:                       "bsiv21",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "BSI v2.1 profile - sbom_completeness PRESENT (contains only)",
			SBOMFile:                      filepath.Join(base, "spdx3-no-dependencies.json"),
			Feature:                       "sbom_completeness",
			Profile:                       "bsiv21",
			ExpectedPresentComponentCount: 1,
		},
	}

	runListTestCases(t, testCases)
}

// TestListIntegrationForSPDX3_BSIv11 tests BSI v1.1 profile features
func TestListIntegrationForSPDX3_BSIv11(t *testing.T) {
	base := filepath.Join("..", "..", "testdata", "fixtures")

	testCases := []ListTestCase{
		// BSI v1.1 profile - Document fields
		{
			Name:                          "BSI v1.1 profile - sbom_creator PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_creator",
			Profile:                       "bsiv11",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "BSI v1.1 profile - sbom_timestamp PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_timestamp",
			Profile:                       "bsiv11",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "BSI v1.1 profile - sbom_uri PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_uri",
			Profile:                       "bsiv11",
			ExpectedPresentComponentCount: 1,
		},
		// BSI v1.1 profile - Component fields
		{
			Name:                          "BSI v1.1 profile - comp_creator PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_creator",
			Profile:                       "bsiv11",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v1.1 profile - comp_name PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_name",
			Profile:                       "bsiv11",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v1.1 profile - comp_version PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_version",
			Profile:                       "bsiv11",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v1.1 profile - comp_depth PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-with-dependencies.json"),
			Feature:                       "comp_depth",
			Profile:                       "bsiv11",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v1.1 profile - comp_license PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_license",
			Profile:                       "bsiv11",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v1.1 profile - comp_hash PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-with-deployable-hash.json"),
			Feature:                       "comp_hash",
			Profile:                       "bsiv11",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v1.1 profile - comp_unique_identifiers PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_unique_identifiers",
			Profile:                       "bsiv11",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v1.1 profile - comp_source_url PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_source_url",
			Profile:                       "bsiv11",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v1.1 profile - comp_executable_url PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_executable_url",
			Profile:                       "bsiv11",
			ExpectedPresentComponentCount: 2,
		},
	}

	runListTestCases(t, testCases)
}

// TestListIntegrationForSPDX3_BSIv20 tests BSI v2.0 profile features
func TestListIntegrationForSPDX3_BSIv20(t *testing.T) {
	base := filepath.Join("..", "..", "testdata", "fixtures")

	testCases := []ListTestCase{
		// BSI v2.0 profile - Document fields
		{
			Name:                          "BSI v2.0 profile - sbom_creator PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_creator",
			Profile:                       "bsiv20",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "BSI v2.0 profile - sbom_timestamp PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_timestamp",
			Profile:                       "bsiv20",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "BSI v2.0 profile - sbom_uri PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_uri",
			Profile:                       "bsiv20",
			ExpectedPresentComponentCount: 1,
		},
		// BSI v2.0 profile - Component fields
		{
			Name:                          "BSI v2.0 profile - comp_creator PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_creator",
			Profile:                       "bsiv20",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v2.0 profile - comp_name PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_name",
			Profile:                       "bsiv20",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v2.0 profile - comp_version PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_version",
			Profile:                       "bsiv20",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v2.0 profile - comp_depth PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-with-dependencies.json"),
			Feature:                       "comp_depth",
			Profile:                       "bsiv20",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v2.0 profile - comp_associated_license PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_associated_license",
			Profile:                       "bsiv20",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v2.0 profile - comp_deployable_hash PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-with-deployable-hash.json"),
			Feature:                       "comp_deployable_hash",
			Profile:                       "bsiv20",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v2.0 profile - comp_source_code_url PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_source_code_url",
			Profile:                       "bsiv20",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v2.0 profile - comp_executable_property PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-with-executable-prop.json"),
			Feature:                       "comp_executable_property",
			Profile:                       "bsiv20",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v2.0 profile - comp_download_url PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_download_url",
			Profile:                       "bsiv20",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v2.0 profile - comp_other_identifiers PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_other_identifiers",
			Profile:                       "bsiv20",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v2.0 profile - comp_concluded_license PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-with-declared-concluded-licenses.json"),
			Feature:                       "comp_concluded_license",
			Profile:                       "bsiv20",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "BSI v2.0 profile - comp_declared_license PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-with-declared-concluded-licenses.json"),
			Feature:                       "comp_declared_license",
			Profile:                       "bsiv20",
			ExpectedPresentComponentCount: 2,
		},
	}

	runListTestCases(t, testCases)
}

// TestListIntegrationForSPDX3_FSCT tests FSCT profile features
func TestListIntegrationForSPDX3_FSCT(t *testing.T) {
	base := filepath.Join("..", "..", "testdata", "fixtures")

	testCases := []ListTestCase{
		// FSCT profile - Document fields
		{
			Name:                          "FSCT profile - sbom_provenance PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_provenance",
			Profile:                       "fsct",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "FSCT profile - sbom_primary_component PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_primary_component",
			Profile:                       "fsct",
			ExpectedPresentComponentCount: 1,
		},
		// FSCT profile - Component fields
		{
			Name:                          "FSCT profile - comp_identity PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_identity",
			Profile:                       "fsct",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "FSCT profile - supplier_attribution PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "supplier_attribution",
			Profile:                       "fsct",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "FSCT profile - comp_unique_id PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_unique_id",
			Profile:                       "fsct",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "FSCT profile - artifact_integrity PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "artifact_integrity",
			Profile:                       "fsct",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "FSCT profile - license_coverage PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "license_coverage",
			Profile:                       "fsct",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "FSCT profile - copyright_coverage PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "copyright_coverage",
			Profile:                       "fsct",
			ExpectedPresentComponentCount: 2,
		},
	}

	runListTestCases(t, testCases)
}

// TestListIntegrationForSPDX3_Interlynk tests Interlynk profile features
func TestListIntegrationForSPDX3_Interlynk(t *testing.T) {
	base := filepath.Join("..", "..", "testdata", "fixtures")

	testCases := []ListTestCase{
		// Interlynk profile - Document fields
		{
			Name:                          "Interlynk profile - sbom_timestamp PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_timestamp",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "Interlynk profile - sbom_authors PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_authors",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "Interlynk profile - sbom_tool PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_tool",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "Interlynk profile - sbom_namespace PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_namespace",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "Interlynk profile - sbom_primary_component PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_primary_component",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "Interlynk profile - sbom_data_license PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_data_license",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "Interlynk profile - sbom_spec_declared PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_spec_declared",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "Interlynk profile - sbom_spec_version PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_spec_version",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "Interlynk profile - sbom_file_format PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_file_format",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 1,
		},
		// Interlynk profile - Component fields
		{
			Name:                          "Interlynk profile - comp_name PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_name",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "Interlynk profile - comp_version PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_version",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "Interlynk profile - comp_local_id PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_local_id",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "Interlynk profile - comp_checksums PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_checksums",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "Interlynk profile - comp_sha256 PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_sha256",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "Interlynk profile - comp_source_code PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_source_code",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "Interlynk profile - comp_supplier PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_supplier",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "Interlynk profile - comp_purpose PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_purpose",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "Interlynk profile - comp_licenses PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_licenses",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "Interlynk profile - comp_valid_licenses PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_valid_licenses",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "Interlynk profile - comp_spdx_listed_license PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_spdx_listed_license",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "Interlynk profile - comp_no_deprecated_licenses PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_no_deprecated_licenses",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "Interlynk profile - comp_no_restrictive_licenses PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_no_restrictive_licenses",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "Interlynk profile - comp_declared_licenses PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_declared_licenses",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "Interlynk profile - comp_purl PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_purl",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "Interlynk profile - comp_cpe PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_cpe",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 2,
		},
		// Interlynk profile - Document fields missing from perfect-score fixture
		{
			Name:                          "Interlynk profile - sbom_lifecycle PRESENT",
			SBOMFile:                      filepath.Join("..", "..", "testdata", "bsi", "spdx3", "v2.1.0-complete-all-fields.json"),
			Feature:                       "sbom_lifecycle",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "Interlynk profile - sbom_completeness PRESENT",
			SBOMFile:                      filepath.Join("..", "..", "testdata", "bsi", "spdx3", "v2.1.0-complete-all-fields.json"),
			Feature:                       "sbom_completeness",
			Profile:                       "interlynk",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                         "Interlynk profile - sbom_signature MISSING in spdx3",
			SBOMFile:                     filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                      "sbom_signature",
			Profile:                      "interlynk",
			Missing:                      true,
			ExpectedAbsentComponentCount: 1,
		},
		{
			Name:                         "Interlynk profile - sbom_lifecycle MISSING in spdx3",
			SBOMFile:                     filepath.Join(base, "spdx3-no-version.json"),
			Feature:                      "sbom_lifecycle",
			Profile:                      "interlynk",
			Missing:                      true,
			ExpectedAbsentComponentCount: 1,
		},
	}

	runListTestCases(t, testCases)
}

// TestListIntegrationForSPDX3_NTIA2026 tests NTIA 2026 profile features
func TestListIntegrationForSPDX3_NTIA2026(t *testing.T) {
	base := filepath.Join("..", "..", "testdata", "fixtures")

	testCases := []ListTestCase{
		// NTIA 2026 profile - Document fields (PRESENT)
		{
			Name:                          "NTIA 2026 profile - sbom_data_format PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_data_format",
			Profile:                       "ntia",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "NTIA 2026 profile - sbom_spec_version PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_spec_version",
			Profile:                       "ntia",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "NTIA 2026 profile - sbom_author PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_author",
			Profile:                       "ntia",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "NTIA 2026 profile - sbom_tool_name PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_tool_name",
			Profile:                       "ntia",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "NTIA 2026 profile - sbom_tool_version PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_tool_version",
			Profile:                       "ntia",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "NTIA 2026 profile - sbom_timestamp PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "sbom_timestamp",
			Profile:                       "ntia",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:                          "NTIA 2026 profile - sbom_relationships PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-with-dependencies.json"),
			Feature:                       "sbom_relationships",
			Profile:                       "ntia",
			ExpectedPresentComponentCount: 1,
		},
		// NTIA 2026 profile - Document fields (ABSENT)
		{
			Name:                         "NTIA 2026 profile - sbom_author ABSENT",
			SBOMFile:                     filepath.Join(base, "spdx3-no-authors.json"),
			Feature:                      "sbom_author",
			Profile:                      "ntia",
			Missing:                      true,
			ExpectedAbsentComponentCount: 1,
		},
		{
			Name:                         "NTIA 2026 profile - sbom_timestamp ABSENT",
			SBOMFile:                     filepath.Join(base, "spdx3-no-timestamp.json"),
			Feature:                      "sbom_timestamp",
			Profile:                      "ntia",
			Missing:                      true,
			ExpectedAbsentComponentCount: 1,
		},
		{
			Name:                         "NTIA 2026 profile - sbom_relationships ABSENT",
			SBOMFile:                     filepath.Join(base, "spdx3-no-dependencies.json"),
			Feature:                      "sbom_relationships",
			Profile:                      "ntia",
			Missing:                      true,
			ExpectedAbsentComponentCount: 1,
		},
		// NTIA 2026 profile - Component fields (PRESENT)
		{
			Name:                          "NTIA 2026 profile - comp_name PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_name",
			Profile:                       "ntia",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "NTIA 2026 profile - comp_version PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_version",
			Profile:                       "ntia",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "NTIA 2026 profile - comp_uniq_id PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_uniq_id",
			Profile:                       "ntia",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "NTIA 2026 profile - comp_producer PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_producer",
			Profile:                       "ntia",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "NTIA 2026 profile - comp_hash_value PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_hash_value",
			Profile:                       "ntia",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "NTIA 2026 profile - comp_hash_algo PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_hash_algo",
			Profile:                       "ntia",
			ExpectedPresentComponentCount: 2,
		},
		{
			Name:                          "NTIA 2026 profile - comp_license PRESENT",
			SBOMFile:                      filepath.Join(base, "spdx3-perfect-score.json"),
			Feature:                       "comp_license",
			Profile:                       "ntia",
			ExpectedPresentComponentCount: 2,
		},
		// NTIA 2026 profile - Component fields (ABSENT)
		{
			Name:                         "NTIA 2026 profile - comp_version ABSENT",
			SBOMFile:                     filepath.Join(base, "spdx3-no-version.json"),
			Feature:                      "comp_version",
			Profile:                      "ntia",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
		},
		{
			Name:                         "NTIA 2026 profile - comp_uniq_id ABSENT",
			SBOMFile:                     filepath.Join(base, "spdx3-no-unique-id.json"),
			Feature:                      "comp_uniq_id",
			Profile:                      "ntia",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
		},
		{
			Name:                         "NTIA 2026 profile - comp_producer ABSENT",
			SBOMFile:                     filepath.Join(base, "spdx3-no-supplier.json"),
			Feature:                      "comp_producer",
			Profile:                      "ntia",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
		},
		{
			Name:                         "NTIA 2026 profile - comp_hash_value ABSENT",
			SBOMFile:                     filepath.Join(base, "spdx3-no-checksum.json"),
			Feature:                      "comp_hash_value",
			Profile:                      "ntia",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
		},
		{
			Name:                         "NTIA 2026 profile - comp_hash_algo ABSENT",
			SBOMFile:                     filepath.Join(base, "spdx3-no-checksum.json"),
			Feature:                      "comp_hash_algo",
			Profile:                      "ntia",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
		},
		{
			Name:                         "NTIA 2026 profile - comp_license ABSENT",
			SBOMFile:                     filepath.Join(base, "spdx3-no-original-license.json"),
			Feature:                      "comp_license",
			Profile:                      "ntia",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
		},
		// Component producer - supplier email only (supplier does NOT satisfy producer)
		{
			Name:                         "NTIA 2026 profile - comp_producer via supplier email only (rejected)",
			SBOMFile:                     filepath.Join(base, "spdx3-with-comp-supplier-email-only.json"),
			Feature:                      "comp_producer",
			Profile:                      "ntia",
			Missing:                      true,
			ExpectedAbsentComponentCount: 1,
		},
		// Component producer - supplier URL only (supplier does NOT satisfy producer)
		{
			Name:                         "NTIA 2026 profile - comp_producer via supplier URL only (rejected)",
			SBOMFile:                     filepath.Join(base, "spdx3-with-comp-supplier-url-only.json"),
			Feature:                      "comp_producer",
			Profile:                      "ntia",
			Missing:                      true,
			ExpectedAbsentComponentCount: 1,
		},
		// Component producer - manufacturer name only
		{
			Name:                          "NTIA 2026 profile - comp_producer via manufacturer name only",
			SBOMFile:                      filepath.Join(base, "spdx3-with-comp-manufacturer-name-only.json"),
			Feature:                       "comp_producer",
			Profile:                       "ntia",
			ExpectedPresentComponentCount: 1,
		},
		// Component producer - manufacturer email only
		{
			Name:                          "NTIA 2026 profile - comp_producer via manufacturer email only",
			SBOMFile:                      filepath.Join(base, "spdx3-with-comp-manufacturer-email-only.json"),
			Feature:                       "comp_producer",
			Profile:                       "ntia",
			ExpectedPresentComponentCount: 1,
		},
		// Component producer - manufacturer URL only
		{
			Name:                          "NTIA 2026 profile - comp_producer via manufacturer URL only",
			SBOMFile:                      filepath.Join(base, "spdx3-with-comp-manufacturer-url-only.json"),
			Feature:                       "comp_producer",
			Profile:                       "ntia",
			ExpectedPresentComponentCount: 1,
		},
	}

	runListTestCases(t, testCases)
}

// TestListIntegrationForCDX_NTIA2026 tests NTIA 2026 profile features with CycloneDX fixtures
func TestListIntegrationForCDX_NTIA2026(t *testing.T) {
	base := filepath.Join("..", "..", "testdata", "fixtures")

	testCases := []ListTestCase{
		// Component producer - author email only (CycloneDX component-level authors)
		{
			Name:                          "NTIA 2026 profile - CDX comp_producer via author email only",
			SBOMFile:                      filepath.Join(base, "cdx-with-comp-author-email-only.json"),
			Feature:                       "comp_producer",
			Profile:                       "ntia",
			ExpectedPresentComponentCount: 1,
		},
	}

	runListTestCases(t, testCases)
}

// TestListIntegrationForSPDX3_SEBI tests SEBI CSCRF profile features with SPDX 3.0 fixtures.
// Uses curated SEBI fixtures in testdata/sebi/spdx3/ for predictable, controlled behavior.
func TestListIntegrationForSPDX3_SEBI(t *testing.T) {
	base := filepath.Join("..", "..", "testdata", "sebi", "spdx3")

	testCases := []ListTestCase{
		// -- PRESENT cases (complete-valid: 2 components, all fields satisfied)
		{
			Name:                          "SEBI SPDX3 - comp_license PRESENT",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx30.json"),
			Feature:                       "comp_license",
			Profile:                       "sebi",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                          "SEBI SPDX3 - comp_supplier PRESENT",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx30.json"),
			Feature:                       "comp_supplier",
			Profile:                       "sebi",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                          "SEBI SPDX3 - comp_hash PRESENT",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx30.json"),
			Feature:                       "comp_hash",
			Profile:                       "sebi",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                          "SEBI SPDX3 - comp_dependencies PRESENT",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx30.json"),
			Feature:                       "comp_dependencies",
			Profile:                       "sebi",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                          "SEBI SPDX3 - comp_known_unknown PRESENT",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx30.json"),
			Feature:                       "comp_known_unknown",
			Profile:                       "sebi",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		// -- ABSENT cases (missing-* fixtures: 2 components, specific field missing on all)
		{
			Name:                         "SEBI SPDX3 - comp_license ABSENT",
			SBOMFile:                     filepath.Join(base, "missing-component-license.spdx30.json"),
			Feature:                      "comp_license",
			Profile:                      "sebi",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		{
			Name:                         "SEBI SPDX3 - comp_supplier ABSENT",
			SBOMFile:                     filepath.Join(base, "missing-component-supplier.spdx30.json"),
			Feature:                      "comp_supplier",
			Profile:                      "sebi",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		{
			Name:                         "SEBI SPDX3 - comp_hash ABSENT",
			SBOMFile:                     filepath.Join(base, "missing-component-hash.spdx30.json"),
			Feature:                      "comp_hash",
			Profile:                      "sebi",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// -- SUPPLIER REJECTED (originator-only: strict check rejects parser copy)
		{
			Name:                         "SEBI SPDX3 - comp_supplier REJECTED (originator-only)",
			SBOMFile:                     filepath.Join(base, "invalid-supplier-originator-only.spdx30.json"),
			Feature:                      "comp_supplier",
			Profile:                      "sebi",
			Missing:                      true,
			ExpectedAbsentComponentCount: 1,
			ExpectedTotalComponents:      1,
		},
		// -- ORPHAN (3 components, 1 orphan → all shown with orphan message)
		{
			Name:                          "SEBI SPDX3 - comp_dependencies ORPHAN",
			SBOMFile:                      filepath.Join(base, "orphan-component.spdx30.json"),
			Feature:                       "comp_dependencies",
			Profile:                       "sebi",
			ExpectedPresentComponentCount: 3, // 3 components shown; orphan flagged explicitly
			ExpectedTotalComponents:       3,
		},
	}

	runListTestCases(t, testCases)
}

// An SPDX 2.3 supplier of NOASSERTION is listed as missing, as the profiles score it.
func TestListIntegrationForSPDX23_NoAssertionSupplier(t *testing.T) {
	sbomFile := filepath.Join("..", "..", "testdata", "sebi", "spdx", "invalid-supplier-noassertion.spdx23.json")

	testCases := []ListTestCase{
		{
			Name:                         "NTIA profile - comp_supplier ABSENT (NOASSERTION)",
			SBOMFile:                     sbomFile,
			Feature:                      "comp_supplier",
			Profile:                      "ntia-2021",
			Missing:                      true,
			ExpectedAbsentComponentCount: 1,
		},
		{
			Name:                         "Interlynk profile - comp_supplier ABSENT (NOASSERTION)",
			SBOMFile:                     sbomFile,
			Feature:                      "comp_supplier",
			Profile:                      "interlynk",
			Missing:                      true,
			ExpectedAbsentComponentCount: 1,
		},
	}

	runListTestCases(t, testCases)
}

// TestListIntegrationForSPDX23_SEBI tests SEBI CSCRF profile features with SPDX 2.3 fixtures.
// Uses curated SEBI fixtures in testdata/sebi/spdx/ for predictable, controlled behavior.
func TestListIntegrationForSPDX23_SEBI(t *testing.T) {
	base := filepath.Join("..", "..", "testdata", "sebi", "spdx")

	testCases := []ListTestCase{
		// -- PRESENT cases (complete-valid: 2 components, all fields satisfied)
		{
			Name:                          "SEBI SPDX23 - comp_license PRESENT",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx23.json"),
			Feature:                       "comp_license",
			Profile:                       "sebi",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                          "SEBI SPDX23 - comp_supplier PRESENT",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx23.json"),
			Feature:                       "comp_supplier",
			Profile:                       "sebi",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                          "SEBI SPDX23 - comp_hash PRESENT",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx23.json"),
			Feature:                       "comp_hash",
			Profile:                       "sebi",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                          "SEBI SPDX23 - comp_dependencies PRESENT",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx23.json"),
			Feature:                       "comp_dependencies",
			Profile:                       "sebi",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		// comp_known_unknown is IGNORED for SPDX 2.3 (no native field) → N/A, not testable via list
		// -- ABSENT cases (missing-* fixtures: 2 components, specific field missing on all)
		{
			Name:                         "SEBI SPDX23 - comp_license ABSENT",
			SBOMFile:                     filepath.Join(base, "missing-component-license.spdx23.json"),
			Feature:                      "comp_license",
			Profile:                      "sebi",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		{
			Name:                         "SEBI SPDX23 - comp_supplier ABSENT",
			SBOMFile:                     filepath.Join(base, "missing-component-supplier.spdx23.json"),
			Feature:                      "comp_supplier",
			Profile:                      "sebi",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		{
			Name:                         "SEBI SPDX23 - comp_hash ABSENT",
			SBOMFile:                     filepath.Join(base, "missing-component-hash.spdx23.json"),
			Feature:                      "comp_hash",
			Profile:                      "sebi",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// -- SUPPLIER REJECTED (NOASSERTION: strict check rejects placeholder)
		{
			Name:                         "SEBI SPDX23 - comp_supplier REJECTED (NOASSERTION)",
			SBOMFile:                     filepath.Join(base, "invalid-supplier-noassertion.spdx23.json"),
			Feature:                      "comp_supplier",
			Profile:                      "sebi",
			Missing:                      true,
			ExpectedAbsentComponentCount: 1,
			ExpectedTotalComponents:      1,
		},
		// -- SUPPLIER REJECTED (originator-only: strict check rejects parser copy)
		{
			Name:                         "SEBI SPDX23 - comp_supplier REJECTED (originator-only)",
			SBOMFile:                     filepath.Join(base, "invalid-supplier-originator-only.spdx23.json"),
			Feature:                      "comp_supplier",
			Profile:                      "sebi",
			Missing:                      true,
			ExpectedAbsentComponentCount: 1,
			ExpectedTotalComponents:      1,
		},
		// -- ORPHAN (3 components, 1 orphan → all shown with orphan message)
		{
			Name:                          "SEBI SPDX23 - comp_dependencies ORPHAN",
			SBOMFile:                      filepath.Join(base, "orphan-component.spdx23.json"),
			Feature:                       "comp_dependencies",
			Profile:                       "sebi",
			ExpectedPresentComponentCount: 3, // 3 components shown; orphan flagged explicitly
			ExpectedTotalComponents:       3,
		},
	}

	runListTestCases(t, testCases)
}

// TestListIntegrationForCDX_SEBI tests SEBI CSCRF profile features with CycloneDX fixtures.
// Uses curated SEBI fixtures in testdata/sebi/cdx/ for predictable, controlled behavior.
func TestListIntegrationForCDX_SEBI(t *testing.T) {
	base := filepath.Join("..", "..", "testdata", "sebi", "cdx")

	testCases := []ListTestCase{
		// -- PRESENT cases (complete-valid: 2 components, all fields satisfied)
		{
			Name:                          "SEBI CDX - comp_license PRESENT",
			SBOMFile:                      filepath.Join(base, "complete-valid.cdx.json"),
			Feature:                       "comp_license",
			Profile:                       "sebi",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                          "SEBI CDX - comp_supplier PRESENT",
			SBOMFile:                      filepath.Join(base, "complete-valid.cdx.json"),
			Feature:                       "comp_supplier",
			Profile:                       "sebi",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                          "SEBI CDX - comp_hash PRESENT",
			SBOMFile:                      filepath.Join(base, "complete-valid.cdx.json"),
			Feature:                       "comp_hash",
			Profile:                       "sebi",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                          "SEBI CDX - comp_dependencies PRESENT",
			SBOMFile:                      filepath.Join(base, "complete-valid.cdx.json"),
			Feature:                       "comp_dependencies",
			Profile:                       "sebi",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                          "SEBI CDX - comp_known_unknown PRESENT",
			SBOMFile:                      filepath.Join(base, "complete-valid.cdx.json"),
			Feature:                       "comp_known_unknown",
			Profile:                       "sebi",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		// -- ABSENT cases (missing-* fixtures: 2 components, specific field missing on all)
		{
			Name:                         "SEBI CDX - comp_license ABSENT",
			SBOMFile:                     filepath.Join(base, "missing-component-license.cdx.json"),
			Feature:                      "comp_license",
			Profile:                      "sebi",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		{
			Name:                         "SEBI CDX - comp_supplier ABSENT",
			SBOMFile:                     filepath.Join(base, "missing-component-supplier.cdx.json"),
			Feature:                      "comp_supplier",
			Profile:                      "sebi",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		{
			Name:                         "SEBI CDX - comp_hash ABSENT",
			SBOMFile:                     filepath.Join(base, "missing-component-hash.cdx.json"),
			Feature:                      "comp_hash",
			Profile:                      "sebi",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// -- ORPHAN (3 components, 1 orphan → all shown with orphan message)
		{
			Name:                          "SEBI CDX - comp_dependencies ORPHAN",
			SBOMFile:                      filepath.Join(base, "orphan-component.cdx.json"),
			Feature:                       "comp_dependencies",
			Profile:                       "sebi",
			ExpectedPresentComponentCount: 3, // 3 components shown; orphan flagged explicitly
			ExpectedTotalComponents:       3,
		},
	}

	runListTestCases(t, testCases)
}

// ============================================================================
// CERT-In Technical Guidelines v2.0 Integration Tests
// ============================================================================

func TestListIntegrationForSPDX3_CERTIN(t *testing.T) {
	base := filepath.Join("..", "..", "testdata", "certin", "spdx3")

	testCases := []ListTestCase{
		// ------------------------------------------------------------------
		// comp_name
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX3 comp_name present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx30.json"),
			Feature:                       "comp_name",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in SPDX3 comp_name absent: 2 components missing name",
			SBOMFile:                     filepath.Join(base, "missing-component-name.spdx30.json"),
			Feature:                      "comp_name",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_version
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX3 comp_version present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx30.json"),
			Feature:                       "comp_version",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in SPDX3 comp_version absent: 2 components missing version",
			SBOMFile:                     filepath.Join(base, "missing-component-version.spdx30.json"),
			Feature:                      "comp_version",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_description
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX3 comp_description present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx30.json"),
			Feature:                       "comp_description",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in SPDX3 comp_description absent: 2 components missing description",
			SBOMFile:                     filepath.Join(base, "missing-component-description.spdx30.json"),
			Feature:                      "comp_description",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_supplier
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX3 comp_supplier present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx30.json"),
			Feature:                       "comp_supplier",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in SPDX3 comp_supplier absent: 2 components missing supplier",
			SBOMFile:                     filepath.Join(base, "missing-component-supplier.spdx30.json"),
			Feature:                      "comp_supplier",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_license
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX3 comp_license present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx30.json"),
			Feature:                       "comp_license",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in SPDX3 comp_license absent: 2 components missing license",
			SBOMFile:                     filepath.Join(base, "missing-component-license.spdx30.json"),
			Feature:                      "comp_license",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_hash
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX3 comp_hash present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx30.json"),
			Feature:                       "comp_hash",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in SPDX3 comp_hash absent: 2 components missing hash",
			SBOMFile:                     filepath.Join(base, "missing-component-hash.spdx30.json"),
			Feature:                      "comp_hash",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_uniq_id
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX3 comp_uniq_id present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx30.json"),
			Feature:                       "comp_uniq_id",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in SPDX3 comp_uniq_id absent: 2 components missing PURL",
			SBOMFile:                     filepath.Join(base, "missing-component-uniq-id.spdx30.json"),
			Feature:                      "comp_uniq_id",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_dependencies
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX3 comp_dependencies present: 2 components in graph",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx30.json"),
			Feature:                       "comp_dependencies",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                          "cert-in SPDX3 comp_dependencies orphan: 3 components (1 orphan)",
			SBOMFile:                      filepath.Join(base, "orphan-component.spdx30.json"),
			Feature:                       "comp_dependencies",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 3,
			ExpectedTotalComponents:       3,
		},
		// ------------------------------------------------------------------
		// comp_known_unknown
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX3 comp_known_unknown present: 2 components complete",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx30.json"),
			Feature:                       "comp_known_unknown",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in SPDX3 comp_known_unknown absent: 2 components missing completeness",
			SBOMFile:                     filepath.Join(base, "missing-component-known-unknown.spdx30.json"),
			Feature:                      "comp_known_unknown",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_executable_prop (logical exempt — no filename in SPDX 3.0 packages)
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX3 comp_executable_prop: logical exempt → 2 present",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx30.json"),
			Feature:                       "comp_executable_prop",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		// ------------------------------------------------------------------
		// comp_archive_prop (logical exempt)
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX3 comp_archive_prop: logical exempt → 2 present",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx30.json"),
			Feature:                       "comp_archive_prop",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		// ------------------------------------------------------------------
		// comp_structured_prop (logical exempt)
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX3 comp_structured_prop: logical exempt → 2 present",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx30.json"),
			Feature:                       "comp_structured_prop",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		// ------------------------------------------------------------------
		// sbom_author (document-level)
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX3 sbom_author present",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx30.json"),
			Feature:                       "sbom_author",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:     "cert-in SPDX3 sbom_author absent",
			SBOMFile: filepath.Join(base, "missing-sbom-author.spdx30.json"),
			Feature:  "sbom_author",
			Profile:  "cert-in",
			Missing:  true,
		},
		// ------------------------------------------------------------------
		// sbom_timestamp (document-level)
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX3 sbom_timestamp present",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx30.json"),
			Feature:                       "sbom_timestamp",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:     "cert-in SPDX3 sbom_timestamp absent",
			SBOMFile: filepath.Join(base, "missing-sbom-timestamp.spdx30.json"),
			Feature:  "sbom_timestamp",
			Profile:  "cert-in",
			Missing:  true,
		},
	}

	runListTestCases(t, testCases)
}

func TestListIntegrationForSPDX23_CERTIN(t *testing.T) {
	base := filepath.Join("..", "..", "testdata", "certin", "spdx")

	testCases := []ListTestCase{
		// ------------------------------------------------------------------
		// comp_name
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX23 comp_name present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx23.json"),
			Feature:                       "comp_name",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in SPDX23 comp_name absent: 2 components missing name",
			SBOMFile:                     filepath.Join(base, "missing-component-name.spdx23.json"),
			Feature:                      "comp_name",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_version
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX23 comp_version present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx23.json"),
			Feature:                       "comp_version",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in SPDX23 comp_version absent: 2 components missing version",
			SBOMFile:                     filepath.Join(base, "missing-component-version.spdx23.json"),
			Feature:                      "comp_version",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_description
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX23 comp_description present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx23.json"),
			Feature:                       "comp_description",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in SPDX23 comp_description absent: 2 components missing description",
			SBOMFile:                     filepath.Join(base, "missing-component-description.spdx23.json"),
			Feature:                      "comp_description",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_supplier
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX23 comp_supplier present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx23.json"),
			Feature:                       "comp_supplier",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in SPDX23 comp_supplier absent: 2 components missing supplier",
			SBOMFile:                     filepath.Join(base, "missing-component-supplier.spdx23.json"),
			Feature:                      "comp_supplier",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_license
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX23 comp_license present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx23.json"),
			Feature:                       "comp_license",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in SPDX23 comp_license absent: 2 components missing license",
			SBOMFile:                     filepath.Join(base, "missing-component-license.spdx23.json"),
			Feature:                      "comp_license",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_hash
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX23 comp_hash present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx23.json"),
			Feature:                       "comp_hash",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in SPDX23 comp_hash absent: 2 components missing hash",
			SBOMFile:                     filepath.Join(base, "missing-component-hash.spdx23.json"),
			Feature:                      "comp_hash",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_uniq_id
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX23 comp_uniq_id present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx23.json"),
			Feature:                       "comp_uniq_id",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in SPDX23 comp_uniq_id absent: 2 components missing PURL",
			SBOMFile:                     filepath.Join(base, "missing-component-uniq-id.spdx23.json"),
			Feature:                      "comp_uniq_id",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_dependencies
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX23 comp_dependencies present: 2 components in graph",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx23.json"),
			Feature:                       "comp_dependencies",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                          "cert-in SPDX23 comp_dependencies orphan: 3 components (1 orphan)",
			SBOMFile:                      filepath.Join(base, "orphan-component.spdx23.json"),
			Feature:                       "comp_dependencies",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 3,
			ExpectedTotalComponents:       3,
		},
		// ------------------------------------------------------------------
		// comp_known_unknown
		// SPDX 2.x does not support completeness declarations → 0 present
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX23 comp_known_unknown: SPDX 2.x not supported → 0 present",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx23.json"),
			Feature:                       "comp_known_unknown",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 0,
			ExpectedTotalComponents:       2,
		},
		// ------------------------------------------------------------------
		// comp_executable_prop (logical exempt — no filename in SPDX 2.3 packages)
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX23 comp_executable_prop: logical exempt → 2 present",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx23.json"),
			Feature:                       "comp_executable_prop",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		// ------------------------------------------------------------------
		// comp_archive_prop (logical exempt)
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX23 comp_archive_prop: logical exempt → 2 present",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx23.json"),
			Feature:                       "comp_archive_prop",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		// ------------------------------------------------------------------
		// comp_structured_prop (logical exempt)
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX23 comp_structured_prop: logical exempt → 2 present",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx23.json"),
			Feature:                       "comp_structured_prop",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		// ------------------------------------------------------------------
		// sbom_author (document-level)
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX23 sbom_author present",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx23.json"),
			Feature:                       "sbom_author",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:     "cert-in SPDX23 sbom_author absent",
			SBOMFile: filepath.Join(base, "missing-sbom-author.spdx23.json"),
			Feature:  "sbom_author",
			Profile:  "cert-in",
			Missing:  true,
		},
		// ------------------------------------------------------------------
		// sbom_timestamp (document-level)
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in SPDX23 sbom_timestamp present",
			SBOMFile:                      filepath.Join(base, "complete-valid.spdx23.json"),
			Feature:                       "sbom_timestamp",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:     "cert-in SPDX23 sbom_timestamp absent",
			SBOMFile: filepath.Join(base, "missing-sbom-timestamp.spdx23.json"),
			Feature:  "sbom_timestamp",
			Profile:  "cert-in",
			Missing:  true,
		},
	}

	runListTestCases(t, testCases)
}

func TestListIntegrationForCDX_CERTIN(t *testing.T) {
	base := filepath.Join("..", "..", "testdata", "certin", "cdx")

	testCases := []ListTestCase{
		// ------------------------------------------------------------------
		// comp_name
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in CDX comp_name present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.cdx.json"),
			Feature:                       "comp_name",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in CDX comp_name absent: 2 components missing name",
			SBOMFile:                     filepath.Join(base, "missing-component-name.cdx.json"),
			Feature:                      "comp_name",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_version
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in CDX comp_version present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.cdx.json"),
			Feature:                       "comp_version",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in CDX comp_version absent: 2 components missing version",
			SBOMFile:                     filepath.Join(base, "missing-component-version.cdx.json"),
			Feature:                      "comp_version",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_description
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in CDX comp_description present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.cdx.json"),
			Feature:                       "comp_description",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in CDX comp_description absent: 2 components missing description",
			SBOMFile:                     filepath.Join(base, "missing-description.cdx.json"),
			Feature:                      "comp_description",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_supplier
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in CDX comp_supplier present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.cdx.json"),
			Feature:                       "comp_supplier",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in CDX comp_supplier absent: 2 components missing supplier",
			SBOMFile:                     filepath.Join(base, "missing-component-supplier.cdx.json"),
			Feature:                      "comp_supplier",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_license
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in CDX comp_license present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.cdx.json"),
			Feature:                       "comp_license",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in CDX comp_license absent: 2 components missing license",
			SBOMFile:                     filepath.Join(base, "missing-component-license.cdx.json"),
			Feature:                      "comp_license",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_hash
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in CDX comp_hash present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.cdx.json"),
			Feature:                       "comp_hash",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in CDX comp_hash absent: 2 components missing hash",
			SBOMFile:                     filepath.Join(base, "missing-component-hash.cdx.json"),
			Feature:                      "comp_hash",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_uniq_id
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in CDX comp_uniq_id present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.cdx.json"),
			Feature:                       "comp_uniq_id",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in CDX comp_uniq_id absent: 2 components missing PURL",
			SBOMFile:                     filepath.Join(base, "missing-component-uniq-id.cdx.json"),
			Feature:                      "comp_uniq_id",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_dependencies
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in CDX comp_dependencies present: 2 components in graph",
			SBOMFile:                      filepath.Join(base, "complete-valid.cdx.json"),
			Feature:                       "comp_dependencies",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                          "cert-in CDX comp_dependencies orphan: 3 components (1 orphan)",
			SBOMFile:                      filepath.Join(base, "orphan-component.cdx.json"),
			Feature:                       "comp_dependencies",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 3,
			ExpectedTotalComponents:       3,
		},
		// ------------------------------------------------------------------
		// comp_known_unknown
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in CDX comp_known_unknown present: 2 components",
			SBOMFile:                      filepath.Join(base, "complete-valid.cdx.json"),
			Feature:                       "comp_known_unknown",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in CDX comp_known_unknown absent: 2 components missing completeness",
			SBOMFile:                     filepath.Join(base, "missing-known-unknown.cdx.json"),
			Feature:                      "comp_known_unknown",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_executable_prop
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in CDX comp_executable_prop present: 2 components declared",
			SBOMFile:                      filepath.Join(base, "complete-valid.cdx.json"),
			Feature:                       "comp_executable_prop",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in CDX comp_executable_prop absent: 2 components not declared",
			SBOMFile:                     filepath.Join(base, "missing-component-executable-prop.cdx.json"),
			Feature:                      "comp_executable_prop",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_archive_prop
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in CDX comp_archive_prop present: 2 components declared",
			SBOMFile:                      filepath.Join(base, "complete-valid.cdx.json"),
			Feature:                       "comp_archive_prop",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in CDX comp_archive_prop absent: 2 components not declared",
			SBOMFile:                     filepath.Join(base, "missing-component-archive-prop.cdx.json"),
			Feature:                      "comp_archive_prop",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// comp_structured_prop
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in CDX comp_structured_prop present: 2 components declared",
			SBOMFile:                      filepath.Join(base, "complete-valid.cdx.json"),
			Feature:                       "comp_structured_prop",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 2,
			ExpectedTotalComponents:       2,
		},
		{
			Name:                         "cert-in CDX comp_structured_prop absent: 2 components not declared",
			SBOMFile:                     filepath.Join(base, "missing-component-structured-prop.cdx.json"),
			Feature:                      "comp_structured_prop",
			Profile:                      "cert-in",
			Missing:                      true,
			ExpectedAbsentComponentCount: 2,
			ExpectedTotalComponents:      2,
		},
		// ------------------------------------------------------------------
		// sbom_author (document-level)
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in CDX sbom_author present",
			SBOMFile:                      filepath.Join(base, "complete-valid.cdx.json"),
			Feature:                       "sbom_author",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:     "cert-in CDX sbom_author absent",
			SBOMFile: filepath.Join(base, "missing-sbom-author.cdx.json"),
			Feature:  "sbom_author",
			Profile:  "cert-in",
			Missing:  true,
		},
		// ------------------------------------------------------------------
		// sbom_timestamp (document-level)
		// ------------------------------------------------------------------
		{
			Name:                          "cert-in CDX sbom_timestamp present",
			SBOMFile:                      filepath.Join(base, "complete-valid.cdx.json"),
			Feature:                       "sbom_timestamp",
			Profile:                       "cert-in",
			ExpectedPresentComponentCount: 1,
		},
		{
			Name:     "cert-in CDX sbom_timestamp absent",
			SBOMFile: filepath.Join(base, "missing-sbom-timestamp.cdx.json"),
			Feature:  "sbom_timestamp",
			Profile:  "cert-in",
			Missing:  true,
		},
	}

	runListTestCases(t, testCases)
}

// runListTestCases executes a slice of ListTestCases
func runListTestCases(t *testing.T, testCases []ListTestCase) {
	for _, tc := range testCases {
		tc := tc // capture range variable
		t.Run(tc.Name, func(t *testing.T) {
			// Check file exists
			if _, err := os.Stat(tc.SBOMFile); os.IsNotExist(err) {
				t.Fatalf("SBOM file not found: %s", tc.SBOMFile)
			}

			// Build list params
			params := &list.Params{
				Path:     []string{tc.SBOMFile},
				Features: []string{tc.Feature},
				Profile:  tc.Profile,
				Missing:  tc.Missing,
			}

			// Run list command
			ctx := context.Background()
			result, err := list.ComponentsListResult(ctx, params)
			require.NoError(t, err, "List command failed for feature: %s", tc.Feature)
			require.NotNil(t, result, "Result should not be nil")

			// Sanity-check total component count if specified
			if tc.ExpectedTotalComponents > 0 {
				assert.Equal(t, tc.ExpectedTotalComponents, result.TotalComponents, "Unexpected total component count in SBOM: %s", tc.SBOMFile)
			}

			// Verify results
			if result.IsComponentFeature {
				// Component-level feature
				if tc.Missing {
					assert.Equal(t, tc.ExpectedAbsentComponentCount, len(result.Components), "Unexpected absent component count for feature: %s", tc.Feature)
				} else {
					assert.Equal(t, tc.ExpectedPresentComponentCount, len(result.Components), "Unexpected present component count for feature: %s", tc.Feature)
				}
			} else {
				// Document-level feature
				if tc.Missing {
					// When --missing is used, Present should be false
					assert.False(t, result.DocumentProperty.Present, "Document property should be missing for feature: %s", tc.Feature)
				} else {
					// Normal mode
					assert.True(t, result.DocumentProperty.Present, "Document property should be present for feature: %s", tc.Feature)
				}
			}
		})
	}
}
