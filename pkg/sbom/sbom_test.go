// Copyright 2025 Interlynk.io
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

package sbom

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var validSPDXSBOMBytes = []byte(`
{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "test-doc",
  "dataLicense": "CC0-1.0",
  "documentNamespace": "https://example.com/test",
  "creationInfo": {
    "created": "2025-01-01T00:00:00Z",
    "creators": ["Tool: syft v0.95.0"]
  },
  "packages": [
    {
      "SPDXID": "SPDXRef-Pkg",
      "name": "pkg",
      "versionInfo": "1.0.0"
    }
  ]
}
`)

var validCDXSBOMBytes = []byte(`
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "metadata": {
    "timestamp": "2025-01-01T00:00:00Z",
    "tools": [
      {
        "vendor": "anchore",
        "name": "syft",
        "version": "0.95.0"
      }
    ]
  },
  "components": [
    {
      "type": "library",
      "name": "pkg",
      "version": "1.0.0",
      "bom-ref": "pkg@1.0.0"
    }
  ]
}
`)

var invalidSPDX_WrongVersionType = []byte(`
{
  "spdxVersion": 2.3,
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "bad-doc"
}
`)

var invalidSPDX_MissingDocumentID = []byte(`
{
  "spdxVersion": "SPDX-2.3",
  "name": "bad-doc",
  "dataLicense": "CC0-1.0"
}
`)

var invalidSPDX_PackagesNotArray = []byte(`
{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "bad-doc",
  "dataLicense": "CC0-1.0",
  "packages": {}
}
`)

var invalidCDX_MissingSpecVersion = []byte(`
{
  "bomFormat": "CycloneDX",
  "version": 0.1
}
`)

var invalidCDX_VersionWrongType = []byte(`
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": "one"
}
`)

var invalidCDX_ComponentsNotArray = []byte(`
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "components": {}
}
`)

var invalidCDX_BomFormatWrongType = []byte(`
{
  "bomFormat": "wrongSBOMFormat",
  "specVersion": "1.5",
  "version": 1
}
`)

// SPDX 3.0 SBOM with all basic fields
var validSPDX3CompleteSBOM = []byte(`
{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "complete-spdx3-sbom",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Package-App", "SPDXRef-Package-Lib", "SPDXRef-File-main"]
    },
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "specVersion": "3.0.1",
      "created": "2025-01-15T10:30:00Z",
      "createdBy": ["_:org1", "_:person1"],
      "createdUsing": ["_:tool1"]
    },
    {
      "type": "Organization",
      "@id": "_:org1",
      "name": "Example Organization",
      "email": "sbom@example.com"
    },
    {
      "type": "Person",
      "@id": "_:person1",
      "name": "John Doe",
      "email": "john@example.com"
    },
    {
      "type": "Tool",
      "@id": "_:tool1",
      "name": "syft-0.100.0"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-Package-App",
      "name": "my-application",
      "software_packageVersion": "1.0.0",
      "software_primaryPurpose": "application"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-Package-Lib",
      "name": "my-library",
      "software_packageVersion": "2.3.4",
      "software_primaryPurpose": "library",
      "contentIdentifier": [
        {
          "contentIdentifierType": "swhid",
          "contentIdentifierValue": "swh:1:cnt:94a9ed024d3859793618152ea559a168bbcbb5e2"
        },
        {
          "contentIdentifierType": "gitoid",
          "contentIdentifierValue": "gitoid:blob:sha1:94a9ed024d3859793618152ea559a168bbcbb5e2"
        }
      ]
    },
    {
      "type": "software_File",
      "spdxId": "SPDXRef-File-main",
      "name": "/src/main.go"
    },
    {
      "type": "Relationship",
      "spdxId": "SPDXRef-Relationship-1",
      "from": "SPDXRef-DOCUMENT",
      "to": ["SPDXRef-Package-App"],
      "relationshipType": "describes"
    },
    {
      "type": "Relationship",
      "spdxId": "SPDXRef-Relationship-2",
      "from": "SPDXRef-Package-App",
      "to": ["SPDXRef-Package-Lib"],
      "relationshipType": "dependsOn"
    },
    {
      "type": "Relationship",
      "spdxId": "SPDXRef-Relationship-3",
      "from": "SPDXRef-Package-App",
      "to": ["SPDXRef-File-main"],
      "relationshipType": "contains"
    }
  ]
}
`)

var invalidSPDX3_WrongContext = []byte(`
{
  "@context": "https://wrong-context.org/schema",
  "@graph": [
    {
      "type": "Document"
    }
  ]
}
`)

var spdx3_missing_context = []byte(`
{
  "name": "no-context-doc",
  "@graph": []
}
`)

var spdx3_context_as_string = []byte(`
{
  "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT"
    }
  ]
}
`)

var spdx3_invalid_version_in_context = []byte(`
{
  "@context": "https://spdx.org/rdf/3.0.222/spdx-context.jsonld",
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT"
    }
  ]
}
`)

var spdx3_missing_CreationInfo = []byte(`
{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT"
    }
  ]
}
`)

// A null entry inside an SPDX array decodes to a nil element, which used to be
// dereferenced while walking packages, files and relationships.
var spdxNullPackageEntry = []byte(`{"spdxVersion":"SPDX-2.1","SPDXID":"SPDXRef-DOCUMENT","name":"x","documentNamespace":"http://example.com/x","dataLicense":"CC0-1.0","creationInfo":{"created":"2020-01-01T00:00:00Z","creators":["Tool: t"]},"packages":[null]}`)

var spdxNullFileEntry = []byte(`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"x","documentNamespace":"http://example.com/x","dataLicense":"CC0-1.0","creationInfo":{"created":"2020-01-01T00:00:00Z","creators":["Tool: t"]},"files":[null]}`)

var spdxNullRelationshipEntry = []byte(`{"spdxVersion":"SPDX-2.1","SPDXID":"SPDXRef-DOCUMENT","name":"x","documentNamespace":"http://example.com/x","dataLicense":"CC0-1.0","creationInfo":{"created":"2020-01-01T00:00:00Z","creators":["Tool: t"]},"relationships":[null]}`)

func TestNewSBOMDocumentFromBytes(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name     string
		input    []byte
		wantSpec SpecFormat
		wantErr  bool
	}{
		{
			name:     "valid SPDX SBOM",
			input:    validSPDXSBOMBytes,
			wantSpec: SBOMSpecSPDX,
			wantErr:  false,
		},
		{
			name:     "valid SPDX 3.0 complete SBOM",
			input:    validSPDX3CompleteSBOM,
			wantSpec: SBOMSpecSPDX,
			wantErr:  false,
		},
		{
			name:     "valid CycloneDX SBOM",
			input:    validCDXSBOMBytes,
			wantSpec: SBOMSpecCDX,
			wantErr:  false,
		},
		{
			name:     "spdx wrong spdxVersion type",
			input:    invalidSPDX_WrongVersionType,
			wantSpec: SBOMSpecUnknown,

			//  "error": "unsupported SDPX version: %!s(float64=2.3)"
			wantErr: true,
		},
		{
			name:     "spdx missing document SPDXID",
			input:    invalidSPDX_MissingDocumentID,
			wantSpec: SBOMSpecUnknown,

			// "error": "unsupported sbom format"
			wantErr: true,
		},
		{
			name:     "spdx packages not array",
			input:    invalidSPDX_PackagesNotArray,
			wantSpec: SBOMSpecUnknown,

			// "error": "json: cannot unmarshal object into Go struct field doc.packages of type []*v2_3.Package"
			wantErr: true,
		},
		{
			name:     "cdx missing specVersion",
			input:    invalidCDX_MissingSpecVersion,
			wantSpec: SBOMSpecUnknown,

			// "error": "json: cannot unmarshal number 0.1 into Go struct field BOM.version of type int"
			wantErr: true,
		},
		{
			name:     "cdx components not array",
			input:    invalidCDX_ComponentsNotArray,
			wantSpec: SBOMSpecUnknown,

			// "error": "json: cannot unmarshal object into Go struct field BOM.components of type []cyclonedx.Component"
			wantErr: true,
		},
		{
			name:     "bomFormat wrong type",
			input:    invalidCDX_BomFormatWrongType,
			wantSpec: SBOMSpecUnknown,

			// "error": "unsupported sbom format"
			wantErr: true,
		},
		{
			name:     "specVersion wrong type",
			input:    invalidCDX_VersionWrongType,
			wantSpec: SBOMSpecUnknown,

			// "error": "unsupported sbom format"
			wantErr: true,
		},
		{
			name:     "spdx3 wrong context",
			input:    invalidSPDX3_WrongContext,
			wantSpec: SBOMSpecUnknown,
			wantErr:  true,
		},
		{
			name:     "spdx3_missing_context",
			input:    spdx3_missing_context,
			wantSpec: SBOMSpecUnknown,
			wantErr:  true,
		},
		{
			name:     "spdx3_context_as_string",
			input:    spdx3_context_as_string,
			wantSpec: SBOMSpecSPDX,
			wantErr:  false, // JSON-LD allows string context, spdx_zen accepts it
		},
		{
			name:     "spdx3_invalid_version_in_context",
			input:    spdx3_invalid_version_in_context,
			wantSpec: SBOMSpecUnknown,
			wantErr:  true,
		},
		{
			name:     "spdx null package entry",
			input:    spdxNullPackageEntry,
			wantSpec: SBOMSpecSPDX,
			wantErr:  false,
		},
		{
			name:     "spdx null file entry",
			input:    spdxNullFileEntry,
			wantSpec: SBOMSpecSPDX,
			wantErr:  false,
		},
		{
			name:     "spdx null relationship entry",
			input:    spdxNullRelationshipEntry,
			wantSpec: SBOMSpecSPDX,
			wantErr:  false,
		},
		{
			name:     "spdx3_missing_CreationInfo",
			input:    spdx3_missing_CreationInfo,
			wantSpec: SBOMSpecSPDX,
			wantErr:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc, err := NewSBOMDocumentFromBytes(ctx, tt.input, Signature{})

			if tt.wantErr {
				require.Error(t, err)
				require.Nil(t, doc)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, doc)

			assert.Equal(t, string(tt.wantSpec), doc.Spec().GetSpecType())
		})
	}
}

// TestSPDX3DocumentParsing tests comprehensive SPDX 3.0 document parsing
func TestSPDX3DocumentParsing(t *testing.T) {
	ctx := context.Background()

	doc, err := NewSBOMDocumentFromBytes(ctx, validSPDX3CompleteSBOM, Signature{})
	require.NoError(t, err)
	require.NotNil(t, doc)

	// Check spec
	spec := doc.Spec()
	assert.Equal(t, "spdx", spec.GetSpecType())
	assert.True(t, strings.HasPrefix(spec.GetVersion(), "3.0"), "Version should start with 3.0")
	assert.Equal(t, "complete-spdx3-sbom", spec.GetName())
	assert.Equal(t, "SPDXRef-DOCUMENT", spec.GetSpdxID())
	assert.NotEmpty(t, spec.GetCreationTimestamp())

	// Check authors (should have both Person and Organization)
	authors := doc.Authors()
	assert.GreaterOrEqual(t, len(authors), 2)

	// Check tools
	tools := doc.Tools()
	assert.GreaterOrEqual(t, len(tools), 1)

	// Check components (packages) - should have 2 packages
	components := doc.Components()
	assert.GreaterOrEqual(t, len(components), 2)

	// Verify contentIdentifiers (swhid + gitoid) on SPDXRef-Package-Lib
	var libComp GetComponent
	for _, c := range components {
		if c.GetName() == "my-library" {
			libComp = c
			break
		}
	}
	require.NotNil(t, libComp, "my-library component should be found")
	assert.GreaterOrEqual(t, len(libComp.Swhids()), 1, "should have SWHID")
	assert.GreaterOrEqual(t, len(libComp.OmniborIDs()), 1, "should have OmniBOR ID")

	// Check files
	files := doc.Files()
	assert.GreaterOrEqual(t, len(files), 1)

	// Check primary component
	primary := doc.PrimaryComp()
	assert.NotNil(t, primary)

	// Check relationships
	relationships := doc.GetRelationships()
	assert.GreaterOrEqual(t, len(relationships), 2)
}

// TestSPDX3FormatDetection tests SPDX 3.0 format detection specifically
func TestSPDX3FormatDetection(t *testing.T) {
	tests := []struct {
		name         string
		input        []byte
		wantDetected bool
		wantVersion  string
	}{
		{
			name:         "SPDX 3.0.1 context string",
			input:        []byte(`{"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []}`),
			wantDetected: true,
			wantVersion:  "SPDX-3.0.1",
		},
		{
			name:         "SPDX 3.0 context array",
			input:        []byte(`{"@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"], "@graph": []}`),
			wantDetected: true,
			wantVersion:  "SPDX-3.0.1",
		},
		{
			name:         "non-SPDX context",
			input:        []byte(`{"@context": "https://example.org/other-context", "@graph": []}`),
			wantDetected: false,
			wantVersion:  "",
		},
		{
			name:         "SPDX 2.3 (no context)",
			input:        validSPDXSBOMBytes,
			wantDetected: true,
			wantVersion:  "SPDX-2.3",
		},
		{
			name:         "SPDX 3.0 context (not 3.0.1)",
			input:        []byte(`{"@context": "https://spdx.org/rdf/3.0/spdx-context.jsonld", "@graph": []}`),
			wantDetected: true,
			wantVersion:  "SPDX-3.0",
		},
		{
			name:         "Multiple contexts array SPDX first",
			input:        []byte(`{"@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "https://other.org/context"], "@graph": []}`),
			wantDetected: true,
			wantVersion:  "SPDX-3.0.1",
		},
		{
			name:         "Multiple contexts array SPDX last",
			input:        []byte(`{"@context": ["https://other.org/context", "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"], "@graph": []}`),
			wantDetected: true,
			wantVersion:  "SPDX-3.0.1",
		},
		{
			name:         "Empty context array",
			input:        []byte(`{"@context": [], "@graph": []}`),
			wantDetected: false,
			wantVersion:  "",
		},
		{
			name:         "Context as object (inline)",
			input:        []byte(`{"@context": {"spdx": "https://spdx.org/rdf/3.0.1/"}, "@graph": []}`),
			wantDetected: false,
			wantVersion:  "",
		},
		{
			name:         "SPDX 3.0.2 (unsupported version)",
			input:        []byte(`{"@context": "https://spdx.org/rdf/3.0.22/spdx-context.jsonld", "@graph": []}`),
			wantDetected: false, //only 3.0.x is supported
			wantVersion:  "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := bytes.NewReader(tt.input)
			spec, format, version, err := detectSbomFormat(r)

			if !tt.wantDetected {
				// Should either error or detect as unknown
				if err == nil {
					assert.Equal(t, SBOMSpecUnknown, spec)
				}
				return
			}

			require.NoError(t, err)
			assert.Equal(t, SBOMSpecSPDX, spec)
			assert.Equal(t, FileFormatJSON, format)
			assert.Equal(t, FormatVersion(tt.wantVersion), version)
		})
	}
}

// An SPDX 2.3 YAML document whose first key is SPDXID. Tag-value documents can
// open with the same key, so the two serializations are told apart on the
// version key rather than on the first line.
var spdxYAMLIDFirst = []byte(`SPDXID: SPDXRef-DOCUMENT
spdxVersion: SPDX-2.3
dataLicense: CC0-1.0
name: yaml-id-first
documentNamespace: https://example.com/yaml-id-first
creationInfo:
  created: "2026-01-01T00:00:00Z"
  creators:
    - "Tool: probe-1.0"
packages:
  - SPDXID: SPDXRef-Package-libfoo
    name: libfoo
    versionInfo: "1.2.3"
    downloadLocation: NOASSERTION
`)

// The same document with spdxVersion first.
var spdxYAMLVersionFirst = []byte(`spdxVersion: SPDX-2.3
SPDXID: SPDXRef-DOCUMENT
dataLicense: CC0-1.0
name: yaml-version-first
documentNamespace: https://example.com/yaml-version-first
creationInfo:
  created: "2026-01-01T00:00:00Z"
  creators:
    - "Tool: probe-1.0"
packages:
  - SPDXID: SPDXRef-Package-libfoo
    name: libfoo
    versionInfo: "1.2.3"
    downloadLocation: NOASSERTION
`)

// A tag-value document, which must keep being read as tag-value.
var spdxTagValueDoc = []byte(`SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: tag-value-doc
DocumentNamespace: https://example.com/tag-value
Creator: Tool: probe-1.0
Created: 2026-01-01T00:00:00Z

PackageName: libfoo
SPDXID: SPDXRef-Package-libfoo
PackageVersion: 1.2.3
PackageDownloadLocation: NOASSERTION
FilesAnalyzed: false
`)

// The ambiguous case: a tag-value document that also opens with SPDXID.
var spdxTagValueIDFirst = []byte(`SPDXID: SPDXRef-DOCUMENT
SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
DocumentName: tag-value-id-first
DocumentNamespace: https://example.com/tag-value-id-first
Creator: Tool: probe-1.0
Created: 2026-01-01T00:00:00Z

PackageName: libfoo
SPDXID: SPDXRef-Package-libfoo
PackageVersion: 1.2.3
PackageDownloadLocation: NOASSERTION
FilesAnalyzed: false
`)

func TestSPDXSerializationDetection(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name       string
		input      []byte
		wantFormat FileFormat
	}{
		{"yaml with SPDXID first", spdxYAMLIDFirst, FileFormatYAML},
		{"yaml with spdxVersion first", spdxYAMLVersionFirst, FileFormatYAML},
		{"tag-value", spdxTagValueDoc, FileFormatTagValue},
		{"tag-value with SPDXID first", spdxTagValueIDFirst, FileFormatTagValue},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc, err := NewSBOMDocumentFromBytes(ctx, tt.input, Signature{})
			require.NoError(t, err)
			require.NotNil(t, doc)

			assert.Equal(t, string(SBOMSpecSPDX), doc.Spec().GetSpecType())
			assert.Equal(t, string(tt.wantFormat), doc.Spec().FileFormat())
			assert.Equal(t, "2.3", doc.Spec().GetVersion())
			assert.Len(t, doc.Components(), 1)
		})
	}
}

func TestDetectSbomFormatReportsYAMLVersion(t *testing.T) {
	spec, format, version, err := detectSbomFormat(bytes.NewReader(spdxYAMLIDFirst))

	require.NoError(t, err)
	assert.Equal(t, SBOMSpecSPDX, spec)
	assert.Equal(t, FileFormatYAML, format)
	assert.Equal(t, FormatVersion("SPDX-2.3"), version)
}

// TestSPDXOriginatorAuthorExtraction verifies that PackageOriginator is extracted
// as component author regardless of whether PackageSupplier is present.
// Regression for: originator without supplier caused empty authors list.
func TestSPDXOriginatorAuthorExtraction(t *testing.T) {
	ctx := context.Background()

	baseSPDX := `{
		"spdxVersion": "SPDX-2.3",
		"dataLicense": "CC0-1.0",
		"SPDXID": "SPDXRef-DOCUMENT",
		"name": "test",
		"documentNamespace": "https://example.com/test",
		"creationInfo": {
			"created": "2025-01-01T00:00:00Z",
			"creators": ["Tool: t"]
		},
		"packages": [{
			"SPDXID": "SPDXRef-Package",
			"name": "pkg",
			"versionInfo": "1.0.0",
			"downloadLocation": "https://example.com/pkg",
%s
			"licenseConcluded": "MIT",
			"copyrightText": "NOASSERTION"
		}]
	}`

	tests := []struct {
		name            string
		extraFields     string
		wantAuthorCount int
		wantAuthorName  string
		wantAuthorEmail string
	}{
		{
			name:            "originator only (no supplier)",
			extraFields:     `			"originator": "Person: Alice (alice@example.com)",`,
			wantAuthorCount: 1,
			wantAuthorName:  "Alice",
			wantAuthorEmail: "alice@example.com",
		},
		{
			name:            "supplier only (no originator)",
			extraFields:     `			"supplier": "Organization: Acme",`,
			wantAuthorCount: 0,
			wantAuthorName:  "",
			wantAuthorEmail: "",
		},
		{
			name: "both originator and supplier present",
			extraFields: `			"originator": "Person: Alice (alice@example.com)",
			"supplier": "Organization: Acme",`,
			wantAuthorCount: 1,
			wantAuthorName:  "Alice",
			wantAuthorEmail: "alice@example.com",
		},
		{
			name:            "both originator and supplier absent",
			extraFields:     "",
			wantAuthorCount: 0,
			wantAuthorName:  "",
			wantAuthorEmail: "",
		},
		{
			name:            "originator is NOASSERTION",
			extraFields:     `			"originator": "NOASSERTION",`,
			wantAuthorCount: 1,
			wantAuthorName:  "NOASSERTION",
			wantAuthorEmail: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := []byte(fmt.Sprintf(baseSPDX, tt.extraFields))
			doc, err := NewSBOMDocumentFromBytes(ctx, input, Signature{})
			require.NoError(t, err)
			require.Len(t, doc.Components(), 1)

			comp := doc.Components()[0]
			authors := comp.Authors()
			assert.Len(t, authors, tt.wantAuthorCount, "author count mismatch")

			if tt.wantAuthorCount > 0 {
				assert.Equal(t, tt.wantAuthorName, authors[0].GetName())
				assert.Equal(t, tt.wantAuthorEmail, authors[0].GetEmail())
			}
		})
	}
}

// TestSPDX3PrimaryComponentDetection verifies the three fallback mechanisms
// for finding the primary component in SPDX 3.0.1 documents.
// Related to issue: https://github.com/interlynk-io/sbomqs/issues/811
func TestSPDX3PrimaryComponentDetection(t *testing.T) {
	ctx := context.Background()

	// Document with only DESCRIBES relationship (old mechanism)
	withDescribes := []byte(`
{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo"
    },
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "specVersion": "3.0.1",
      "created": "2024-01-15T10:30:00Z",
      "createdBy": ["_:author"]
    },
    {
      "type": "Person",
      "@id": "_:author",
      "name": "Test Author"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-MyApp",
      "name": "MyApp",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-DOCUMENT",
      "to": ["SPDXRef-MyApp"],
      "relationshipType": "describes",
      "completeness": "complete"
    }
  ]
}
`)

	// Document with only software_Sbom.rootElement (BSI v2.1 preferred)
	withRootElement := []byte(`
{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "software_Sbom",
      "spdxId": "https://example.org/SPDXRef-SBOM",
      "name": "MyApp-SBOM",
      "creationInfo": "_:creationinfo",
      "rootElement": ["https://example.org/SPDXRef-MyApp"],
      "profileConformance": ["core", "software"]
    },
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "specVersion": "3.0.1",
      "created": "2024-01-15T10:30:00Z",
      "createdBy": ["_:author"]
    },
    {
      "type": "Person",
      "@id": "_:author",
      "name": "Test Author"
    },
    {
      "type": "software_Package",
      "spdxId": "https://example.org/SPDXRef-MyApp",
      "name": "MyApp",
      "software_packageVersion": "1.0.0"
    }
  ]
}
`)

	// Document with neither describes nor rootElement (no primary)
	withNoPrimary := []byte(`
{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo"
    },
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "specVersion": "3.0.1",
      "created": "2024-01-15T10:30:00Z",
      "createdBy": ["_:author"]
    },
    {
      "type": "Person",
      "@id": "_:author",
      "name": "Test Author"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-MyApp",
      "name": "MyApp",
      "software_packageVersion": "1.0.0"
    }
  ]
}
`)

	t.Run("primaryViaDescribes", func(t *testing.T) {
		doc, err := NewSBOMDocumentFromBytes(ctx, withDescribes, Signature{})
		require.NoError(t, err)
		primary := doc.PrimaryComp()
		assert.True(t, primary.IsPresent())
		assert.Equal(t, "MyApp", primary.GetName())
		assert.Equal(t, "1.0.0", primary.GetVersion())
	})

	t.Run("primaryViaRootElement", func(t *testing.T) {
		doc, err := NewSBOMDocumentFromBytes(ctx, withRootElement, Signature{})
		require.NoError(t, err)
		primary := doc.PrimaryComp()
		assert.True(t, primary.IsPresent())
		assert.Equal(t, "MyApp", primary.GetName())
		assert.Equal(t, "1.0.0", primary.GetVersion())
	})

	t.Run("noPrimary", func(t *testing.T) {
		doc, err := NewSBOMDocumentFromBytes(ctx, withNoPrimary, Signature{})
		require.NoError(t, err)
		primary := doc.PrimaryComp()
		assert.False(t, primary.IsPresent())
	})
}

// Null array entries must be ignored without losing the valid entries next to them.
// SPDX 2.1 is used because the released tools-golang reader itself panics on a
// null package in later versions.
func TestSPDXNullEntriesAreIgnored(t *testing.T) {
	const doc = `{
  "spdxVersion": "SPDX-2.1", "SPDXID": "SPDXRef-DOCUMENT", "name": "x",
  "documentNamespace": "http://example.com/x", "dataLicense": "CC0-1.0",
  "creationInfo": {"created": "2020-01-01T00:00:00Z", "creators": ["Tool: t"]},
  "packages": [%s{
    "SPDXID": "SPDXRef-A", "name": "a", "versionInfo": "1", "downloadLocation": "NOASSERTION",
    "licenseConcluded": "LicenseRef-custom",
    "externalRefs": [%s{"referenceCategory": "PACKAGE_MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/a@1"}]
  }],
  "hasExtractedLicensingInfos": [%s{"licenseId": "LicenseRef-custom", "extractedText": "text", "name": "Custom"}],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-A"}]
}`

	const null = "null,"

	tests := []struct {
		name                       string
		pkg, externalRef, licenses string
	}{
		{name: "no null entries"},
		{name: "null package before the described one", pkg: null},
		{name: "null external reference", externalRef: null},
		{name: "null extracted license", licenses: null},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := fmt.Sprintf(doc, tt.pkg, tt.externalRef, tt.licenses)

			got, err := NewSBOMDocumentFromBytes(context.Background(), []byte(input), Signature{})
			require.NoError(t, err)

			assert.Equal(t, "a", got.PrimaryComp().GetName())
			require.Len(t, got.Components(), 1)

			comp := got.Components()[0]
			assert.Len(t, comp.GetPurls(), 1)
			assert.Len(t, comp.ExternalReferences(), 1)
			require.Len(t, comp.GetLicenses(), 1)
			assert.Equal(t, "Custom", comp.GetLicenses()[0].Name())
		})
	}
}
