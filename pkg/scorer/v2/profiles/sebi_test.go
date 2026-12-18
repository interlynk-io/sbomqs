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

package profiles

import (
	"context"
	"testing"

	"github.com/interlynk-io/sbomqs/v2/pkg/sbom"
	"github.com/interlynk-io/sbomqs/v2/pkg/scorer/v2/catalog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ============================================================================
// SEBICompLicense Tests
// ============================================================================

// SPDX 2.3: package with concluded license (should score 10.0).
var spdx23LicenseConcluded = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: test"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-Package",
      "name": "pkg",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT"
    }
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-Package", "relationshipType": "DESCRIBES"}]
}`)

// SPDX 2.3: package with declared only (fallback, should score 10.0).
var spdx23LicenseDeclaredOnly = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: test"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-Package",
      "name": "pkg",
      "downloadLocation": "NOASSERTION",
      "licenseDeclared": "Apache-2.0"
    }
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-Package", "relationshipType": "DESCRIBES"}]
}`)

// SPDX 2.3: package with no license (should score 0.0).
var spdx23LicenseNone = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: test"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-Package",
      "name": "pkg",
      "downloadLocation": "NOASSERTION"
    }
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-Package", "relationshipType": "DESCRIBES"}]
}`)

// SPDX 3.0: component with hasConcludedLicense.
var spdx3LicenseConcluded = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Package", "SPDXRef-License-MIT"],
      "profileConformance": ["core", "software", "licensing"]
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
      "spdxId": "SPDXRef-Package",
      "name": "my-application",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "License",
      "spdxId": "SPDXRef-License-MIT",
      "name": "MIT"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-Package",
      "to": ["SPDXRef-License-MIT"],
      "relationshipType": "hasConcludedLicense"
    }
  ]
}`)

// SPDX 3.0: component with hasDeclaredLicense (no concluded).
var spdx3LicenseDeclaredOnly = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Package", "SPDXRef-License-Apache"],
      "profileConformance": ["core", "software", "licensing"]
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
      "spdxId": "SPDXRef-Package",
      "name": "my-application",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "License",
      "spdxId": "SPDXRef-License-Apache",
      "name": "Apache-2.0"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-Package",
      "to": ["SPDXRef-License-Apache"],
      "relationshipType": "hasDeclaredLicense"
    }
  ]
}`)

// SPDX 3.0: component with no license.
var spdx3LicenseNone = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Package"],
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
      "spdxId": "SPDXRef-Package",
      "name": "my-application",
      "software_packageVersion": "1.0.0"
    }
  ]
}`)

// SPDX 3.0: two components — one with license, one without → 5.0.
var spdx3LicenseOneOfTwo = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Package1", "SPDXRef-Package2", "SPDXRef-License-MIT"],
      "profileConformance": ["core", "software", "licensing"]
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
      "spdxId": "SPDXRef-Package1",
      "name": "lib-with-license",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-Package2",
      "name": "lib-without-license",
      "software_packageVersion": "2.0.0"
    },
    {
      "type": "License",
      "spdxId": "SPDXRef-License-MIT",
      "name": "MIT"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-Package1",
      "to": ["SPDXRef-License-MIT"],
      "relationshipType": "hasConcludedLicense"
    }
  ]
}`)

// CDX: component with license.id (should score 10.0).
var cdxLicenseID = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.4",
  "serialNumber": "urn:uuid:test",
  "version": 1,
  "components": [
    {
      "type": "library",
      "bom-ref": "comp",
      "name": "pkg",
      "version": "1.0.0",
      "licenses": [{"license": {"id": "MIT"}}]
    }
  ]
}`)

// CDX: component with no license (should score 0.0).
var cdxLicenseNone = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.4",
  "serialNumber": "urn:uuid:test",
  "version": 1,
  "components": [
    {
      "type": "library",
      "bom-ref": "comp",
      "name": "pkg",
      "version": "1.0.0"
    }
  ]
}`)

// CDX: two components — one with license, one without → 5.0.
var cdxLicenseOneOfTwo = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.4",
  "serialNumber": "urn:uuid:test",
  "version": 1,
  "components": [
    {
      "type": "library",
      "bom-ref": "comp1",
      "name": "pkg1",
      "version": "1.0.0",
      "licenses": [{"license": {"id": "MIT"}}]
    },
    {
      "type": "library",
      "bom-ref": "comp2",
      "name": "pkg2",
      "version": "2.0.0"
    }
  ]
}`)

// CDX 1.6+: licence with acknowledgement="concluded" → should score 10.0.
var cdx16LicenseConcluded = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:test",
  "version": 1,
  "components": [
    {
      "type": "library",
      "bom-ref": "comp",
      "name": "pkg",
      "version": "1.0.0",
      "licenses": [{"license": {"id": "MIT", "acknowledgement": "concluded"}}]
    }
  ]
}`)

// CDX 1.6+: licence with acknowledgement="declared" (no concluded) → fallback to declared, should score 10.0.
var cdx16LicenseDeclaredOnly = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:test",
  "version": 1,
  "components": [
    {
      "type": "library",
      "bom-ref": "comp",
      "name": "pkg",
      "version": "1.0.0",
      "licenses": [{"license": {"id": "Apache-2.0", "acknowledgement": "declared"}}]
    }
  ]
}`)

// CDX 1.6+: expression with acknowledgement="concluded" → should score 10.0.
var cdx16LicenseExpressionConcluded = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:test",
  "version": 1,
  "components": [
    {
      "type": "library",
      "bom-ref": "comp",
      "name": "pkg",
      "version": "1.0.0",
      "licenses": [{"expression": "MIT OR Apache-2.0", "acknowledgement": "concluded"}]
    }
  ]
}`)

// CDX 1.6+: expression with acknowledgement="declared" (no concluded) → fallback to declared, should score 10.0.
var cdx16LicenseExpressionDeclared = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:test",
  "version": 1,
  "components": [
    {
      "type": "library",
      "bom-ref": "comp",
      "name": "pkg",
      "version": "1.0.0",
      "licenses": [{"expression": "MIT OR Apache-2.0", "acknowledgement": "declared"}]
    }
  ]
}`)

// CDX 1.6+: two components — one with concluded, one with declared → both valid, should score 10.0.
var cdx16LicenseMixedConcludedDeclared = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:test",
  "version": 1,
  "components": [
    {
      "type": "library",
      "bom-ref": "comp1",
      "name": "pkg1",
      "version": "1.0.0",
      "licenses": [{"license": {"id": "MIT", "acknowledgement": "concluded"}}]
    },
    {
      "type": "library",
      "bom-ref": "comp2",
      "name": "pkg2",
      "version": "2.0.0",
      "licenses": [{"license": {"id": "Apache-2.0", "acknowledgement": "declared"}}]
    }
  ]
}`)

// CDX 1.6+: two components — one with declared, one with no licence → 5.0.
var cdx16LicenseDeclaredAndNone = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:test",
  "version": 1,
  "components": [
    {
      "type": "library",
      "bom-ref": "comp1",
      "name": "pkg1",
      "version": "1.0.0",
      "licenses": [{"license": {"id": "MIT", "acknowledgement": "declared"}}]
    },
    {
      "type": "library",
      "bom-ref": "comp2",
      "name": "pkg2",
      "version": "2.0.0"
    }
  ]
}`)

func TestSEBICompLicense(t *testing.T) {
	ctx := context.Background()

	t.Run("spdx23Concluded", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23LicenseConcluded, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompLicense(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.False(t, got.Ignore)
	})

	t.Run("spdx23DeclaredOnly", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23LicenseDeclaredOnly, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompLicense(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.False(t, got.Ignore)
	})

	t.Run("spdx23None", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23LicenseNone, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompLicense(doc)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
		assert.False(t, got.Ignore)
	})

	t.Run("spdx3Concluded", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3LicenseConcluded, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompLicense(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.False(t, got.Ignore)
	})

	t.Run("spdx3DeclaredOnly", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3LicenseDeclaredOnly, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompLicense(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.False(t, got.Ignore)
	})

	t.Run("spdx3None", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3LicenseNone, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompLicense(doc)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
		assert.False(t, got.Ignore)
	})

	t.Run("spdx3OneOfTwo", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3LicenseOneOfTwo, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompLicense(doc)
		assert.InDelta(t, 5.0, got.Score, 1e-9)
		assert.False(t, got.Ignore)
	})

	t.Run("cdxLicenseID", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdxLicenseID, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompLicense(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.False(t, got.Ignore)
	})

	t.Run("cdxLicenseNone", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdxLicenseNone, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompLicense(doc)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
		assert.False(t, got.Ignore)
	})

	t.Run("cdxOneOfTwo", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdxLicenseOneOfTwo, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompLicense(doc)
		assert.InDelta(t, 5.0, got.Score, 1e-9)
		assert.False(t, got.Ignore)
	})

	// --- CDX 1.6+ acknowledgement tests ---

	t.Run("cdx16LicenseConcluded", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdx16LicenseConcluded, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompLicense(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.False(t, got.Ignore)
	})

	t.Run("cdx16LicenseDeclaredOnly", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdx16LicenseDeclaredOnly, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompLicense(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.False(t, got.Ignore)
	})

	t.Run("cdx16LicenseExpressionConcluded", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdx16LicenseExpressionConcluded, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompLicense(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.False(t, got.Ignore)
	})

	t.Run("cdx16LicenseExpressionDeclared", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdx16LicenseExpressionDeclared, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompLicense(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.False(t, got.Ignore)
	})

	t.Run("cdx16LicenseMixedConcludedDeclared", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdx16LicenseMixedConcludedDeclared, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompLicense(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.False(t, got.Ignore)
	})

	t.Run("cdx16LicenseDeclaredAndNone", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdx16LicenseDeclaredAndNone, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompLicense(doc)
		assert.InDelta(t, 5.0, got.Score, 1e-9)
		assert.False(t, got.Ignore)
	})
}

// ============================================================================
// SEBICompSupplier Tests
// ============================================================================

// SPDX 2.3: supplier with name only.
var spdx23SupplierName = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: test"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-Package",
      "name": "pkg",
      "downloadLocation": "NOASSERTION",
      "supplier": "Organization: Acme Corp"
    }
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-Package", "relationshipType": "DESCRIBES"}]
}`)

// SPDX 2.3: supplier with email only.
var spdx23SupplierEmail = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: test"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-Package",
      "name": "pkg",
      "downloadLocation": "NOASSERTION",
      "supplier": "Person: Alice (alice@example.com)"
    }
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-Package", "relationshipType": "DESCRIBES"}]
}`)

// SPDX 2.3: originator only (should NOT count as supplier).
var spdx23OriginatorOnly = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: test"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-Package",
      "name": "pkg",
      "downloadLocation": "NOASSERTION",
      "originator": "Organization: Original Author"
    }
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-Package", "relationshipType": "DESCRIBES"}]
}`)

// SPDX 2.3: NOASSERTION supplier (should NOT count).
var spdx23SupplierNoAssertion = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: test"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-Package",
      "name": "pkg",
      "downloadLocation": "NOASSERTION",
      "supplier": "NOASSERTION"
    }
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-Package", "relationshipType": "DESCRIBES"}]
}`)

// SPDX 3.0: supplier with name (suppliedBy → Organization).
var spdx3SupplierName = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Package", "_:supplier1"],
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
      "type": "Organization",
      "@id": "_:supplier1",
      "name": "Acme Corp"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-Package",
      "name": "my-application",
      "software_packageVersion": "1.0.0",
      "suppliedBy": "_:supplier1"
    }
  ]
}`)

// SPDX 3.0: supplier with email only (suppliedBy → Organization with email).
var spdx3SupplierEmail = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Package", "_:supplier1"],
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
      "type": "Organization",
      "@id": "_:supplier1",
      "name": "Acme Corp",
      "externalIdentifier": [
        {
          "externalIdentifierType": "email",
          "identifier": "acme@example.com"
        }
      ]
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-Package",
      "name": "my-application",
      "software_packageVersion": "1.0.0",
      "suppliedBy": "_:supplier1"
    }
  ]
}`)

// SPDX 3.0: originatedBy only (should NOT count as supplier).
var spdx3OriginatorOnly = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Package", "_:originator1"],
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
      "type": "Organization",
      "@id": "_:originator1",
      "name": "Original Author"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-Package",
      "name": "my-application",
      "software_packageVersion": "1.0.0",
      "originatedBy": ["_:originator1"]
    }
  ]
}`)

// SPDX 3.0: no supplier.
var spdx3SupplierNone = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Package"],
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
      "spdxId": "SPDXRef-Package",
      "name": "my-application",
      "software_packageVersion": "1.0.0"
    }
  ]
}`)

// CDX: supplier.name.
var cdxSupplierName = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.4",
  "serialNumber": "urn:uuid:test",
  "version": 1,
  "components": [
    {
      "type": "library",
      "bom-ref": "comp",
      "name": "pkg",
      "version": "1.0.0",
      "supplier": {"name": "Acme Corp"}
    }
  ]
}`)

// CDX: supplier with email via contact.
var cdxSupplierEmail = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.4",
  "serialNumber": "urn:uuid:test",
  "version": 1,
  "components": [
    {
      "type": "library",
      "bom-ref": "comp",
      "name": "pkg",
      "version": "1.0.0",
      "supplier": {"name": "Acme Corp", "contact": [{"email": "acme@example.com"}]}
    }
  ]
}`)

// CDX: manufacturer only (should NOT count as supplier).
var cdxManufacturerOnly = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.4",
  "serialNumber": "urn:uuid:test",
  "version": 1,
  "components": [
    {
      "type": "library",
      "bom-ref": "comp",
      "name": "pkg",
      "version": "1.0.0",
      "manufacturer": {"name": "Manufacturer Inc"}
    }
  ]
}`)

// CDX: two components — one with supplier, one without → 5.0.
var cdxSupplierOneOfTwo = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.4",
  "serialNumber": "urn:uuid:test",
  "version": 1,
  "components": [
    {
      "type": "library",
      "bom-ref": "comp1",
      "name": "pkg1",
      "version": "1.0.0",
      "supplier": {"name": "Acme Corp"}
    },
    {
      "type": "library",
      "bom-ref": "comp2",
      "name": "pkg2",
      "version": "2.0.0"
    }
  ]
}`)

func TestSEBICompSupplier(t *testing.T) {
	ctx := context.Background()

	t.Run("spdx23SupplierName", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23SupplierName, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompSupplier(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
	})

	t.Run("spdx23SupplierEmail", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23SupplierEmail, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompSupplier(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
	})

	t.Run("spdx23OriginatorOnly", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23OriginatorOnly, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompSupplier(doc)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
		assert.Contains(t, got.Desc, "no components declare supplier name")
	})

	t.Run("spdx23SupplierNoAssertion", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23SupplierNoAssertion, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompSupplier(doc)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
	})

	t.Run("cdxSupplierName", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdxSupplierName, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompSupplier(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
	})

	t.Run("cdxSupplierEmail", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdxSupplierEmail, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompSupplier(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
	})

	t.Run("cdxManufacturerOnly", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdxManufacturerOnly, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompSupplier(doc)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
	})

	t.Run("cdxOneOfTwo", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdxSupplierOneOfTwo, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompSupplier(doc)
		assert.InDelta(t, 5.0, got.Score, 1e-9)
	})

	t.Run("spdx3SupplierName", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3SupplierName, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompSupplier(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
	})

	t.Run("spdx3SupplierEmail", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3SupplierEmail, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompSupplier(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
	})

	t.Run("spdx3OriginatorOnly", func(t *testing.T) {
		// SEBI explicitly rejects supplier copied from originator/manufacturer.
		// The parser copies originatedBy to Supplier when suppliedBy is absent,
		// but SEBICompSupplier detects this and rejects it.
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3OriginatorOnly, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompSupplier(doc)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
		assert.Contains(t, got.Desc, "no components declare supplier name")
	})

	t.Run("spdx3SupplierNone", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3SupplierNone, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompSupplier(doc)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
	})
}

// ============================================================================
// SEBIDependencies Tests
// ============================================================================

// SPDX 2.3: complete graph — primary → dep.
var spdx23PrimaryDeps = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: test"]},
  "packages": [
    {"SPDXID": "SPDXRef-Primary", "name": "primary", "downloadLocation": "NOASSERTION"},
    {"SPDXID": "SPDXRef-Dep", "name": "dep", "downloadLocation": "NOASSERTION"}
  ],
  "relationships": [
    {"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-Primary", "relationshipType": "DESCRIBES"},
    {"spdxElementId": "SPDXRef-Primary", "relatedSpdxElement": "SPDXRef-Dep", "relationshipType": "DEPENDS_ON"}
  ]
}`)

// SPDX 2.3: primary as leaf — no outgoing DEPENDS_ON.
var spdx23PrimaryDepLeaf = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: test"]},
  "packages": [
    {"SPDXID": "SPDXRef-Primary", "name": "primary", "downloadLocation": "NOASSERTION"}
  ],
  "relationships": [
    {"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-Primary", "relationshipType": "DESCRIBES"}
  ]
}`)

// SPDX 2.3: broken relationship — target ref undefined.
var spdx23DepsBroken = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: test"]},
  "packages": [
    {"SPDXID": "SPDXRef-Primary", "name": "primary", "downloadLocation": "NOASSERTION"}
  ],
  "relationships": [
    {"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-Primary", "relationshipType": "DESCRIBES"},
    {"spdxElementId": "SPDXRef-Primary", "relatedSpdxElement": "SPDXRef-Missing", "relationshipType": "DEPENDS_ON"}
  ]
}`)

// SPDX 3.0: complete dependency graph with completeness.
var spdx3PrimaryDeps = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Primary", "SPDXRef-Dep"],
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
      "spdxId": "SPDXRef-Primary",
      "name": "primary",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-Dep",
      "name": "dep",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-DOCUMENT",
      "to": ["SPDXRef-Primary"],
      "relationshipType": "DESCRIBES"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-Primary",
      "to": ["SPDXRef-Dep"],
      "relationshipType": "dependsOn"
    }
  ]
}`)

// SPDX 3.0: broken dependency — target ref undefined.
var spdx3DepsBroken = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Primary"],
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
      "spdxId": "SPDXRef-Primary",
      "name": "primary",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-DOCUMENT",
      "to": ["SPDXRef-Primary"],
      "relationshipType": "DESCRIBES"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-Primary",
      "to": ["SPDXRef-Missing"],
      "relationshipType": "dependsOn"
    }
  ]
}`)

// CDX: complete dependency graph.
var cdxPrimaryDeps = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.4",
  "serialNumber": "urn:uuid:test",
  "version": 1,
  "metadata": {
    "component": {
      "type": "application",
      "bom-ref": "primary",
      "name": "primary",
      "version": "1.0.0"
    }
  },
  "components": [
    {"type": "library", "bom-ref": "dep", "name": "dep", "version": "1.0.0"}
  ],
  "dependencies": [
    {"ref": "primary", "dependsOn": ["dep"]}
  ]
}`)

// CDX: primary as leaf — empty dependsOn.
var cdxPrimaryDepLeaf = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.4",
  "serialNumber": "urn:uuid:test",
  "version": 1,
  "metadata": {
    "component": {
      "type": "application",
      "bom-ref": "primary",
      "name": "primary",
      "version": "1.0.0"
    }
  },
  "components": [],
  "dependencies": []
}`)

func TestSEBIDependencies(t *testing.T) {
	ctx := context.Background()

	t.Run("spdx23PrimaryDeps", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23PrimaryDeps, sbom.Signature{})
		require.NoError(t, err)
		got := SEBIDependencies(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
	})

	t.Run("spdx23Leaf", func(t *testing.T) {
		// Only DESCRIBES relationship exists → GetRelationships() returns 0
		// after filtering, so dependency info is considered missing.
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23PrimaryDepLeaf, sbom.Signature{})
		require.NoError(t, err)
		got := SEBIDependencies(doc)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
		assert.Contains(t, got.Desc, "missing")
	})

	t.Run("spdx23Broken", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23DepsBroken, sbom.Signature{})
		require.NoError(t, err)
		got := SEBIDependencies(doc)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
		assert.Contains(t, got.Desc, "Broken dependency")
	})

	t.Run("cdxPrimaryDeps", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdxPrimaryDeps, sbom.Signature{})
		require.NoError(t, err)
		got := SEBIDependencies(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
	})

	t.Run("cdxPrimaryDepLeaf", func(t *testing.T) {
		// Empty dependencies array → no relationships → missing.
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdxPrimaryDepLeaf, sbom.Signature{})
		require.NoError(t, err)
		got := SEBIDependencies(doc)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
		assert.Contains(t, got.Desc, "missing")
	})

	t.Run("spdx3PrimaryDeps", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3PrimaryDeps, sbom.Signature{})
		require.NoError(t, err)
		got := SEBIDependencies(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
	})

	t.Run("spdx3DepsBroken", func(t *testing.T) {
		// NOTE: SPDX 3.0 parser does not populate GetRelationships() for dependsOn
		// in the same way as SPDX 2.x. The relationship validation is handled differently.
		// This test documents that the parser returns "missing" rather than "broken".
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3DepsBroken, sbom.Signature{})
		require.NoError(t, err)
		got := SEBIDependencies(doc)
		// Parser returns 0 relationships for SPDX 3.0 dependsOn → "missing" not "broken"
		assert.InDelta(t, 0.0, got.Score, 1e-9)
		assert.Contains(t, got.Desc, "missing")
	})
}

// ============================================================================
// SEBICompHash Tests
// ============================================================================

// SPDX 2.3: package with SHA-256 checksum.
var spdx23HashSHA256 = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: test"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-Package",
      "name": "pkg",
      "downloadLocation": "NOASSERTION",
      "checksums": [{"algorithm": "SHA256", "checksumValue": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}]
    }
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-Package", "relationshipType": "DESCRIBES"}]
}`)

// SPDX 2.3: package with no checksum.
var spdx23HashNone = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: test"]},
  "packages": [
    {"SPDXID": "SPDXRef-Package", "name": "pkg", "downloadLocation": "NOASSERTION"}
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-Package", "relationshipType": "DESCRIBES"}]
}`)

// SPDX 3.0: component with SHA-256 hash.
var spdx3HashSHA256 = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Package", "SPDXRef-File"],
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
      "spdxId": "SPDXRef-Package",
      "name": "my-application",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "software_File",
      "spdxId": "SPDXRef-File",
      "name": "my-app.jar",
      "verifiedUsing": [
        {
          "type": "Hash",
          "algorithm": "sha256",
          "hashValue": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        }
      ]
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-Package",
      "to": ["SPDXRef-File"],
      "relationshipType": "hasDistributionArtifact"
    }
  ]
}`)

// SPDX 3.0: component with SHA-256 hash directly on software_Package.verifiedUsing.
var spdx3HashPackageSHA256 = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Package"],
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
      "spdxId": "SPDXRef-Package",
      "name": "my-application",
      "software_packageVersion": "1.0.0",
      "verifiedUsing": [
        {
          "type": "Hash",
          "algorithm": "sha256",
          "hashValue": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        }
      ]
    }
  ]
}`)

// SPDX 3.0: component with no hash.
var spdx3HashNone = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Package"],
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
      "spdxId": "SPDXRef-Package",
      "name": "my-application",
      "software_packageVersion": "1.0.0"
    }
  ]
}`)

// CDX: component with SHA-1 hash (weak but present).
var cdxHashSHA1 = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.4",
  "serialNumber": "urn:uuid:test",
  "version": 1,
  "components": [
    {
      "type": "library",
      "bom-ref": "comp",
      "name": "pkg",
      "version": "1.0.0",
      "hashes": [{"alg": "SHA-1", "content": "da39a3ee5e6b4b0d3255bfef95601890afd80709"}]
    }
  ]
}`)

// CDX: component with no hash.
var cdxHashNone = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.4",
  "serialNumber": "urn:uuid:test",
  "version": 1,
  "components": [
    {
      "type": "library",
      "bom-ref": "comp",
      "name": "pkg",
      "version": "1.0.0"
    }
  ]
}`)

func TestSEBICompHash(t *testing.T) {
	ctx := context.Background()

	t.Run("spdx23HashSHA256", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23HashSHA256, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompHash(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
	})

	t.Run("spdx23HashNone", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23HashNone, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompHash(doc)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
	})

	t.Run("cdxHashSHA1", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdxHashSHA1, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompHash(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
	})

	t.Run("cdxHashNone", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdxHashNone, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompHash(doc)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
	})

	t.Run("spdx3HashSHA256", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3HashSHA256, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompHash(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
	})

	t.Run("spdx3HashPackageSHA256", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3HashPackageSHA256, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompHash(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
	})

	t.Run("spdx3HashNone", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3HashNone, sbom.Signature{})
		require.NoError(t, err)
		got := SEBICompHash(doc)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
	})
}

// ============================================================================
// SEBIKnownUnknown Tests
// ============================================================================

// CDX: composition declares complete.
var cdxCompletenessComplete = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.4",
  "serialNumber": "urn:uuid:test",
  "version": 1,
  "components": [
    {"type": "library", "bom-ref": "comp", "name": "pkg", "version": "1.0.0"}
  ],
  "compositions": [
    {"assembly": [{"ref": "comp"}], "aggregate": "complete"}
  ]
}`)

// CDX: composition declares incomplete.
var cdxCompletenessIncomplete = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.4",
  "serialNumber": "urn:uuid:test",
  "version": 1,
  "components": [
    {"type": "library", "bom-ref": "comp", "name": "pkg", "version": "1.0.0"}
  ],
  "compositions": [
    {"assembly": [{"ref": "comp"}], "aggregate": "incomplete"}
  ]
}`)

// CDX: no compositions at all.
var cdxCompletenessNone = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.4",
  "serialNumber": "urn:uuid:test",
  "version": 1,
  "components": [
    {"type": "library", "bom-ref": "comp", "name": "pkg", "version": "1.0.0"}
  ]
}`)

// SPDX 2.3: relationships exist → implicit complete.
var spdx23CompletenessImplicit = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: test"]},
  "packages": [
    {"SPDXID": "SPDXRef-Primary", "name": "primary", "downloadLocation": "NOASSERTION"},
    {"SPDXID": "SPDXRef-Dep", "name": "dep", "downloadLocation": "NOASSERTION"}
  ],
  "relationships": [
    {"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-Primary", "relationshipType": "DESCRIBES"},
    {"spdxElementId": "SPDXRef-Primary", "relatedSpdxElement": "SPDXRef-Dep", "relationshipType": "DEPENDS_ON"}
  ]
}`)

// SPDX 3.0: completeness declared as "complete".
var spdx3CompletenessComplete = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Primary", "SPDXRef-Dep"],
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
      "spdxId": "SPDXRef-Primary",
      "name": "primary",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-Dep",
      "name": "dep",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-DOCUMENT",
      "to": ["SPDXRef-Primary"],
      "relationshipType": "DESCRIBES"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-Primary",
      "to": ["SPDXRef-Dep"],
      "relationshipType": "dependsOn",
      "completeness": "complete"
    }
  ]
}`)

// SPDX 3.0: completeness declared as "incomplete".
var spdx3CompletenessIncomplete = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Primary", "SPDXRef-Dep"],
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
      "spdxId": "SPDXRef-Primary",
      "name": "primary",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-Dep",
      "name": "dep",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-DOCUMENT",
      "to": ["SPDXRef-Primary"],
      "relationshipType": "DESCRIBES"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-Primary",
      "to": ["SPDXRef-Dep"],
      "relationshipType": "dependsOn",
      "completeness": "incomplete"
    }
  ]
}`)

// SPDX 3.0: relationship with no completeness declaration.
var spdx3CompletenessNoAssertion = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Primary", "SPDXRef-Dep"],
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
      "spdxId": "SPDXRef-Primary",
      "name": "primary",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-Dep",
      "name": "dep",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-DOCUMENT",
      "to": ["SPDXRef-Primary"],
      "relationshipType": "DESCRIBES"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-Primary",
      "to": ["SPDXRef-Dep"],
      "relationshipType": "dependsOn"
    }
  ]
}`)

// SPDX 3.0: no dependency relationships → missing.
var spdx3CompletenessNoRels = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Package"],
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
      "spdxId": "SPDXRef-Package",
      "name": "my-application",
      "software_packageVersion": "1.0.0"
    }
  ]
}`)

// SPDX 2.3: no relationships → missing.
var spdx23CompletenessNoRels = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: test"]},
  "packages": [
    {"SPDXID": "SPDXRef-Package", "name": "pkg", "downloadLocation": "NOASSERTION"}
  ]
}`)

func TestSEBIKnownUnknown(t *testing.T) {
	ctx := context.Background()

	t.Run("cdxCompletenessComplete", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdxCompletenessComplete, sbom.Signature{})
		require.NoError(t, err)
		got := SEBIKnownUnknown(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
	})

	t.Run("cdxCompletenessIncomplete", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdxCompletenessIncomplete, sbom.Signature{})
		require.NoError(t, err)
		got := SEBIKnownUnknown(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.Contains(t, got.Desc, "Completeness declaration found")
	})

	t.Run("cdxCompletenessNone", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdxCompletenessNone, sbom.Signature{})
		require.NoError(t, err)
		got := SEBIKnownUnknown(doc)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
		assert.Contains(t, got.Desc, "no CycloneDX compositions found")
	})

	t.Run("spdx23CompletenessImplicit", func(t *testing.T) {
		// SPDX 2.x has no native completeness field. SEBIKnownUnknown returns
		// Ignore: true because there is no standard way to evaluate this field.
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23CompletenessImplicit, sbom.Signature{})
		require.NoError(t, err)
		got := SEBIKnownUnknown(doc)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
		assert.True(t, got.Ignore)
		assert.Contains(t, got.Desc, "SPDX 2.x does not provide")
	})

	t.Run("spdx3CompletenessComplete", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3CompletenessComplete, sbom.Signature{})
		require.NoError(t, err)
		got := SEBIKnownUnknown(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
	})

	t.Run("spdx3CompletenessIncomplete", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3CompletenessIncomplete, sbom.Signature{})
		require.NoError(t, err)
		got := SEBIKnownUnknown(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.Contains(t, got.Desc, "Completeness declaration found")
	})

	t.Run("spdx3NoAssertion", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3CompletenessNoAssertion, sbom.Signature{})
		require.NoError(t, err)
		got := SEBIKnownUnknown(doc)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
		assert.Contains(t, got.Desc, "relationships present but completeness not declared")
	})

	t.Run("spdx3CompletenessNoRels", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3CompletenessNoRels, sbom.Signature{})
		require.NoError(t, err)
		got := SEBIKnownUnknown(doc)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
		assert.Contains(t, got.Desc, "no SPDX 3.0 relationships found")
	})
}

// ============================================================================
// SEBI Ignored Fields Tests
// ============================================================================

func TestSEBIIgnoredFields(t *testing.T) {
	ctx := context.Background()

	// Any document works — ignored fields don't inspect content.
	doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdxLicenseID, sbom.Signature{})
	require.NoError(t, err)

	fields := []struct {
		name string
		fn   func(sbom.Document) catalog.ProfFeatScore
	}{
		{"SEBICompEncryption", SEBICompEncryption},
		{"SEBIUpdateFrequency", SEBIUpdateFrequency},
		{"SEBIAccessControl", SEBIAccessControl},
		{"SEBIErrorHandling", SEBIErrorHandling},
	}

	for _, field := range fields {
		t.Run(field.name, func(t *testing.T) {
			got := field.fn(doc)
			assert.InDelta(t, 0.0, got.Score, 1e-9)
			assert.True(t, got.Ignore)
			assert.Contains(t, got.Desc, "Not supported")
		})
	}
}
