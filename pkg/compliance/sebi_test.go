// Copyright 2026 Interlynk.io
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package compliance

import (
	"context"
	"testing"

	db "github.com/interlynk-io/sbomqs/v2/pkg/compliance/db"
	"github.com/interlynk-io/sbomqs/v2/pkg/sbom"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ============================================================================
// Fixtures
// ============================================================================

// SPDX 2.3: component with concluded license.
var spdx23License = []byte(`{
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

// SPDX 2.3: component with declared license only.
var spdx23DeclaredOnly = []byte(`{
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

// SPDX 2.3: component with no license.
var spdx23NoLicense = []byte(`{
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

// SPDX 2.3: component with supplier name.
var spdx23Supplier = []byte(`{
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

// SPDX 2.3: component with NOASSERTION supplier (should fail strict check).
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

// SPDX 2.3: component with SHA-256 hash.
var spdx23Hash = []byte(`{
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

// SPDX 2.3: component with dependencies.
var spdx23Deps = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: test"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-Primary",
      "name": "primary",
      "downloadLocation": "NOASSERTION"
    },
    {
      "SPDXID": "SPDXRef-Dep",
      "name": "dep",
      "downloadLocation": "NOASSERTION"
    }
  ],
  "relationships": [
    {"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-Primary", "relationshipType": "DESCRIBES"},
    {"spdxElementId": "SPDXRef-Primary", "relatedSpdxElement": "SPDXRef-Dep", "relationshipType": "DEPENDS_ON"}
  ]
}`)

// SPDX 3.0: component with dependency relationship + completeness.
var spdx3Completeness = []byte(`{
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
      "from": "SPDXRef-Primary",
      "to": ["SPDXRef-Dep"],
      "relationshipType": "dependsOn",
      "completeness": "complete"
    }
  ]
}`)

// SPDX 3.0: component with supplier (suppliedBy → Organization).
var spdx3Supplier = []byte(`{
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

// CDX: component with license.id.
var cdxLicense = []byte(`{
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

// CDX: component with supplier.name.
var cdxSupplier = []byte(`{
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

// CDX: component with hash.
var cdxHash = []byte(`{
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
      "hashes": [{"alg": "SHA-256", "content": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}]
    }
  ]
}`)

// CDX: component with dependencies.
var cdxDeps = []byte(`{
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
    {
      "type": "library",
      "bom-ref": "dep",
      "name": "dep",
      "version": "1.0.0"
    }
  ],
  "dependencies": [
    {"ref": "primary", "dependsOn": ["dep"]}
  ]
}`)

// CDX: composition declares complete.
var cdxCompleteness = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "serialNumber": "urn:uuid:test",
  "version": 1,
  "components": [
    {
      "type": "library",
      "bom-ref": "comp",
      "name": "pkg",
      "version": "1.0.0"
    }
  ],
  "compositions": [
    {
      "assembly": ["comp"],
      "aggregate": "complete"
    }
  ]
}`)

// ============================================================================
// Compliance tests
// ============================================================================

func TestSEBICompLicense(t *testing.T) {
	ctx := context.Background()

	t.Run("spdx23Concluded", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23License, sbom.Signature{})
		require.NoError(t, err)
		comp := doc.Components()[0]
		got := sebiCompLicense(doc, comp, comp.GetID())
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.Equal(t, "compliant", got.CheckValue)
	})

	t.Run("spdx23DeclaredOnly", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23DeclaredOnly, sbom.Signature{})
		require.NoError(t, err)
		comp := doc.Components()[0]
		got := sebiCompLicense(doc, comp, comp.GetID())
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.Equal(t, "compliant", got.CheckValue)
	})

	t.Run("spdx23None", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23NoLicense, sbom.Signature{})
		require.NoError(t, err)
		comp := doc.Components()[0]
		got := sebiCompLicense(doc, comp, comp.GetID())
		assert.InDelta(t, 0.0, got.Score, 1e-9)
		assert.Equal(t, "missing", got.CheckValue)
	})

	t.Run("cdxLicenseID", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdxLicense, sbom.Signature{})
		require.NoError(t, err)
		comp := doc.Components()[0]
		got := sebiCompLicense(doc, comp, comp.GetID())
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.Equal(t, "compliant", got.CheckValue)
	})
}

func TestSEBICompSupplier(t *testing.T) {
	ctx := context.Background()

	t.Run("spdx23Supplier", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23Supplier, sbom.Signature{})
		require.NoError(t, err)
		comp := doc.Components()[0]
		got := sebiCompSupplier(doc, comp, comp.GetID())
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.Equal(t, "compliant", got.CheckValue)
	})

	t.Run("spdx23NoAssertion", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23SupplierNoAssertion, sbom.Signature{})
		require.NoError(t, err)
		comp := doc.Components()[0]
		got := sebiCompSupplier(doc, comp, comp.GetID())
		assert.InDelta(t, 0.0, got.Score, 1e-9)
		assert.Equal(t, "rejected-placeholder", got.CheckValue)
	})

	t.Run("spdx3Supplier", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3Supplier, sbom.Signature{})
		require.NoError(t, err)
		comp := doc.Components()[0]
		got := sebiCompSupplier(doc, comp, comp.GetID())
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.Equal(t, "compliant", got.CheckValue)
	})

	t.Run("cdxSupplier", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdxSupplier, sbom.Signature{})
		require.NoError(t, err)
		comp := doc.Components()[0]
		got := sebiCompSupplier(doc, comp, comp.GetID())
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.Equal(t, "compliant", got.CheckValue)
	})
}

func TestSEBICompHash(t *testing.T) {
	ctx := context.Background()

	t.Run("spdx23SHA256", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23Hash, sbom.Signature{})
		require.NoError(t, err)
		comp := doc.Components()[0]
		got := sebiCompHash(doc, comp, comp.GetID())
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.Equal(t, "compliant", got.CheckValue)
	})

	t.Run("cdxSHA256", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdxHash, sbom.Signature{})
		require.NoError(t, err)
		comp := doc.Components()[0]
		got := sebiCompHash(doc, comp, comp.GetID())
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.Equal(t, "compliant", got.CheckValue)
	})

	t.Run("spdx23NoHash", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23NoLicense, sbom.Signature{})
		require.NoError(t, err)
		comp := doc.Components()[0]
		got := sebiCompHash(doc, comp, comp.GetID())
		assert.InDelta(t, 0.0, got.Score, 1e-9)
		assert.Equal(t, "missing", got.CheckValue)
	})
}

func TestSEBICompDependencies(t *testing.T) {
	ctx := context.Background()

	t.Run("spdx23Complete", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23Deps, sbom.Signature{})
		require.NoError(t, err)
		comps := doc.Components()
		require.Len(t, comps, 2)
		// Primary component
		got := sebiCompDependencies(doc, comps[0], comps[0].GetID())
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.Equal(t, "compliant", got.CheckValue)
		// Dependency component
		got = sebiCompDependencies(doc, comps[1], comps[1].GetID())
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.Equal(t, "compliant", got.CheckValue)
	})

	t.Run("cdxComplete", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdxDeps, sbom.Signature{})
		require.NoError(t, err)
		comp := doc.Components()[0]
		got := sebiCompDependencies(doc, comp, comp.GetID())
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.Equal(t, "compliant", got.CheckValue)
	})
}

func TestSEBICompKnownUnknown(t *testing.T) {
	ctx := context.Background()

	t.Run("spdx3Complete", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3Completeness, sbom.Signature{})
		require.NoError(t, err)
		comp := doc.Components()[0]
		got := sebiCompKnownUnknown(doc, comp, comp.GetID())
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.Equal(t, "compliant", got.CheckValue)
	})

	t.Run("spdx23Ignored", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23License, sbom.Signature{})
		require.NoError(t, err)
		comp := doc.Components()[0]
		got := sebiCompKnownUnknown(doc, comp, comp.GetID())
		assert.InDelta(t, 0.0, got.Score, 1e-9)
		assert.True(t, got.Additional)
		assert.True(t, got.Ignore)
	})

	t.Run("cdxComplete", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdxCompleteness, sbom.Signature{})
		require.NoError(t, err)
		comp := doc.Components()[0]
		got := sebiCompKnownUnknown(doc, comp, comp.GetID())
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.Equal(t, "compliant", got.CheckValue)
	})
}

func TestSEBIIgnoredFields(t *testing.T) {
	t.Run("encryption", func(t *testing.T) {
		got := sebiCompEncryption(nil)
		assert.True(t, got.Additional)
		assert.True(t, got.Ignore)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
	})

	t.Run("updateFrequency", func(t *testing.T) {
		got := sebiUpdateFrequency(nil)
		assert.True(t, got.Additional)
		assert.True(t, got.Ignore)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
	})

	t.Run("accessControl", func(t *testing.T) {
		got := sebiAccessControl(nil)
		assert.True(t, got.Additional)
		assert.True(t, got.Ignore)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
	})

	t.Run("errorHandling", func(t *testing.T) {
		got := sebiErrorHandling(nil)
		assert.True(t, got.Additional)
		assert.True(t, got.Ignore)
		assert.InDelta(t, 0.0, got.Score, 1e-9)
	})
}

func TestSEBIAggregateScore(t *testing.T) {
	ctx := context.Background()
	doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx23License, sbom.Signature{})
	require.NoError(t, err)

	dtb := db.NewDB()
	dtb.AddRecords(sebiComponents(doc))

	score := sebiAggregateScore(dtb)
	assert.Greater(t, score.totalScore(), 0.0)
	assert.GreaterOrEqual(t, score.totalRequiredScore(), 0.0)
}
