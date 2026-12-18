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
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/interlynk-io/sbomqs/v2/pkg/compliance/db"
	"github.com/interlynk-io/sbomqs/v2/pkg/sbom"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ============================================================================
// SPDX 3.0 Test Data
// ============================================================================

// spdx3DocCompleteDeps: primary package depends on libA with completeness "complete"
var spdx3DocCompleteDeps = []byte(`
{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Primary", "SPDXRef-libA"],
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
      "name": "app",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-libA",
      "name": "libA",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-DOCUMENT",
      "to": ["SPDXRef-Primary"],
      "relationshipType": "describes",
      "completeness": "complete"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-Primary",
      "to": ["SPDXRef-libA"],
      "relationshipType": "dependsOn",
      "completeness": "complete"
    }
  ]
}
`)

// spdx3DocIncompleteDeps: primary package depends on libA with completeness "incomplete"
var spdx3DocIncompleteDeps = []byte(`
{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Primary", "SPDXRef-libA"],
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
      "name": "app",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-libA",
      "name": "libA",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-DOCUMENT",
      "to": ["SPDXRef-Primary"],
      "relationshipType": "describes",
      "completeness": "complete"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-Primary",
      "to": ["SPDXRef-libA"],
      "relationshipType": "dependsOn",
      "completeness": "incomplete"
    }
  ]
}
`)

// spdx3DocNoAssertionDeps: primary package depends on libA with completeness "noAssertion"
// This should NOT count as a clear completeness indication per BSI v2.1 §5.2.2.
var spdx3DocNoAssertionDeps = []byte(`
{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Primary", "SPDXRef-libA"],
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
      "name": "app",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-libA",
      "name": "libA",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-DOCUMENT",
      "to": ["SPDXRef-Primary"],
      "relationshipType": "describes",
      "completeness": "complete"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-Primary",
      "to": ["SPDXRef-libA"],
      "relationshipType": "dependsOn",
      "completeness": "noAssertion"
    }
  ]
}
`)

// spdx3DocMissingCompleteness: primary package depends on libA with no completeness field
// Default/missing is treated as "noAssertion" — should NOT count as clear indication.
var spdx3DocMissingCompleteness = []byte(`
{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Primary", "SPDXRef-libA"],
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
      "name": "app",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-libA",
      "name": "libA",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-DOCUMENT",
      "to": ["SPDXRef-Primary"],
      "relationshipType": "describes",
      "completeness": "complete"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-Primary",
      "to": ["SPDXRef-libA"],
      "relationshipType": "dependsOn"
    }
  ]
}
`)

// spdx3DocMixedCompleteness: one relationship "complete", one "noAssertion"
// Document-level check (current behavior) passes on first match.
// Per-component check (correct behavior) should fail the "noAssertion" component.
var spdx3DocMixedCompleteness = []byte(`
{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Primary", "SPDXRef-libA", "SPDXRef-libB"],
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
      "name": "app",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-libA",
      "name": "libA",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-libB",
      "name": "libB",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-DOCUMENT",
      "to": ["SPDXRef-Primary"],
      "relationshipType": "describes",
      "completeness": "complete"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-Primary",
      "to": ["SPDXRef-libA"],
      "relationshipType": "dependsOn",
      "completeness": "complete"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-Primary",
      "to": ["SPDXRef-libB"],
      "relationshipType": "dependsOn",
      "completeness": "noAssertion"
    }
  ]
}
`)

// spdx3DocLeafPrimary: single-component SBOM, primary is a leaf (no dependencies)
// Should score 10.0 — leaf primary is inherently compliant.
var spdx3DocLeafPrimary = []byte(`
{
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
      "name": "app",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-DOCUMENT",
      "to": ["SPDXRef-Primary"],
      "relationshipType": "describes",
      "completeness": "complete"
    }
  ]
}
`)

// spdx3DocUnreachableLeaf: primary depends on libA, libB is a leaf not reachable
// libB should NOT be counted as orphan — leaf components are inherently compliant.
var spdx3DocUnreachableLeaf = []byte(`
{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "Test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-Primary", "SPDXRef-libA", "SPDXRef-libB"],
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
      "name": "app",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-libA",
      "name": "libA",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-libB",
      "name": "libB",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-DOCUMENT",
      "to": ["SPDXRef-Primary"],
      "relationshipType": "describes",
      "completeness": "complete"
    },
    {
      "type": "Relationship",
      "from": "SPDXRef-Primary",
      "to": ["SPDXRef-libA"],
      "relationshipType": "dependsOn",
      "completeness": "complete"
    }
  ]
}
`)

// ============================================================================
// CycloneDX Test Data
// ============================================================================

// cdx21DocCompleteDeps: composition with aggregate "complete" for dependencies
var cdx21DocCompleteDeps = []byte(`
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
  "version": 1,
  "metadata": {
    "component": {
      "type": "application",
      "name": "app",
      "version": "1.0.0",
      "bom-ref": "app-ref"
    }
  },
  "components": [
    {
      "type": "library",
      "name": "libA",
      "version": "1.0.0",
      "bom-ref": "libA-ref"
    }
  ],
  "dependencies": [
    {
      "ref": "app-ref",
      "dependsOn": ["libA-ref"]
    }
  ],
  "compositions": [
    {
      "aggregate": "complete",
      "dependencies": ["app-ref"]
    }
  ]
}
`)

// cdx21DocIncompleteDeps: composition with aggregate "incomplete" for dependencies
var cdx21DocIncompleteDeps = []byte(`
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
  "version": 1,
  "metadata": {
    "component": {
      "type": "application",
      "name": "app",
      "version": "1.0.0",
      "bom-ref": "app-ref"
    }
  },
  "components": [
    {
      "type": "library",
      "name": "libA",
      "version": "1.0.0",
      "bom-ref": "libA-ref"
    }
  ],
  "dependencies": [
    {
      "ref": "app-ref",
      "dependsOn": ["libA-ref"]
    }
  ],
  "compositions": [
    {
      "aggregate": "incomplete",
      "dependencies": ["app-ref"]
    }
  ]
}
`)

// cdx21DocUnknownDeps: composition with aggregate "unknown" for dependencies
// "unknown" is the CycloneDX equivalent of SPDX "noAssertion" — not acceptable.
var cdx21DocUnknownDeps = []byte(`
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
  "version": 1,
  "metadata": {
    "component": {
      "type": "application",
      "name": "app",
      "version": "1.0.0",
      "bom-ref": "app-ref"
    }
  },
  "components": [
    {
      "type": "library",
      "name": "libA",
      "version": "1.0.0",
      "bom-ref": "libA-ref"
    }
  ],
  "dependencies": [
    {
      "ref": "app-ref",
      "dependsOn": ["libA-ref"]
    }
  ],
  "compositions": [
    {
      "aggregate": "unknown",
      "dependencies": ["app-ref"]
    }
  ]
}
`)

// cdx21DocMixedComposition: app-ref covered by "complete", libA-ref NOT covered
// Per-component check should fail because libA-ref declares deps without coverage.
var cdx21DocMixedComposition = []byte(`
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
  "version": 1,
  "metadata": {
    "component": {
      "type": "application",
      "name": "app",
      "version": "1.0.0",
      "bom-ref": "app-ref"
    }
  },
  "components": [
    {
      "type": "library",
      "name": "libA",
      "version": "1.0.0",
      "bom-ref": "libA-ref"
    },
    {
      "type": "library",
      "name": "libB",
      "version": "1.0.0",
      "bom-ref": "libB-ref"
    }
  ],
  "dependencies": [
    {
      "ref": "app-ref",
      "dependsOn": ["libA-ref"]
    },
    {
      "ref": "libA-ref",
      "dependsOn": ["libB-ref"]
    }
  ],
  "compositions": [
    {
      "aggregate": "complete",
      "dependencies": ["app-ref"]
    }
  ]
}
`)

// cdx21DocMissingComposition: no compositions array — completeness not declared
var cdx21DocMissingComposition = []byte(`
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
  "version": 1,
  "metadata": {
    "component": {
      "type": "application",
      "name": "app",
      "version": "1.0.0",
      "bom-ref": "app-ref"
    }
  },
  "components": [
    {
      "type": "library",
      "name": "libA",
      "version": "1.0.0",
      "bom-ref": "libA-ref"
    }
  ],
  "dependencies": [
    {
      "ref": "app-ref",
      "dependsOn": ["libA-ref"]
    }
  ]
}
`)

// cdx21DocLeafPrimary: single-component CycloneDX SBOM, primary is a leaf
// Should score 10.0 — leaf primary is inherently compliant.
var cdx21DocLeafPrimary = []byte(`
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
  "version": 1,
  "metadata": {
    "component": {
      "type": "application",
      "name": "app",
      "version": "1.0.0",
      "bom-ref": "app-ref"
    }
  },
  "components": [],
  "dependencies": [],
  "compositions": []
}
`)

// cdx21DocUnreachableLeaf: primary depends on libA, libB is a leaf not reachable
// libB should NOT be counted as orphan — leaf components are inherently compliant.
var cdx21DocUnreachableLeaf = []byte(`
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
  "version": 1,
  "metadata": {
    "component": {
      "type": "application",
      "name": "app",
      "version": "1.0.0",
      "bom-ref": "app-ref"
    }
  },
  "components": [
    {
      "type": "library",
      "name": "libA",
      "version": "1.0.0",
      "bom-ref": "libA-ref"
    },
    {
      "type": "library",
      "name": "libB",
      "version": "1.0.0",
      "bom-ref": "libB-ref"
    }
  ],
  "dependencies": [
    {
      "ref": "app-ref",
      "dependsOn": ["libA-ref"]
    }
  ],
  "compositions": [
    {
      "aggregate": "complete",
      "dependencies": ["app-ref"]
    }
  ]
}
`)

// ============================================================================
// Tests for BSI v2.1 SBOM Depth / Completeness
// ============================================================================

func TestBSIV21SBOMDepthCompleteness(t *testing.T) {
	ctx := context.Background()

	// --- SPDX 3.0 scenarios ---

	t.Run("spdx3CompleteDeps", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3DocCompleteDeps, sbom.Signature{})
		require.NoError(t, err)
		got := bsiV21SBOMDepth(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.Equal(t, SBOM_DEPTH, got.CheckKey)
		assert.Equal(t, "doc", got.ID)
		assert.Contains(t, got.CheckValue, "completeness indicated")
	})

	t.Run("spdx3IncompleteDeps", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3DocIncompleteDeps, sbom.Signature{})
		require.NoError(t, err)
		got := bsiV21SBOMDepth(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.Equal(t, SBOM_DEPTH, got.CheckKey)
		assert.Equal(t, "doc", got.ID)
		assert.Contains(t, got.CheckValue, "completeness indicated")
	})

	t.Run("spdx3NoAssertionDeps", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3DocNoAssertionDeps, sbom.Signature{})
		require.NoError(t, err)
		got := bsiV21SBOMDepth(doc)
		// "noAssertion" is NOT a clear indication — should score 5.0
		assert.InDelta(t, 5.0, got.Score, 1e-9)
		assert.Equal(t, SBOM_DEPTH, got.CheckKey)
		assert.Equal(t, "doc", got.ID)
		assert.Contains(t, got.CheckValue, "explicitly declared as 'noAssertion'")
	})

	t.Run("spdx3MissingCompleteness", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3DocMissingCompleteness, sbom.Signature{})
		require.NoError(t, err)
		got := bsiV21SBOMDepth(doc)
		// Missing completeness field defaults to "noAssertion" — should score 5.0
		assert.InDelta(t, 5.0, got.Score, 1e-9)
		assert.Equal(t, SBOM_DEPTH, got.CheckKey)
		assert.Equal(t, "doc", got.ID)
		assert.Contains(t, got.CheckValue, "completeness indication missing")
	})

	t.Run("spdx3MixedCompleteness", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3DocMixedCompleteness, sbom.Signature{})
		require.NoError(t, err)
		got := bsiV21SBOMDepth(doc)
		// Per-relationship check: one "noAssertion" fails the whole document.
		assert.InDelta(t, 5.0, got.Score, 1e-9)
		assert.Equal(t, SBOM_DEPTH, got.CheckKey)
		assert.Equal(t, "doc", got.ID)
		assert.Contains(t, got.CheckValue, "explicitly declared as 'noAssertion'")
	})

	t.Run("spdx3LeafPrimary", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3DocLeafPrimary, sbom.Signature{})
		require.NoError(t, err)
		got := bsiV21SBOMDepth(doc)
		// Single-component SBOM, primary is a leaf — inherently compliant.
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.Equal(t, SBOM_DEPTH, got.CheckKey)
		assert.Equal(t, "doc", got.ID)
		assert.Contains(t, got.CheckValue, "completeness indicated")
	})

	t.Run("spdx3UnreachableLeaf", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, spdx3DocUnreachableLeaf, sbom.Signature{})
		require.NoError(t, err)
		got := bsiV21SBOMDepth(doc)
		// libB is present but not reachable from primary — IS an orphan.
		assert.InDelta(t, 5.0, got.Score, 1e-9)
		assert.Equal(t, SBOM_DEPTH, got.CheckKey)
		assert.Equal(t, "doc", got.ID)
		assert.Contains(t, got.CheckValue, "orphan component(s) found")
	})

	// --- CycloneDX 1.6 scenarios ---

	t.Run("cdxCompleteDeps", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdx21DocCompleteDeps, sbom.Signature{})
		require.NoError(t, err)
		got := bsiV21SBOMDepth(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.Equal(t, SBOM_DEPTH, got.CheckKey)
		assert.Equal(t, "doc", got.ID)
		assert.Contains(t, got.CheckValue, "completeness indicated")
	})

	t.Run("cdxIncompleteDeps", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdx21DocIncompleteDeps, sbom.Signature{})
		require.NoError(t, err)
		got := bsiV21SBOMDepth(doc)
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.Equal(t, SBOM_DEPTH, got.CheckKey)
		assert.Equal(t, "doc", got.ID)
		assert.Contains(t, got.CheckValue, "completeness indicated")
	})

	t.Run("cdxUnknownDeps", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdx21DocUnknownDeps, sbom.Signature{})
		require.NoError(t, err)
		got := bsiV21SBOMDepth(doc)
		// "unknown" is NOT a clear indication — should score 5.0
		assert.InDelta(t, 5.0, got.Score, 1e-9)
		assert.Equal(t, SBOM_DEPTH, got.CheckKey)
		assert.Equal(t, "doc", got.ID)
		assert.Contains(t, got.CheckValue, "explicitly declared as 'unknown'")
	})

	t.Run("cdxMixedComposition", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdx21DocMixedComposition, sbom.Signature{})
		require.NoError(t, err)
		got := bsiV21SBOMDepth(doc)
		// app-ref covered by "complete" but libA-ref (which also declares deps) is not covered
		assert.InDelta(t, 5.0, got.Score, 1e-9)
		assert.Equal(t, SBOM_DEPTH, got.CheckKey)
		assert.Equal(t, "doc", got.ID)
		assert.Contains(t, got.CheckValue, "completeness indication missing")
	})

	t.Run("cdxMissingComposition", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdx21DocMissingComposition, sbom.Signature{})
		require.NoError(t, err)
		got := bsiV21SBOMDepth(doc)
		// No compositions at all — should score 5.0
		assert.InDelta(t, 5.0, got.Score, 1e-9)
		assert.Equal(t, SBOM_DEPTH, got.CheckKey)
		assert.Equal(t, "doc", got.ID)
		assert.Contains(t, got.CheckValue, "completeness indication missing")
	})

	t.Run("cdxLeafPrimary", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdx21DocLeafPrimary, sbom.Signature{})
		require.NoError(t, err)
		got := bsiV21SBOMDepth(doc)
		// Single-component SBOM, primary is a leaf — inherently compliant.
		assert.InDelta(t, 10.0, got.Score, 1e-9)
		assert.Equal(t, SBOM_DEPTH, got.CheckKey)
		assert.Equal(t, "doc", got.ID)
		assert.Contains(t, got.CheckValue, "completeness indicated")
	})

	t.Run("cdxUnreachableLeaf", func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(ctx, cdx21DocUnreachableLeaf, sbom.Signature{})
		require.NoError(t, err)
		got := bsiV21SBOMDepth(doc)
		// libB is present but not reachable from primary — IS an orphan.
		assert.InDelta(t, 5.0, got.Score, 1e-9)
		assert.Equal(t, SBOM_DEPTH, got.CheckKey)
		assert.Equal(t, "doc", got.ID)
		assert.Contains(t, got.CheckValue, "orphan component(s) found")
	})
}

func TestBSILegacyComplianceCycloneDXFileProperties(t *testing.T) {
	const document = `{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"components": [{
			"type": "library", "name": "app", "bom-ref": "app",
			"properties": [{"name": "bsi:component:filename", "value": "app.jar"}%s]
		}]
	}`

	checks := []struct {
		name     string
		positive string
		negative string
		v20      func(sbom.Document, sbom.GetComponent) *db.Record
		v21      func(sbom.GetComponent) *db.Record
	}{
		{"executable", "executable", "non-executable", bsiV20ComponentExecutable, bsiV21ComponentExecutable},
		{"archive", "archive", "no archive", bsiV20ComponentArchive, bsiV21ComponentArchive},
		{"structured", "structured", "unstructured", bsiV20ComponentStructured, bsiV21ComponentStructured},
	}

	for _, check := range checks {
		property := func(value string) string {
			return fmt.Sprintf(`,{"name":"bsi:component:%s","value":%q}`, check.name, value)
		}
		cases := []struct {
			name       string
			properties string
			score      float64
			value      string
		}{
			{"positive", property(check.positive), 10, check.positive},
			{"negative", property(check.negative), 10, check.negative},
			{"missing", "", 0, ""},
			{"malformed", property("true"), 0, ""},
			{"duplicate", property(check.positive) + property(check.negative), 0, ""},
		}
		for _, tc := range cases {
			t.Run(check.name+"/"+tc.name, func(t *testing.T) {
				raw := fmt.Sprintf(document, tc.properties)
				doc, err := sbom.NewSBOMDocumentFromBytes(context.Background(), []byte(raw), sbom.Signature{})
				require.NoError(t, err)
				components := doc.Components()
				require.Len(t, components, 1)

				v20 := check.v20(doc, components[0])
				assert.Equal(t, tc.score, v20.Score, "BSI v2.0 score")
				assert.Equal(t, tc.value, v20.CheckValue, "BSI v2.0 displayed value")
				v21 := check.v21(components[0])
				assert.Equal(t, tc.score, v21.Score, "BSI v2.1 score")
				assert.Equal(t, tc.value, v21.CheckValue, "BSI v2.1 displayed value")
			})
		}
	}
}

func TestBSIV21ComplianceSPDXFileProperties(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/fixtures/spdx3-with-executable-prop.json")
	require.NoError(t, err)
	doc, err := sbom.NewSBOMDocumentFromBytes(context.Background(), raw, sbom.Signature{})
	require.NoError(t, err)

	var app sbom.GetComponent
	for _, component := range doc.Components() {
		if component.GetName() == "my-application" {
			app = component
			break
		}
	}
	require.NotNil(t, app)

	for _, record := range []*db.Record{
		bsiV21ComponentExecutable(app),
		bsiV21ComponentArchive(app),
		bsiV21ComponentStructured(app),
	} {
		assert.Equal(t, 10.0, record.Score, "check %d", record.CheckKey)
		assert.Equal(t, "my-application-1.0.0.jar", record.CheckValue, "check %d", record.CheckKey)
	}
}

func TestBSIV21ComponentDeployableHash(t *testing.T) {
	component := sbom.NewComponent()
	component.ID = "artifact"
	digest := strings.Repeat("aB", 64)
	component.ExternalRefs = []sbom.GetExternalReference{
		sbom.ExternalReference{
			RefType: "distribution-intake",
			RefHashes: []sbom.GetChecksum{
				sbom.Checksum{Alg: "SHA-512", Content: " " + digest},
			},
		},
	}
	component.DistArtifact.Hashes = []sbom.GetChecksum{
		sbom.Checksum{Alg: "sha512", Content: strings.Repeat("g", 128)},
	}

	malformed := bsiV21ComponentDeployableHash(component)
	assert.Equal(t, 0.0, malformed.Score)
	assert.Empty(t, malformed.CheckValue)

	checksum := sbom.Checksum{Alg: " sha_512 ", Content: digest}
	component.DistArtifact.Hashes = append(component.DistArtifact.Hashes, checksum)
	valid := bsiV21ComponentDeployableHash(component)
	assert.Equal(t, 10.0, valid.Score)
	assert.Equal(t, "SHA512: "+digest, valid.CheckValue)

	for _, refType := range []string{"distribution", "distribution-intake"} {
		t.Run(refType, func(t *testing.T) {
			refComponent := sbom.NewComponent()
			refComponent.ID = "artifact"
			refComponent.ExternalRefs = []sbom.GetExternalReference{
				sbom.ExternalReference{RefType: refType, RefHashes: []sbom.GetChecksum{checksum}},
			}

			got := bsiV21ComponentDeployableHash(refComponent)
			assert.Equal(t, 10.0, got.Score)
			assert.Equal(t, "SHA512: "+digest, got.CheckValue)
		})
	}
}
