# SEBI CSCRF — SPDX 3.0 Test Fixtures

**⚠️ DO NOT MODIFY THESE FIXTURES WITHOUT UPDATING CORRESPONDING TESTS ⚠️**

These fixtures are consumed by:
- `pkg/scorer/v2/profiles/sebi_test.go` (scorer unit tests)
- `pkg/list/list_integration_test.go` → `TestListIntegrationForSPDX3_SEBI`

## ⚠️ Critical SPDX 3.0 JSON-LD Structure Warning

The `spdx-zen` parser **only reads top-level `@graph` elements**. Relationships nested inside a second `SpdxDocument` element are **ignored**. All `Relationship` elements must be **top-level** in the `@graph` array.

## Fixture Design

- **`complete-valid.spdx30.json`** — 2 components (primary + dep), all scored fields present
- **`missing-*.spdx30.json`** — 1-2 components with target field removed
- **`invalid-supplier-originator-only.spdx30.json`** — Supplier validation edge case
- **`orphan-component.spdx30.json`** — 3 components, 1 orphan

## File Inventory

| File | Field Tested | Components | Expected State |
|------|-------------|------------|----------------|
| `complete-valid.spdx30.json` | All present | 2 | All fields present |
| `missing-component-hash.spdx30.json` | `comp_hash` | 1 | 1 absent |
| `missing-component-license.spdx30.json` | `comp_license` | 1 | 1 absent |
| `missing-component-supplier.spdx30.json` | `comp_supplier` | 1 | 1 absent |
| `invalid-supplier-originator-only.spdx30.json` | `comp_supplier` | 1 | Rejected: originator only |
| `orphan-component.spdx30.json` | `comp_dependencies` | 3 | 1 orphan |

## Component Structure (complete-valid)

| Component | `name` | `software_packageVersion` | `description` | `suppliedBy` | `hasConcludedLicense` | `verifiedUsing` | `hasDistributionArtifact` |
|-----------|--------|------------------------|---------------|--------------|----------------------|-----------------|--------------------------|
| my-application | ✓ | 1.0.0 | ✓ | Acme Corp | MIT (via rel) | SHA256 | my-app.jar (via rel) |
| my-library | ✓ | 2.0.0 | ✓ | Library Vendor | Apache-2.0 (via rel) | SHA256 | my-lib.jar (via rel) |

## SPDX 3.0 License Representation

Licenses **must** use relationship-based representation:
1. `simplelicensing_LicenseExpression` element in `@graph`
2. Top-level `Relationship` with `hasConcludedLicense`

❌ Inline `"licenseConcluded": "MIT"` on packages is **ignored** by the parser.

## Distribution Artifacts

Both components have `hasDistributionArtifact` relationships to `software_File` elements:

| Component | File | `name` | `additionalPurpose` |
|-----------|------|--------|---------------------|
| my-application | SPDXRef-File-Primary | my-app.jar | [container, executable] |
| my-library | SPDXRef-File-Dep | my-lib.jar | [container] |

## Known-Unknown (completeness)

SEBI uses `Relationship.completeness: "complete"` for dependency relationships:

```json
{
  "type": "Relationship",
  "relationshipType": "dependsOn",
  "from": "SPDXRef-Primary",
  "to": ["SPDXRef-Dep"],
  "completeness": "complete"
}
```
