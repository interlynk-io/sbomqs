# CERT-In Technical Guidelines v2.0 — SPDX 3.0 Test Fixtures

**⚠️ DO NOT MODIFY THESE FIXTURES WITHOUT UPDATING CORRESPONDING TESTS ⚠️**

These fixtures are consumed by:
- `pkg/scorer/v2/profiles/certin_test.go` (scorer unit tests)
- `pkg/list/list_integration_test.go` → `TestListIntegrationForSPDX3_CERTIN`

## ⚠️ Critical SPDX 3.0 JSON-LD Structure Warning

The `spdx-zen` parser **only reads top-level `@graph` elements**. Relationships nested inside a second `SpdxDocument` element are **ignored**. All `Relationship` elements must be **top-level** in the `@graph` array.

See `complete-valid.spdx30.json` for the correct structure.

## Fixture Design

- **`complete-valid.spdx30.json`** — 2 components (app + lib), all 15 scored fields present
- **`missing-*.spdx30.json`** — 1-2 components with the target field removed
- **`orphan-component.spdx30.json`** — 2 components (app + orphan-lib), no dependency relationships

## File Inventory

| File | Field Tested | Components | Expected State |
|------|-------------|------------|----------------|
| `complete-valid.spdx30.json` | All present | 2 (app, lib) | All 15 fields present |
| `missing-component-name.spdx30.json` | `comp_name` | 1 (app, name removed) | 1 absent |
| `missing-component-version.spdx30.json` | `comp_version` | 1 (app, packageVersion removed) | 1 absent |
| `missing-component-description.spdx30.json` | `comp_description` | 2 (app+lib, descriptions removed) | 2 absent |
| `missing-component-supplier.spdx30.json` | `comp_supplier` | 1 (app, suppliedBy removed) | 1 absent |
| `missing-component-license.spdx30.json` | `comp_license` | 1 (app, no license relationships) | 1 absent |
| `missing-component-hash.spdx30.json` | `comp_hash` | 1 (app, verifiedUsing removed) | 1 absent |
| `missing-component-uniq-id.spdx30.json` | `comp_uniq_id` | 1 (app, packageUrl removed) | 1 absent |
| `missing-component-known-unknown.spdx30.json` | `comp_known_unknown` | 2 (app, lib) | 2 absent (no completeness) |
| `missing-sbom-author.spdx30.json` | `sbom_author` | 1 (app) | Document-level absent |
| `missing-sbom-timestamp.spdx30.json` | `sbom_timestamp` | 1 (app) | Document-level absent |
| `orphan-component.spdx30.json` | `comp_dependencies` | 2 (app, orphan-lib) | 2 orphans (0 relationships) |

## Component Structure (complete-valid)

| Component | `name` | `packageVersion` | `description` | `comment` | `suppliedBy` | `hasConcludedLicense` | `verifiedUsing` | `packageUrl` |
|-----------|--------|------------------|---------------|-----------|--------------|----------------------|-----------------|--------------|
| my-application | ✓ | 1.0.0 | ✓ | Application package for demo purposes | Example Inc | MIT (via rel) | SHA256 | pkg:maven/com.example/app@1.0.0 |
| my-library | ✓ | 2.0.0 | ✓ | Library package for demo purposes | Open Source Org | Apache-2.0 (via rel) | SHA256 | pkg:maven/com.example/lib@2.0.0 |

## SPDX 3.0 License Representation

Licenses **must** be represented as:
1. A `simplelicensing_LicenseExpression` element in `@graph`
2. A top-level `Relationship` with `relationshipType: "hasConcludedLicense"`

❌ **Do NOT** use inline `"licenseConcluded": "SPDXRef-License-MIT"` on the package — the parser ignores it.

## Distribution Artifacts (Property Fields)

Property fields (`comp_executable_prop`, `comp_archive_prop`, `comp_structured_prop`) are evaluated via `hasDistributionArtifact` relationships:

| Component | Distribution Artifact | Filename |
|-----------|----------------------|----------|
| my-application | `SPDXRef-File-App` | `app.jar` |
| my-library | `SPDXRef-File-Lib` | `lib.jar` |

**Note:** The parser resolves `hasDistributionArtifact` → `software_SoftwareArtifact` or `software_File`. Previously it only checked `software_File`; now it also checks `software_SoftwareArtifact`.

## Relationship Structure (Required for Parser)

```json
{
  "type": "Relationship",
  "spdxId": "...",
  "creationInfo": "_:creationinfo",
  "relationshipType": "hasConcludedLicense",
  "from": "SPDXRef-App",
  "to": ["SPDXRef-License-MIT"]
}
```

All relationships must be **top-level** in `@graph`, NOT nested inside a second `SpdxDocument`.
