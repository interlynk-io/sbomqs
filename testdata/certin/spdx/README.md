# CERT-In Technical Guidelines v2.0 — SPDX 2.3 Test Fixtures

**⚠️ DO NOT MODIFY THESE FIXTURES WITHOUT UPDATING CORRESPONDING TESTS ⚠️**

These fixtures are consumed by:
- `pkg/scorer/v2/profiles/certin_test.go` (scorer unit tests)
- `pkg/list/list_integration_test.go` → `TestListIntegrationForSPDX23_CERTIN`

## Fixture Design

Each fixture isolates **one field** to test present vs absent behavior:

- **`complete-valid.spdx23.json`** — 2 components (app + lib), all 15 scored fields present
- **`missing-*.spdx23.json`** — 1 component with the target field removed
- **`orphan-component.spdx23.json`** — 3 components (app + lib + orphan-lib) to test dependency graph orphan detection

## File Inventory

| File | Field Tested | Components | Expected State |
|------|-------------|------------|----------------|
| `complete-valid.spdx23.json` | All present | 2 (app, lib) | All 15 fields present on both |
| `missing-component-name.spdx23.json` | `comp_name` | 1 (app, name empty) | 1 absent |
| `missing-component-version.spdx23.json` | `comp_version` | 1 (app, versionInfo removed) | 1 absent |
| `missing-component-description.spdx23.json` | `comp_description` | 2 (app+lib, descriptions removed) | 2 absent |
| `missing-component-supplier.spdx23.json` | `comp_supplier` | 1 (app, supplier removed) | 1 absent |
| `missing-component-license.spdx23.json` | `comp_license` | 1 (app, licenseConcluded removed) | 1 absent |
| `missing-component-hash.spdx23.json` | `comp_hash` | 1 (app, checksums removed) | 1 absent |
| `missing-component-uniq-id.spdx23.json` | `comp_uniq_id` | 1 (app, externalRefs removed) | 1 absent |
| `missing-sbom-author.spdx23.json` | `sbom_author` | 1 (app) | Document-level absent |
| `missing-sbom-timestamp.spdx23.json` | `sbom_timestamp` | 1 (app) | Document-level absent |
| `orphan-component.spdx23.json` | `comp_dependencies` | 3 (app, lib, orphan-lib) | 1 orphan |

## Component Structure (complete-valid)

| Component | `name` | `versionInfo` | `description` | `comment` | `supplier` | `licenseConcluded` | `checksums` | `externalRefs` (PURL) |
|-----------|--------|---------------|---------------|-----------|------------|-------------------|-------------|---------------------|
| my-application | ✓ | 1.0.0 | ✓ | Application package for demo purposes | Example Inc | MIT | SHA256 | pkg:maven/com.example/app@1.0.0 |
| my-library | ✓ | 2.0.0 | ✓ | Library package for demo purposes | Open Source Org | Apache-2.0 | SHA256 | pkg:maven/com.example/lib@2.0.0 |

## SPDX 2.3 Property Notes

- **Property fields** (`comp_executable_prop`, `comp_archive_prop`, `comp_structured_prop`) are **exempt** for all SPDX 2.3 fixtures because `software_Package` has no `packageFileName` field in SPDX 2.3 (the parser sets it empty).
- **Known-Unknown** (`comp_known_unknown`) is always **0 present** for SPDX 2.3 because the spec does not support completeness declarations.
- **License** uses inline `licenseConcluded: "MIT"` (string expression, not relationship-based).
- **Supplier** uses inline `supplier: "Organization: Example Inc"`.
