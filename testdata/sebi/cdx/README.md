# SEBI CSCRF — CycloneDX Test Fixtures

**⚠️ DO NOT MODIFY THESE FIXTURES WITHOUT UPDATING CORRESPONDING TESTS ⚠️**

These fixtures are consumed by:
- `pkg/scorer/v2/profiles/sebi_test.go` (scorer unit tests)
- `pkg/list/list_integration_test.go` → `TestListIntegrationForCDX_SEBI`

## Fixture Design

- **`complete-valid.cdx.json`** — 2 components (primary + lib), all scored fields present
- **`missing-*.cdx.json`** — 2 components with target field removed from both
- **`orphan-component.cdx.json`** — 3 components, 1 orphan

## File Inventory

| File | Field Tested | Components | Expected State |
|------|-------------|------------|----------------|
| `complete-valid.cdx.json` | All present | 2 | All fields present |
| `missing-component-hash.cdx.json` | `comp_hash` | 2 | 2 absent |
| `missing-component-license.cdx.json` | `comp_license` | 2 | 2 absent |
| `missing-component-supplier.cdx.json` | `comp_supplier` | 2 | 2 absent |
| `orphan-component.cdx.json` | `comp_dependencies` | 3 | 1 orphan |

## Component Structure (complete-valid)

| Component | `name` | `version` | `description` | `supplier` | `license` | `hashes` | `purl` |
|-----------|--------|-----------|---------------|------------|-----------|----------|--------|
| my-application (primary) | ✓ | 1.0.0 | ✓ | Example Inc | MIT | SHA-256 | pkg:maven/com.example/app@1.0.0 |
| my-library | ✓ | 2.0.0 | ✓ | Open Source Org | Apache-2.0 | SHA-256 | pkg:maven/com.example/lib@2.0.0 |

## Notes

- SEBI CSCRF scored fields are a subset of CERT-In fields
- CDX properties (`bsi:component:*`) are **not** used in SEBI fixtures (SEBI doesn't require property declarations)
- Compositions array used for `comp_known_unknown`
