# SEBI CSCRF — SPDX 2.3 Test Fixtures

**⚠️ DO NOT MODIFY THESE FIXTURES WITHOUT UPDATING CORRESPONDING TESTS ⚠️**

These fixtures are consumed by:
- `pkg/scorer/v2/profiles/sebi_test.go` (scorer unit tests)
- `pkg/list/list_integration_test.go` → `TestListIntegrationForSPDX23_SEBI`

## Fixture Design

- **`complete-valid.spdx23.json`** — 2 components, all scored fields present
- **`missing-*.spdx23.json`** — 1-2 components with target field removed
- **`invalid-supplier-*.spdx23.json`** — Supplier validation edge cases
- **`orphan-component.spdx23.json`** — 3 components, 1 orphan

## File Inventory

| File | Field Tested | Components | Expected State |
|------|-------------|------------|----------------|
| `complete-valid.spdx23.json` | All present | 2 | All fields present |
| `missing-component-hash.spdx23.json` | `comp_hash` | 1 | 1 absent |
| `missing-component-license.spdx23.json` | `comp_license` | 1 | 1 absent |
| `missing-component-supplier.spdx23.json` | `comp_supplier` | 1 | 1 absent |
| `invalid-supplier-noassertion.spdx23.json` | `comp_supplier` | 1 | Rejected: NOASSERTION |
| `invalid-supplier-originator-only.spdx23.json` | `comp_supplier` | 1 | Rejected: originator only |
| `orphan-component.spdx23.json` | `comp_dependencies` | 3 | 1 orphan |

## Notes

- SEBI uses **strict supplier check**: no originator/manufacturer fallback
- SPDX 2.3 uses inline `licenseConcluded`, `supplier`, `packageFileName`
