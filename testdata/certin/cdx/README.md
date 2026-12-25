# CERT-In Technical Guidelines v2.0 — CycloneDX Test Fixtures

**⚠️ DO NOT MODIFY THESE FIXTURES WITHOUT UPDATING CORRESPONDING TESTS ⚠️**

These fixtures are consumed by:
- `pkg/scorer/v2/profiles/certin_test.go` (scorer unit tests)
- `pkg/list/list_integration_test.go` → `TestListIntegrationForCDX_CERTIN`

## Fixture Design

- **`complete-valid.cdx.json`** — 2 components (primary app + lib), all 14 CDX-scorable fields present (Component Comment is not supported by CycloneDX)
- **`missing-*.cdx.json`** — 2 components with the target field removed from both
- **`orphan-component.cdx.json`** — 3 components (primary app + lib + orphan-lib), 1 orphan

## File Inventory

| File | Field Tested | Components | Expected State |
|------|-------------|------------|----------------|
| `complete-valid.cdx.json` | All present | 2 (primary app, lib) | All 14 fields present |
| `missing-component-name.cdx.json` | `comp_name` | 2 (primary name empty, lib name present) | 1 absent |
| `missing-component-version.cdx.json` | `comp_version` | 2 (both versions removed) | 2 absent |
| `missing-description.cdx.json` | `comp_description` | 2 (both descriptions removed) | 2 absent |
| `missing-component-supplier.cdx.json` | `comp_supplier` | 2 (both suppliers removed) | 2 absent |
| `missing-component-license.cdx.json` | `comp_license` | 2 (both licenses removed) | 2 absent |
| `missing-component-hash.cdx.json` | `comp_hash` | 2 (both hashes removed) | 2 absent |
| `missing-component-uniq-id.cdx.json` | `comp_uniq_id` | 2 (both PURLs removed) | 2 absent |
| `missing-known-unknown.cdx.json` | `comp_known_unknown` | 2 (compositions removed) | 2 absent |
| `missing-component-executable-prop.cdx.json` | `comp_executable_prop` | 2 (both `bsi:component:executable` removed) | 2 absent |
| `missing-component-archive-prop.cdx.json` | `comp_archive_prop` | 2 (both `bsi:component:archive` removed) | 2 absent |
| `missing-component-structured-prop.cdx.json` | `comp_structured_prop` | 2 (both `bsi:component:structured` removed) | 2 absent |
| `missing-sbom-author.cdx.json` | `sbom_author` | 2 | Document-level absent |
| `missing-sbom-timestamp.cdx.json` | `sbom_timestamp` | 2 | Document-level absent |
| `orphan-component.cdx.json` | `comp_dependencies` | 3 (primary app, lib, orphan-lib) | 1 orphan |

## Component Structure (complete-valid)

| Component | `name` | `version` | `description` | `supplier` | `license` | `hashes` | `purl` | `filename` |
|-----------|--------|-----------|---------------|------------|-----------|----------|--------|------------|
| my-application (primary) | ✓ | 1.0.0 | ✓ | Example Inc | MIT | SHA-256 | pkg:maven/com.example/app@1.0.0 | app.jar |
| my-library | ✓ | 2.0.0 | ✓ | Open Source Org | Apache-2.0 | SHA-256 | pkg:maven/com.example/lib@2.0.0 | lib.jar |

## CDX Property Notes

Properties are declared via `properties` array with BSI custom property names:

```json
"properties": [
  { "name": "bsi:component:filename", "value": "app.jar" },
  { "name": "bsi:component:executable", "value": "true" },
  { "name": "bsi:component:archive", "value": "false" },
  { "name": "bsi:component:structured", "value": "true" }
]
```

- `value` must be `"true"` or `"false"` (strings). `"True"` or `"False"` also accepted (case-insensitive).
- Missing properties array → "not declared" (absent)
- Properties on a component with filename → evaluated (not exempt)

## Known-Unknown (compositions)

CDX uses `compositions` array for completeness:

```json
"compositions": [
  {
    "assembly": [{"ref": "primary"}, {"ref": "dep"}],
    "completeness": "complete"
  }
]
```

- `completeness: "complete"` → known_unknown present
- Missing `compositions` → known_unknown absent
