# Generic Test Fixtures (Non-Profile-Specific)

**⚠️ DO NOT MODIFY THESE FIXTURES WITHOUT UPDATING CORRESPONDING TESTS ⚠️**

These fixtures are consumed by:
- `pkg/list/list_integration_test.go` → `TestListIntegrationForSPDX3_Generic`, `TestListIntegrationForSPDX23_Generic`, `TestListIntegrationForCDX_Generic`
- Various scorer unit tests across profiles

## File Inventory by Format

### SPDX 3.0 (`spdx3-*`)

| File | Purpose | Components |
|------|---------|------------|
| `spdx3-perfect-score.json` | All generic features present | 2 |
| `spdx3-no-version.json` | `comp_version` absent | 2 |
| `spdx3-no-supplier.json` | `comp_supplier` absent | 2 |
| `spdx3-no-checksum.json` | `comp_checksums` absent | 2 |
| `spdx3-no-unique-id.json` | `comp_purl` absent | 2 |
| `spdx3-minimal.json` | Minimal valid SBOM | 1 |
| `spdx3-no-authors.json` | `sbom_author` absent | 1 |
| `spdx3-no-timestamp.json` | `sbom_timestamp` absent | 1 |
| `spdx3-no-dependencies.json` | `comp_dependencies` absent | 2 |
| `spdx3-no-copyright.json` | `comp_copyright` absent | 2 |
| `spdx3-no-cpe.json` | `comp_cpe` absent | 2 |
| `spdx3-no-downloadlocation.json` | `comp_download_url` absent | 2 |
| `spdx3-no-original-license.json` | `comp_original_license` absent | 2 |
| `spdx3-no-tool.json` | `sbom_tool` absent | 1 |
| `spdx3-no-type.json` | `comp_type` absent | 2 |
| `spdx3-complete-ntia.json` | NTIA minimum elements | 2 |

### SPDX 2.3 (`spdx-*`)

| File | Purpose | Components |
|------|---------|------------|
| `spdx-perfect-score.json` | All generic features present | 2 |
| `spdx-no-version.json` | `comp_version` absent | 2 |
| `spdx-no-checksum.json` | `comp_checksums` absent | 2 |
| `spdx-no-dependencies.json` | `comp_dependencies` absent | 2 |
| `spdx-no-timestamp.json` | `sbom_timestamp` absent | 1 |
| `spdx-no-authors.json` | `sbom_author` absent | 1 |
| `spdx-minimal.json` | Minimal valid SBOM | 1 |

### CycloneDX (`cdx-*`)

| File | Purpose | Components |
|------|---------|------------|
| `cdx-perfect-score.json` | All generic features present | 2 |
| `cdx-no-version.json` | `comp_version` absent | 2 |
| `cdx-no-checksums.json` | `comp_checksums` absent | 2 |
| `cdx-no-dependencies.json` | `comp_dependencies` absent | 2 |
| `cdx-no-timestamp.json` | `sbom_timestamp` absent | 1 |
| `cdx-no-authors.json` | `sbom_author` absent | 1 |
| `cdx-minimal.json` | Minimal valid SBOM | 1 |

## Modification Guidelines

1. **Check test expectations first** — Each fixture has hard-coded expected counts in list_integration_test.go
2. **Preserve component counts** — Tests assert `ExpectedTotalComponents` equals actual count
3. **Preserve feature states** — Tests assert present/absent counts per feature
4. **Document changes** — If you must change a fixture, update the corresponding test case
