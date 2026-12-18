# SEBI CSCRF Test Data

This directory contains curated SBOM fixtures for testing the SEBI CSCRF (Cyber Security and Cyber Resilience Framework) profile.

## Directory Structure

```
sebi/
├── cdx/          # CycloneDX 1.5+ fixtures
├── spdx/         # SPDX 2.3 fixtures
├── spdx3/        # SPDX 3.0 JSON-LD fixtures
└── README.md
```

## Fixture Categories

### Complete / Golden Reference

| File | Format | Description |
|------|--------|-------------|
| `cdx/complete-valid.cdx.json` | CDX 1.5 | All 5 scored fields present |
| `spdx/complete-valid.spdx23.json` | SPDX 2.3 | All 5 scored fields present |
| `spdx3/complete-valid.spdx30.json` | SPDX 3.0 | All 5 scored fields present |

### Missing Field Fixtures

Each tests a single scored field being absent:

| File | Format | Missing Field | Expected Score Impact |
|------|--------|---------------|----------------------|
| `missing-component-license.*` | CDX/SPDX/SPDX3 | License | comp_license → 0.0 |
| `missing-component-supplier.*` | CDX/SPDX/SPDX3 | Supplier | comp_supplier → 0.0 |
| `missing-component-hash.*` | CDX/SPDX/SPDX3 | Hash | comp_hash → 0.0 |

### Dependency / Graph Fixtures

| File | Format | Scenario | Expected Description |
|------|--------|----------|---------------------|
| `orphan-component.*` | CDX/SPDX/SPDX3 | 3 components, 1 unreachable from primary | "Dependency graph incomplete: 1 orphan component(s) found" |

### Supplier Edge Cases

| File | Format | Scenario | Expected Result |
|------|--------|----------|-----------------|
| `invalid-supplier-noassertion.spdx23.json` | SPDX 2.3 | Supplier = "NOASSERTION" | Rejected as placeholder |
| `invalid-supplier-originator-only.spdx23.json` | SPDX 2.3 | Only originator, no supplier | Missing (no fallback) |
| `invalid-supplier-originator-only.spdx30.json` | SPDX 3.0 | Only originatedBy, no suppliedBy | Rejected as parser copy |

### Known Unknown (Completeness)

| File | Format | Completeness Declaration | Expected Result |
|------|--------|------------------------|-----------------|
| `complete-valid.cdx.json` | CDX | `compositions[].aggregate: "complete"` | comp_known_unknown → 10.0 |
| `complete-valid.spdx30.json` | SPDX 3.0 | `Relationship.completeness: "complete"` | comp_known_unknown → 10.0 |
| `complete-valid.spdx23.json` | SPDX 2.3 | No native field | comp_known_unknown → N/A (ignored) |

## Design Principles

1. **Minimal components**: Each fixture has 1–3 components to keep tests focused.
2. **Single field variation**: Missing-field fixtures only remove the target field; everything else stays valid.
3. **Format parity**: The same logical scenario exists across CDX, SPDX 2.3, and SPDX 3.0 where possible.
4. **No external dependencies**: Fixtures are self-contained and deterministic.

## Validation

All fixtures should parse successfully and produce expected scores:

```bash
# Complete / valid cases (should score 10.0 for scored fields)
sbomqs score --profile sebi-cscrf testdata/sebi/cdx/complete-valid.cdx.json
sbomqs score --profile sebi-cscrf testdata/sebi/spdx/complete-valid.spdx23.json
sbomqs score --profile sebi-cscrf testdata/sebi/spdx3/complete-valid.spdx30.json

# Missing field cases
sbomqs score --profile sebi-cscrf testdata/sebi/cdx/missing-component-license.cdx.json
sbomqs score --profile sebi-cscrf testdata/sebi/cdx/orphan-component.cdx.json
```
