# SEBI CSCRF SBOM: Field Reference

**Standard:** Securities and Exchange Board of India (SEBI) — Cyber Security and Cyber Resilience Framework (CSCRF) for Stock Exchanges, Clearing Corporations, and Depositories (2024)
**Issuer:** Securities and Exchange Board of India (SEBI), India

This document maps the SBOM requirements in SEBI CSCRF §4 to SPDX and CycloneDX fields, and documents how `sbomqs` evaluates each requirement.

> **Note:** SEBI CSCRF provides minimal detail on SBOM fields (the requirements are listed as a one-page checklist in §4). The interpretations, accepted values, and format mappings in this document are `sbomqs`'s engineering judgement, not official SEBI guidance.

---

## Background

The SEBI CSCRF mandates that regulated entities (stock exchanges, clearing corporations, and depositories) maintain Software Bill of Materials (SBOMs) for their critical technology infrastructure.

### Scope of This Reference

SEBI CSCRF §4 lists nine SBOM requirements. `sbomqs` evaluates **five fields that can be directly represented** in SPDX and CycloneDX SBOM formats. The remaining **four fields are included in the profile but ignored in scoring** because the SBOM formats do not provide standard data fields for them.

| # | SEBI Requirement | Score Impact | Rationale |
|---|------------------|--------------|-----------|
| §4.a | License information | ✅ Scored | Native SPDX/CycloneDX field |
| §4.b | Name of the supplier | ✅ Scored | Native SPDX/CycloneDX field |
| §4.c | All primary components with transitive dependencies and relationships | ✅ Scored | Native SPDX/CycloneDX field |
| §4.e | Cryptographic hash of the components | ✅ Scored | Native SPDX/CycloneDX field |
| §4.g | Known unknown (incomplete dependency graph) | ✅ Scored | SPDX/CycloneDX completeness fields |
| §4.d | Encryption used | ⚪ Ignored | No standard SBOM data field |
| §4.f | Frequency of updates | ⚪ Ignored | Process metadata, not SBOM content |
| §4.h | Access control | ⚪ Ignored | Governance metadata, not SBOM content |
| §4.i | Methods for accommodating occasional incidental errors | ⚪ Ignored | Process/policy attribute, not SBOM data |

The four ignored fields appear in the `sbomqs` report for awareness but do not affect the score. Organizations must address them through operational procedures outside the scope of automated SBOM tooling.

---

## SBOM Formats

SEBI CSCRF does not mandate a specific SBOM format. `sbomqs` evaluates SBOMs in the following formats:

- **CycloneDX**, version **1.4 or higher**
- **SPDX** (System Package Data Exchange), version **2.3 or higher**
- **SPDX** version **3.0.1 or higher**

Both JSON and XML serializations are accepted.

---

## Required Fields

### 1. License Information

**SEBI Requirement (§4.a):**
> "License information"

**sbomqs Interpretation:**
The component must declare its license. sbomqs checks `licenseConcluded` first, then `licenseDeclared` (SPDX), or `licenses[]` (CycloneDX). Empty, ambiguous, or invalid values are rejected.

**Accepted Values:**

- Valid SPDX license identifier (e.g., `MIT`, `Apache-2.0`, `GPL-3.0-only`)
- SPDX license expression (e.g., `MIT OR Apache-2.0`)
- Proprietary or custom license name with clear identification

**SBOM Mappings:**

- SPDX v2.3+:
  - `packages[].licenseConcluded`
  - `packages[].licenseDeclared`
- SPDX v3.0.1+:
  - `Relationship` with `relationshipType: hasConcludedLicense` → `simplelicensing_LicenseExpression` (primary)
  - `Relationship` with `relationshipType: hasDeclaredLicense` → `simplelicensing_LicenseExpression` (fallback)
- CycloneDX v1.4+:
  - `components[].licenses[]` with `license.id` or `license.name`
  - `components[].licenses[].expression`
- CycloneDX v1.6+:
  - `components[].licenses[].license.acknowledgement`: `"concluded"` (primary) or `"declared"` (fallback)

---

### 2. Name of the Supplier

**SEBI Requirement (§4.b):**
> "Name of the supplier"

**sbomqs Interpretation:**
SEBI requires an identifiable supplier entity. sbomqs checks the `supplier` field only and does **not** fall back to `originator` or `manufacturer`. The supplier must have a **name** or a valid **email**; URLs alone are not sufficient.

> **Note:** In SPDX, `supplier` and `originator` are distinct. Supplier = entity that distributes the component. Originator = entity that originally authored it. SEBI asks for the supplier.

**Accepted Values:**

- Organization name (e.g., `Apache Software Foundation`)
- Person name (for individual-maintained projects)
- Valid email address (as a machine-readable identifier)

> Placeholder values (e.g., `Unknown`, `N/A`) are **not** accepted.

**SBOM Mappings:**

- SPDX v2.3+:
  - `packages[].supplier` — `Person:` or `Organization:` with a name or email
- SPDX v3.0.1+:
  - `software_Package.suppliedBy` → `Organization.name` / `Organization.externalIdentifiers` (email) or `Person.name` / `Person.externalIdentifiers` (email)
- CycloneDX v1.4+:
  - `components[].supplier.name`
  - `components[].supplier.contact.email`

---

### 3. All Primary Components with Transitive Dependencies and Relationships

**SEBI Requirement (§4.c):**
> "All primary (top level) components with all their transitive dependencies (including third-party dependencies whether in-house or open-source components) and relationships"

**sbomqs Interpretation:**
This evaluates the **structural integrity** of the dependency graph: whether dependencies are declared, all references resolve to actual components, and the graph is reachable from the primary component.

> **Important limitation:** sbomqs cannot verify if the producer discovered every real-world transitive dependency. That depends on the scanner/generator used to create the SBOM. A producer could declare 5 dependencies when the software actually has 50, and sbomqs would still score this field highly if those 5 form a consistent graph. Structural integrity is necessary but not sufficient for true exhaustive discovery.

**Accepted Values:**

- Explicit relationship types: `DEPENDS_ON`, `CONTAINS`, `DESCRIBES`
- All referenced dependencies exist as components in the SBOM (no dangling refs)
- No orphaned components (all components reachable from the primary)

**SBOM Mappings:**

- SPDX v2.3+:
  - `relationships[]` with `relationshipType: DEPENDS_ON`, `CONTAINS`, `DESCRIBES`
- SPDX v3.0.1+:
  - `Relationship` with `relationshipType: dependsOn`, `contains`, `describes`
- CycloneDX v1.4+:
  - `dependencies[]` graph with `ref` and `dependsOn[]`

---

### 4. Known Unknown (Incomplete Dependency Graph)

**SEBI Requirement (§4.g):**
> "Known unknown (where a SBOM does not include a full dependency graph)"

**sbomqs Interpretation:**
SEBI requires the producer to explicitly declare when the dependency graph is incomplete. This is about **honesty**, not structural correctness. The producer must acknowledge gaps rather than silently presenting a partial graph as exhaustive.

> **Important limitation:** SPDX 2.3 does not provide a standard data field for completeness declarations. Producers using SPDX 2.3 have no way to say "complete," "incomplete," or "unknown." Therefore, the SEBI profile in `sbomqs` marks `comp_known_unknown` as **ignored for SPDX 2.3** — it cannot be evaluated from the SBOM contents. Organizations using SPDX 2.3 should upgrade to SPDX 3.0 or CycloneDX if they need to satisfy this SEBI requirement.

**Accepted Values:**

- **Complete** — producer asserts all dependencies are enumerated
- **Incomplete** — producer explicitly acknowledges partial graph
- **Unknown / No assertion** — producer makes no assertion (acceptable but scores lower)

> Absence of any completeness declaration is treated as a gap for formats that support it.

**SBOM Mappings:**

- SPDX v3.0.1+:
  - `Relationship.completeness`: `"complete"`, `"incomplete"`, or `"noAssertion"`
- CycloneDX v1.4+:
  - `compositions[].aggregate`: `"complete"`, `"incomplete"`, or `"unknown"`
- SPDX v2.3+:
  - **No native field.** `sbomqs` evaluates this field as `Ignore: true` for SPDX 2.3 because the format does not provide a standard way to declare completeness.

---

### 5. Cryptographic Hash of the Components

**SEBI Requirement (§4.e):**
> "Cryptographic hash of the components"

**sbomqs Interpretation:**
The component must include a cryptographic hash for integrity verification. SEBI does not specify a hash algorithm; sbomqs accepts SHA-256 and stronger, and flags MD5/SHA-1 as weak.

**Accepted Values:**

- Strong algorithms: `SHA-256`, `SHA-384`, `SHA-512`, `SHA3-256`, `SHA3-384`, `SHA3-512`
- Weak algorithms (accepted but flagged): `MD5`, `SHA-1`

**SBOM Mappings:**

- SPDX v2.3+:
  - `packages[].checksums[]` with `algorithm` and `checksumValue`
- SPDX v3.0.1+:
  - `software_File.verifiedUsing[]` with `Hash` elements
- CycloneDX v1.4+:
  - `components[].hashes[]` with `alg` and `content`

---

## Summary Table

| # | Field | Level | SEBI Section | SPDX v2.3 Mapping | SPDX v3.0 Mapping | CycloneDX Mapping |
|---|-------|-------|--------------|-------------------|-------------------|-------------------|
| 1 | License information | Component | §4.a | `packages[].licenseConcluded` (primary) <br> `packages[].licenseDeclared` (fallback) | `Relationship` + `hasConcludedLicense` (primary) <br> `Relationship` + `hasDeclaredLicense` (fallback) | `components[].licenses[].id` / `.name` / `.expression` <br> v1.6+: `licenses[].license.acknowledgement` (`concluded` / `declared`) |
| 2 | Name of the supplier | Component | §4.b | `packages[].supplier` (name or email) | `software_Package.suppliedBy` → `Organization` / `Person` (name or email) | `components[].supplier.name` or `components[].supplier.contact.email` |
| 3 | All primary components with transitive deps | Document + Component | §4.c | `relationships[]` (`DEPENDS_ON`, `CONTAINS`, `DESCRIBES`) | `Relationship` (`dependsOn`, `contains`, `describes`) | `dependencies[]` (graph) |
| 4 | Known unknown (completeness) | Document + Component | §4.g | **Ignored** — no native field | `Relationship.completeness` (`complete` / `incomplete` / `noAssertion`) | `compositions[].aggregate` (`complete` / `incomplete` / `unknown`) |
| 5 | Cryptographic hash | Component | §4.e | `packages[].checksums[]` | `software_File.verifiedUsing[]` / `software_Package.verifiedUsing[]` | `components[].hashes[]` |

## Fields Not Supported by SBOM Formats

| SEBI Requirement | Why Ignored |
|------------------|-------------|
| Encryption used (§4.d) | No standard SBOM data field. Encryption status is typically determined at deployment/runtime. |
| Frequency of updates (§4.f) | Process metadata. Describes how often the SBOM is refreshed, not data within the SBOM. |
| Access control (§4.h) | Governance metadata. Describes who can access the SBOM, not what it contains. |
| Methods for accommodating occasional incidental errors (§4.i) | Process/policy attribute. Describes organizational error-handling practices. |

Organizations seeking full SEBI CSCRF compliance must address these four requirements through **operational procedures and governance frameworks** outside the scope of automated SBOM tooling.

---

## Scoring Model

The SEBI CSCRF profile in `sbomqs` uses a simple proportional scoring model:

- Each of the five scored fields is weighted equally.
- For component-level fields, the score is proportional to the fraction of components that satisfy the field.
- The four ignored fields appear in the report but do not contribute to the score.

### Score Interpretation

| Score | Grade | Interpretation |
|-------|-------|----------------|
| 10.0 | A | All five scored fields fully satisfied |
| 7.5–9.9 | B | Most fields satisfied, minor gaps |
| 5.0–7.4 | C | Significant gaps in one or more fields |
| 2.5–4.9 | D | Major gaps, limited SBOM utility |
| 0.0–2.4 | F | Critical gaps, insufficient for SEBI compliance |

---

## Comparison with Other Profiles

| Aspect | SEBI CSCRF | BSI TR-03183-2 v2.1 | NTIA Minimum Elements |
|--------|------------|---------------------|----------------------|
| Origin | India (SEBI) | Germany (BSI) | USA (NTIA / CISA) |
| Focus | Financial sector cyber resilience | General software supply chain | Minimum baseline for all software |
| Required fields | 5 (implementation-focused) | 20 (detailed) | 7 |
| License focus | Basic license information | Three-tier license model | Basic supplier info |
| Dependency depth | Transitive (explicitly required) | Transitive (explicitly required) | Direct (minimum) |
| Hash requirement | Yes | SHA-512 | Optional |
| Format versions | SPDX ≥ 2.3, CDX ≥ 1.4 | SPDX ≥ 3.0.1, CDX ≥ 1.6 | SPDX ≥ 2.2, CDX ≥ 1.2 |

---

## References

- [SEBI CSCRF Framework (2024): *Cyber Security and Cyber Resilience Framework* for Stock Exchanges, Clearing Corporations, and Depositories](../../specs/SEBI-CSCRF-India-2024.pdf) — Official SEBI circular
- SPDX Specification: https://spdx.dev/specifications/
- CycloneDX Specification: https://cyclonedx.org/specification/
