# SEBI CSCRF SBOM: Field Reference

**Standard:** Securities and Exchange Board of India (SEBI) — Cyber Security and Cyber Resilience Framework (CSCRF) for Stock Exchanges, Clearing Corporations, and Depositories (2024)
**Issuer:** Securities and Exchange Board of India (SEBI), India

This document covers the SBOM data fields defined in SEBI CSCRF: their official definitions, the reasoning behind each requirement, what values are accepted, and how they map to SPDX and CycloneDX SBOM formats.

---

## Background

The SEBI CSCRF mandates that regulated entities (stock exchanges, clearing corporations, and depositories) maintain Software Bill of Materials (SBOMs) for their critical technology infrastructure. The framework recognizes SBOMs as essential for cyber resilience — enabling rapid vulnerability assessment, incident response, and supply chain transparency.

### Scope of This Reference

SEBI CSCRF lists nine SBOM requirements in §4. For implementation purposes, `sbomqs` focuses on the **four fields that can be directly represented** in SPDX and CycloneDX SBOM formats:

| SEBI Requirement | Implementation Status | Rationale |
|------------------|----------------------|-----------|
| License information | ✅ Implemented | Native SPDX/CycloneDX field |
| Name of the supplier | ✅ Implemented | Native SPDX/CycloneDX field |
| All primary components with transitive dependencies and relationships | ✅ Implemented | Native SPDX/CycloneDX field |
| Cryptographic hash of the components | ✅ Implemented | Native SPDX/CycloneDX field |
| Encryption used | ❌ Out of scope | Not a standard SBOM data field |
| Frequency of updates | ❌ Out of scope | Process/operational metadata, not SBOM content |
| Known unknown (incomplete dependency graph) | ❌ Out of scope | Process indicator, not a component-level field |
| Access control | ❌ Out of scope | Governance metadata, not SBOM content |
| Methods for accommodating occasional incidental errors | ❌ Out of scope | Process/policy attribute, not SBOM content |

The five out-of-scope fields represent **operational and governance practices** surrounding SBOM maintenance rather than data fields contained within the SBOM document itself. They are important for organizational compliance but cannot be verified from the SBOM file contents.

---

## SBOM Formats

SEBI CSCRF does not mandate a specific SBOM format. `sbomqs` evaluates SBOMs in the following formats:

- **CycloneDX**, version **1.4 or higher**
- **SPDX** (System Package Data Exchange), version **2.3 or higher**
- **SPDX** version **3.0.1 or higher**

Both JSON and XML serializations are accepted.

---

## Required Fields

SEBI CSCRF §4 mandates that SBOMs must include (but are not limited to) the following fields. All four implementable fields are treated as **required** in the `sbomqs` SEBI CSCRF profile.

---

### 1. License Information

**Official Definition (SEBI CSCRF §4.a):**
> "License information"

**Motive:**
License data is critical for compliance, risk assessment, and legal due diligence. Organizations must understand the licensing terms of every component in their supply chain to ensure compliance with open-source obligations, detect conflicting licenses, and assess commercial viability. Unlicensed components or incompatible license combinations can expose organizations to legal and operational risks.

**Accepted Values:**

- Valid SPDX license identifier (e.g., `MIT`, `Apache-2.0`, `GPL-3.0-only`)
- SPDX license expression (e.g., `MIT OR Apache-2.0`, `LGPL-2.1+ AND BSD-3-Clause`)
- Proprietary or custom license name with clear identification

> Empty, ambiguous, or invalid license strings are **not** accepted.

**SBOM Mappings:**

- SPDX v2.3+:
  - `packages[].licenseConcluded` (primary)
  - `packages[].licenseDeclared` (secondary)
  - `packages[].licenseInfoFromFiles[]` (file-level)

- SPDX v3.0.1+:
  - `Relationship` with `relationshipType: hasConcludedLicense` → `simplelicensing_LicenseExpression.licenseExpression`
  - `Relationship` with `relationshipType: hasDeclaredLicense` → `simplelicensing_LicenseExpression.licenseExpression`

- CycloneDX v1.4+:
  - `components[].licenses[]` with `license.id` (SPDX-listed) or `license.name` (custom)
  - `components[].licenses[].expression` (SPDX expression)

---

### 2. Name of the Supplier

**Official Definition (SEBI CSCRF §4.b):**
> "Name of the supplier"

**Motive:**
Knowing the supplier (entity that produced or distributes the component) is essential for supply chain risk management, vulnerability notification, and incident response. When a component has a known vulnerability, the supplier name enables rapid lookup of security advisories and patches. It also helps identify concentration risks — situations where many components come from a single supplier.

**Accepted Values:**

- Organization name (e.g., `Apache Software Foundation`, `Microsoft Corporation`)
- Person name (for individual-maintained open-source projects)
- Valid email address or URL (if name alone is not available)

> Anonymous, vague, or placeholder values (e.g., `Unknown`, `N/A`) are **not** accepted.

**SBOM Mappings:**

- SPDX v2.3+:
  - `packages[].supplier` (preferred)
  - `packages[].originator` (fallback)

- SPDX v3.0.1+:
  - `software_Package.originatedBy` → `Organization` or `Person` with `name` and `externalIdentifiers`

- CycloneDX v1.4+:
  - `components[].supplier` (preferred)
  - `components[].manufacturer` (fallback)

---

### 3. All Primary Components with Transitive Dependencies and Relationships

**Official Definition (SEBI CSCRF §4.c):**
> "All primary (top level) components with all their transitive dependencies (including third-party dependencies whether in-house or open-source components) and relationships"

**Motive:**
This is the core purpose of an SBOM: to provide a complete, accurate inventory of all software components and how they relate to each other. Primary (top-level) components are the direct dependencies declared by the application. Transitive dependencies are the dependencies of those dependencies, recursively expanded. Without the full dependency graph — including third-party, in-house, and open-source components — vulnerability scanners cannot perform complete reachability analysis, and incident responders cannot determine blast radius.

**Accepted Values:**

- Complete dependency graph with explicit relationship types:
  - `dependsOn` / `DEPENDS_ON` — direct dependency
  - `contains` / `CONTAINS` — parent contains child
  - `describes` / `DESCRIBES` — SBOM describes this component

- All transitive dependencies resolved and linked
- No orphaned components (all components reachable from the primary component or explicitly marked as independent)

> Missing dependencies, incomplete graphs, or broken relationship chains are **not** accepted.

**SBOM Mappings:**

- SPDX v2.3+:
  - `relationships[]` with `relationshipType: DEPENDS_ON`, `CONTAINS`, `DESCRIBES`
  - `packages[]` with `SPDXID` referenced in relationships

- SPDX v3.0.1+:
  - `Relationship` with `relationshipType: dependsOn`, `contains`, `describes`
  - `completeness` field indicating whether dependency enumeration is `complete` or `incomplete`

- CycloneDX v1.4+:
  - `dependencies[]` graph with `ref` and `dependsOn[]`
  - `compositions[]` with `aggregate` indicating completeness (`complete`, `incomplete`, `unknown`)

> **Note on completeness:** SEBI CSCRF §4.c specifically calls for "all" transitive dependencies. The SEBI profile in `sbomqs` therefore evaluates structural completeness — an incomplete graph is flagged even if the partial graph itself is well-formed.

---

### 4. Cryptographic Hash of the Components

**Official Definition (SEBI CSCRF §4.e):**
> "Cryptographic hash of the components"

**Motive:**
Cryptographic hashes (checksums) provide integrity verification — they allow consumers to confirm that the software artifact they received matches the artifact described in the SBOM. This is essential for detecting tampering, supply chain attacks, and accidental corruption. Without hashes, an SBOM is merely a catalog; with hashes, it becomes a verifiable attestation of software identity.

**Accepted Values:**

- Strong hash algorithms (preferred):
  - `SHA-256`
  - `SHA-384`
  - `SHA-512`
  - `SHA3-256`, `SHA3-384`, `SHA3-512`
- Weak hash algorithms (accepted but flagged):
  - `MD5` (deprecated, collision-vulnerable)
  - `SHA-1` (deprecated, collision-vulnerable)

> Hashes must be hex-encoded and match the length expected for the algorithm.

**SBOM Mappings:**

- SPDX v2.3+:
  - `packages[].checksums[]` with `algorithm` and `checksumValue`
  - `files[].checksums[]` (for file-level hashes)

- SPDX v3.0.1+:
  - `software_File.verifiedUsing[]` with `Hash` elements (`algorithm`, `hashValue`)
  - `software_Package.verifiedUsing[]` (for package-level hashes)

- CycloneDX v1.4+:
  - `components[].hashes[]` with `alg` and `content`

> **Note:** SEBI CSCRF does not specify a hash algorithm. `sbomqs` accepts all algorithms listed above but applies stricter scoring to SHA-256+ and flags MD5/SHA-1 as weak.

---

## Summary Table

| # | Field | Level | Category | SEBI Section | SPDX Mapping | CycloneDX Mapping |
|---|-------|-------|----------|--------------|--------------|-------------------|
| 1 | License information | Component | Required | §4.a | `packages[].licenseConcluded` / `hasConcludedLicense` | `components[].licenses[].id` / `.expression` |
| 2 | Name of the supplier | Component | Required | §4.b | `packages[].supplier` / `originatedBy` | `components[].supplier` |
| 3 | All primary components with transitive dependencies and relationships | Document + Component | Required | §4.c | `relationships[]` (`DEPENDS_ON`, `CONTAINS`) | `dependencies[]` + `compositions[]` |
| 4 | Cryptographic hash of the components | Component | Required | §4.e | `packages[].checksums[]` / `verifiedUsing[]` | `components[].hashes[]` |

## Fields Out of Scope

The following SEBI CSCRF §4 requirements are **not evaluated** by `sbomqs` because they describe operational practices, governance policies, or metadata that falls outside the standard SBOM data model:

| SEBI Requirement | Why Out of Scope |
|------------------|-----------------|
| Encryption used (§4.d) | Not a standard SBOM data field. Encryption status is typically determined at deployment/runtime, not at build time. |
| Frequency of updates (§4.f) | Process/operational metadata. Describes how often the SBOM is refreshed, not data within the SBOM itself. |
| Known unknown (§4.g) | Process indicator. Describes whether the dependency graph is known to be incomplete — this is a statement of confidence, not a component-level field. |
| Access control (§4.h) | Governance metadata. Describes who can access the SBOM, not what the SBOM contains. |
| Methods for accommodating occasional incidental errors (§4.i) | Process/policy attribute. Describes organizational error-handling practices, not SBOM data. |

Organizations seeking full SEBI CSCRF compliance must address these five requirements through **operational procedures, governance frameworks, and organizational policies** outside the scope of automated SBOM tooling.

---

## Scoring Model

The SEBI CSCRF profile in `sbomqs` uses a simple proportional scoring model:

- Each of the four implementable fields is weighted equally
- For component-level fields, the score is proportional to the fraction of components that satisfy the field
- For dependency completeness, the score reflects both structural completeness (graph reachability) and explicit completeness declarations (where available)

### Score Interpretation

| Score | Grade | Interpretation |
|-------|-------|----------------|
| 10.0 | A | All four fields fully satisfied |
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
| Required fields | 4 (implementation-focused) | 20 (detailed) | 7 |
| License focus | Basic license information | Three-tier license model | Basic supplier info |
| Dependency depth | Transitive (explicitly required) | Transitive (explicitly required) | Direct (minimum) |
| Hash requirement | Yes | SHA-512 | Optional |
| Format versions | SPDX ≥ 2.3, CDX ≥ 1.4 | SPDX ≥ 3.0.1, CDX ≥ 1.6 | SPDX ≥ 2.2, CDX ≥ 1.2 |

---

## References

- SEBI CSCRF Framework (2024): *Cyber Security and Cyber Resilience Framework* for Stock Exchanges, Clearing Corporations, and Depositories
- SPDX Specification: https://spdx.dev/specifications/
- CycloneDX Specification: https://cyclonedx.org/specification/

🤖 Generated with [Claude Code](https://claude.com/claude-code)
