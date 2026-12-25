# CERT-In Technical Guidelines: SBOM Field Reference

**Standard:** Indian Computer Emergency Response Team (CERT-In) — Technical Guidelines on SBOM, Version 2.0 (09.07.2025)
**Issuer:** Ministry of Electronics and Information Technology (MeitY), Government of India

This document maps the SBOM requirements in CERT-In Technical Guidelines v2.0 to SPDX and CycloneDX fields, and documents how `sbomqs` evaluates each requirement.

> **Note:** CERT-In provides a comprehensive checklist of minimum elements (Table 5) and data fields (Section 4.2). The interpretations, accepted values, and format mappings in this document are `sbomqs`'s engineering judgement, not official CERT-In guidance.

---

## Background

The CERT-In Technical Guidelines mandate that government departments, public sector organizations, essential services, and software export/services organizations maintain Software Bill of Materials (SBOMs) for transparency, vulnerability management, and supply chain security.

### Scope of This Reference

CERT-In defines **21 data fields** (Table 5, Section 4.2) plus **6 practices and processes** areas. `sbomqs` evaluates **15 fields that can be directly represented** in SPDX and CycloneDX SBOM formats. The remaining **12 fields and process areas are included in the profile but ignored in scoring** because they either lack standard SBOM data fields, require external API lookups, or describe operational procedures rather than SBOM content.

| # | CERT-In Requirement | Score Impact | Rationale |
|---|---------------------|--------------|-----------|
| 1 | Component Name | ✅ Scored | Native SPDX/CycloneDX field |
| 2 | Component Version | ✅ Scored | Native SPDX/CycloneDX field |
| 3 | Component Description | ✅ Scored | Native SPDX/CycloneDX field (requires new `sbomqs` extractor) |
| 4 | Component Supplier | ✅ Scored | Native SPDX/CycloneDX field |
| 5 | Component License | ✅ Scored | Native SPDX/CycloneDX field |
| 6 | Component Dependencies | ✅ Scored | Native SPDX/CycloneDX field |
| 7 | Known Unknowns (completeness) | ✅ Scored | SPDX/CycloneDX completeness fields |
| 8 | Checksums or Hashes | ✅ Scored | Native SPDX/CycloneDX field |
| 9 | Author of SBOM Data | ✅ Scored | Document-level: Tool, Person, or Organization |
| 10 | Timestamp | ✅ Scored | Document-level native field |
| 11 | Executable Property | ✅ Scored | Native SPDX/CycloneDX field (via distribution artifact) |
| 12 | Archive Property | ✅ Scored | Native SPDX/CycloneDX field (via distribution artifact) |
| 13 | Structured Property | ✅ Scored | Native SPDX/CycloneDX field (via distribution artifact) |
| 14 | Unique Identifier | ✅ Scored | Native SPDX/CycloneDX field (PURL, CPE, SWID) |
| 15 | Component Comment | ✅ Scored | SPDX per-package `comment`; CycloneDX has no standard per-component comment field |
| 6 | Component Origin | ⚪ Ignored | No unambiguous standard mapping; to be researched |
| 8 | Vulnerabilities | ⚪ Ignored | Requires external CVE/VEX lookup; separate document type |
| 9 | Patch Status | ⚪ Ignored | Runtime/process metadata, not SBOM content |
| 10 | Release Date | ⚪ Ignored | No standard SBOM data field for component-level release dates |
| 11 | End-of-Life (EOL) Date | ⚪ Ignored | No standard SBOM data field for lifecycle dates |
| 12 | Criticality | ⚪ Ignored | Organizational classification, not machine-readable SBOM data |
| 13 | Usage Restrictions | ⚪ Ignored | Governance metadata, not standard SBOM content |
| — | Frequency (process) | ⚪ Ignored | Process metadata: how often the SBOM is refreshed |
| — | Depth (process) | ⚪ Ignored | Process metadata: granularity of dependency enumeration |
| — | Distribution and Delivery (process) | ⚪ Ignored | Operational procedure, not SBOM data |
| — | Access Control (process) | ⚪ Ignored | Governance metadata, not SBOM content |
| — | Accommodation of Mistakes (process) | ⚪ Ignored | Process/policy attribute, not SBOM data |

The ignored fields appear in the `sbomqs` report for awareness but do not affect the score. Organizations must address them through operational procedures, external vulnerability databases, and governance frameworks outside the scope of automated SBOM tooling.

---

## SBOM Formats

CERT-In mandates that SBOMs must be generated in machine-readable formats. `sbomqs` evaluates SBOMs in the following formats:

- **CycloneDX**, version **1.4 or higher**
- **SPDX** (System Package Data Exchange), version **2.3 or higher**
- **SPDX** version **3.0.1 or higher**

Both JSON and XML serializations are accepted.

---

## Required Fields

### 1. Component Name

**CERT-In Requirement:**
> "The name of the software component or library included in the SBOM."

**sbomqs Interpretation:**
Every component must have a non-empty name. This is the most basic identification field.

**Accepted Values:**

- Non-empty string identifying the component
- Should match the package name as published in the upstream repository

**SBOM Mappings:**

- SPDX v2.3+:
  - `packages[].name`
- SPDX v3.0.1+:
  - `software_Package.name`
- CycloneDX v1.4+:
  - `components[].name`

---

### 2. Component Version

**CERT-In Requirement:**
> "The version number or identifier of the software component."

**sbomqs Interpretation:**
Every component must declare its version. Missing or empty versions are rejected.

**Accepted Values:**

- Semantic version (e.g., `1.0.0`, `2.3.4`)
- Other valid version identifiers (e.g., commit hash, build number)

**SBOM Mappings:**

- SPDX v2.3+:
  - `packages[].versionInfo`
- SPDX v3.0.1+:
  - `software_Package.software_packageVersion`
- CycloneDX v1.4+:
  - `components[].version`

---

### 3. Component Description

**CERT-In Requirement:**
> "A brief description or summary of the functionality and purpose of the software component."

**sbomqs Interpretation:**
Every component should include a non-empty description. This helps consumers understand what the component does without needing external lookup.

**Accepted Values:**

- Non-empty string describing the component's functionality
- Should be meaningful (not placeholder text like "N/A" or "No description")

**SBOM Mappings:**

- SPDX v2.3+:
  - `packages[].summary` (primary)
  - `packages[].description` (fallback)
- SPDX v3.0.1+:
  - `software_Package.summary` (primary)
  - `software_Package.description` (fallback)
- CycloneDX v1.4+:
  - `components[].description`

---

### 4. Component Supplier

**CERT-In Requirement:**
> "The entity or organization that supplied the software component, such as a vendor, third-party supplier, or open-source project."

**sbomqs Interpretation:**
CERT-In requires an identifiable supplier entity. `sbomqs` checks the `supplier` field only and does **not** fall back to `originator` or `manufacturer`. The supplier must have a **name** or a valid **email**; URLs alone are not sufficient.

> **Note:** In SPDX, `supplier` and `originator` are distinct. Supplier = entity that distributes the component. Originator = entity that originally authored it. CERT-In asks for the supplier.

**Accepted Values:**

- Organization name (e.g., `Apache Software Foundation`)
- Person name (for individual-maintained projects)
- Valid email address (as a machine-readable identifier)

> Placeholder values (e.g., `Unknown`, `N/A`, `NOASSERTION`, `NONE`) are **not** accepted.

**Evaluation Results:**

- `compliant` — supplier has a valid name or email
- `missing` — no supplier is declared
- `rejected-placeholder` — supplier is set to `NOASSERTION` or `NONE`
- `rejected-originator-copy` — SPDX 3.0 supplier is a copy of the manufacturer/originator (parser artifact)

**SBOM Mappings:**

- SPDX v2.3+:
  - `packages[].supplier` — `Person:` or `Organization:` with a name or email
- SPDX v3.0.1+:
  - `software_Package.suppliedBy` → `Organization.name` / `Organization.externalIdentifiers` (email) or `Person.name` / `Person.externalIdentifiers` (email)
- CycloneDX v1.4+:
  - `components[].supplier.name`
  - `components[].supplier.contact.email`

---

### 5. Component License

**CERT-In Requirement:**
> "The license under which the software component is distributed, including details such as the license type, terms, and restrictions."

**sbomqs Interpretation:**
The component must declare its license. `sbomqs` checks `licenseConcluded` first, then `licenseDeclared` (SPDX), or `licenses[]` (CycloneDX). Empty, ambiguous, or invalid values are rejected.

**Accepted Values:**

- Valid SPDX license identifier (e.g., `MIT`, `Apache-2.0`, `GPL-3.0-only`)
- SPDX license expression (e.g., `MIT OR Apache-2.0`)
- Proprietary or custom license name with clear identification

**SBOM Mappings:**

- SPDX v2.3+:
  - `packages[].licenseConcluded` (primary)
  - `packages[].licenseDeclared` (fallback)
- SPDX v3.0.1+:
  - `Relationship` with `relationshipType: hasConcludedLicense` → `simplelicensing_LicenseExpression` (primary)
  - `Relationship` with `relationshipType: hasDeclaredLicense` → `simplelicensing_LicenseExpression` (fallback)
- CycloneDX v1.4+:
  - `components[].licenses[]` with `license.id` or `license.name`
  - `components[].licenses[].expression`
- CycloneDX v1.6+:
  - `components[].licenses[].license.acknowledgement`: `"concluded"` (primary) or `"declared"` (fallback)

---

### 6. Component Dependencies

**CERT-In Requirement:**
> "Any other software components or libraries that the current component depends on, including their names and versions."

**sbomqs Interpretation:**
This evaluates the **structural integrity** of the dependency graph: whether dependencies are declared, all references resolve to actual components, and the graph is reachable from the primary component.

> **Important limitation:** `sbomqs` cannot verify if the producer discovered every real-world transitive dependency. That depends on the scanner/generator used to create the SBOM. Structural integrity is necessary but not sufficient for true exhaustive discovery.

**Accepted Values:**

- Explicit relationship types: `DEPENDS_ON`, `CONTAINS`, `DESCRIBES`
- All referenced dependencies exist as components in the SBOM (no dangling refs)
- No orphaned components (all components reachable from the primary)

**Evaluation Results:**

- `compliant` — component is reachable from the primary component via dependency relationships
- `missing-primary` — no primary component is declared in the SBOM
- `missing-relationships` — no dependency relationships exist in the SBOM
- `broken-source-ref` — a relationship references a component that does not exist in the SBOM
- `broken-target-ref` — a relationship points to a target component that does not exist in the SBOM
- `not-reachable-from-primary` — component exists but is not reachable from the primary (orphan component)

**SBOM Mappings:**

- SPDX v2.3+:
  - `relationships[]` with `relationshipType: DEPENDS_ON`, `CONTAINS`, `DESCRIBES`
- SPDX v3.0.1+:
  - `Relationship` with `relationshipType: dependsOn`, `contains`, `describes`
- CycloneDX v1.4+:
  - `dependencies[]` graph with `ref` and `dependsOn[]`

---

### 7. Known Unknowns (Completeness)

**CERT-In Requirement (from Practices and Processes):**
> "Known Unknowns"

**sbomqs Interpretation:**
CERT-In requires the producer to explicitly declare when the dependency graph is incomplete. This is about **honesty**, not structural correctness. The producer must acknowledge gaps rather than silently presenting a partial graph as exhaustive.

> **Important limitation:** SPDX 2.3 does not provide a standard data field for completeness declarations. Producers using SPDX 2.3 have no way to say "complete," "incomplete," or "unknown." Therefore, the CERT-In profile in `sbomqs` marks `comp_known_unknown` as **ignored for SPDX 2.3** — it cannot be evaluated from the SBOM contents. Organizations using SPDX 2.3 should upgrade to SPDX 3.0 or CycloneDX if they need to satisfy this CERT-In requirement.

**Accepted Values:**

- **Complete** — producer asserts all dependencies are enumerated
- **Incomplete** — producer explicitly acknowledges partial graph
- **Unknown / No assertion** — producer makes no assertion (acceptable but scores lower)

**Evaluation Results:**

- `compliant` — a completeness declaration was found in the SBOM
- `missing-declaration` — the format supports completeness declarations but none were found
- `SPDX-2.x-no-native-field` — SPDX 2.3 has no standard field for completeness declarations (marked as ignored, does not affect score)
- `unknown-spec` — the SBOM format is not recognized

> Absence of any completeness declaration is treated as a gap for formats that support it.

**SBOM Mappings:**

- SPDX v3.0.1+:
  - `Relationship.completeness`: `"complete"`, `"incomplete"`, or `"noAssertion"`
- CycloneDX v1.4+:
  - `compositions[].aggregate`: `"complete"`, `"incomplete"`, or `"unknown"`
- SPDX v2.3+:
  - **No native field.** `sbomqs` evaluates this field as `Ignore: true` for SPDX 2.3.

---

### 8. Checksums or Hashes

**CERT-In Requirement:**
> "Cryptographic checksums or hashes of the software component files to ensure integrity and authenticity."

**sbomqs Interpretation:**
The component must include a cryptographic hash for integrity verification. CERT-In does not specify a hash algorithm.

> **Compliance Report vs Score Profile:** The `sbomqs compliance` command checks that **any** non-empty hash is present (algorithm and content both populated). The `sbomqs score` command (used with the CERT-In profile) additionally evaluates algorithm strength — it accepts SHA-256 and stronger, and flags MD5/SHA-1 as weak.

**Accepted Values:**

- Any non-empty hash with a valid algorithm identifier
- Strong algorithms (preferred): `SHA-256`, `SHA-384`, `SHA-512`, `SHA3-256`, `SHA3-384`, `SHA3-512`
- Weak algorithms (accepted but flagged by the scorer): `MD5`, `SHA-1`

**SBOM Mappings:**

- SPDX v2.3+:
  - `packages[].checksums[]` with `algorithm` and `checksumValue`
- SPDX v3.0.1+:
  - `software_File.verifiedUsing[]` with `Hash` elements
  - `software_Package.verifiedUsing[]` with `Hash` elements
- CycloneDX v1.4+:
  - `components[].hashes[]` with `alg` and `content`

---

### 9. Author of SBOM Data

**CERT-In Requirement:**
> "The name of the entity that creates the SBOM data for this component."

**sbomqs Interpretation:**
This is a document-level field. The SBOM must identify who created it. `sbomqs` accepts **Tool, Person, or Organization** as valid authors. Machine-generated SBOMs very often have a Tool as the primary author (e.g., `sbomqs-generator-1.0.0`). Empty or missing authors are rejected.

**Accepted Values:**

- **Tool:** Tool name and version (e.g., `sbomqs-generator-1.0.0`)
- **Person:** Person name and/or email
- **Organization:** Organization name and/or email

**SBOM Mappings:**

- SPDX v2.3+:
  - `creationInfo.creators[]` — `Organization:`, `Person:`, `Tool:`
- SPDX v3.0.1+:
  - `CreationInfo.createdBy[]` → `Organization` / `Person`
  - `CreationInfo.createdUsing[]` → `Tool`
- CycloneDX v1.4+:
  - `metadata.authors[]` (typically Person/Organization)
  - `metadata.tools[].name` / `metadata.tools[].version` (Tool)

---

### 10. Timestamp

**CERT-In Requirement:**
> "Record of the date and time of the SBOM data assembly."

**sbomqs Interpretation:**
This is a document-level field. The SBOM must record when it was generated. Missing or invalid timestamps are rejected.

**Accepted Values:**

- ISO 8601 timestamp (e.g., `2024-01-15T10:30:00Z`)

**SBOM Mappings:**

- SPDX v2.3+:
  - `creationInfo.created`
- SPDX v3.0.1+:
  - `CreationInfo.created`
- CycloneDX v1.4+:
  - `metadata.timestamp`

---

### 11. Executable Property

**CERT-In Requirement:**
> "Attributes indicating whether a component within an SBOM can be executed."

**sbomqs Interpretation:**
The component must explicitly declare whether its distribution artifact is an executable. In SPDX 3.0, this is derived from `software_File.additionalPurpose`. In CycloneDX, it is represented via component properties.

> **Logical Component Exemption:** If a component has **no filename** (no distribution artifact), it is treated as a **logical component** per BSI TR-03183-2 v2.1 principles. Logical components are **exempt** from executable, archive, and structured property checks — these fields do not apply to them. An empty filename string (length zero) is treated as an error.
>
> **Absence vs Negative Declaration:** If a component has a filename but **no executable declaration is found**, the result is `not-declared` (score 0.0). This is distinct from an explicit `non-executable` declaration, which scores 10.0. Only explicit declarations (positive or negative) are accepted as compliant.

**Accepted Values:**

- `executable` — the artifact is an executable file
- `non-executable` — the artifact is not an executable file
- `not-declared` — no executable/non-executable declaration was found (score 0.0)
- `exempt-logical-component` — component has no distribution artifact (no filename), so property checks do not apply

**SBOM Mappings:**

- SPDX v2.3+:
  - Not directly represented; inferred from `files[].fileTypes[]` or package metadata
- SPDX v3.0.1+:
  - `software_File.additionalPurpose`: `executable`
- CycloneDX v1.4+:
  - Component `properties[]` or inferred from `type`

---

### 12. Archive Property

**CERT-In Requirement:**
> "Characteristics denoting if a component within an SBOM is stored as an archive or compressed file."

**sbomqs Interpretation:**
The component must explicitly declare whether its distribution artifact is an archive.

> **Logical Component Exemption:** See Executable Property above — logical components (no filename) are exempt from this check.
>
> **Absence vs Negative Declaration:** If a component has a filename but **no archive declaration is found**, the result is `not-declared` (score 0.0). This is distinct from an explicit `no-archive` declaration, which scores 10.0.

**Accepted Values:**

- `archive` — the artifact is explicitly declared as an archive or compressed file
- `no-archive` — the artifact is explicitly declared as not an archive
- `not-declared` — no archive/no-archive declaration was found (score 0.0)
- `exempt-logical-component` — component has no distribution artifact (no filename), so property checks do not apply

**SBOM Mappings:**

- SPDX v2.3+:
  - Not directly represented
- SPDX v3.0.1+:
  - `software_File.additionalPurpose`: `archive`
- CycloneDX v1.4+:
  - Component `properties[]` or inferred from `type`

---

### 13. Structured Property

**CERT-In Requirement:**
> "Descriptors defining the organized format of data within a component listed in an SBOM."

**sbomqs Interpretation:**
The component must explicitly declare whether its distribution artifact has a structured data format (e.g., container image, firmware).

> **Note:** `firmware` in SPDX 3.0 is explicitly treated as **unstructured** per the specification.

> **Logical Component Exemption:** See Executable Property above — logical components (no filename) are exempt from this check.
>
> **Absence vs Negative Declaration:** If a component has a filename but **no structured declaration is found**, the result is `not-declared` (score 0.0). This is distinct from an explicit `unstructured` declaration, which scores 10.0.

**Accepted Values:**

- `structured` — the artifact is explicitly declared as having an organized data format
- `unstructured` — the artifact is explicitly declared as not having an organized data format
- `not-declared` — no structured/unstructured declaration was found (score 0.0)
- `exempt-logical-component` — component has no distribution artifact (no filename), so property checks do not apply

**SBOM Mappings:**

- SPDX v2.3+:
  - Not directly represented
- SPDX v3.0.1+:
  - `software_File.additionalPurpose`: `container` (structured); `firmware` (unstructured)
- CycloneDX v1.4+:
  - Component `properties[]` or inferred from `type`

---

### 14. Unique Identifier

**CERT-In Requirement:**
> "A unique identifier is a distinct code assigned to each software component, structured as 'pkg:supplier/OrganizationName/ComponentName@Version?qualifiers&subpath,' aiding in tracking ownership changes and version updates."

**sbomqs Interpretation:**
The component must have at least one unique identifier. `sbomqs` prefers PURL (Package URL) as the primary identifier, but also accepts CPE and SWID. Components without any of these are rejected.

**Accepted Values:**

- PURL (e.g., `pkg:npm/my-application@1.0.0`)
- CPE 2.3 (e.g., `cpe:2.3:a:example:my-application:1.0.0:*:*:*:*:*:*:*`)
- SWID (Software Identification Tag)

**SBOM Mappings:**

- SPDX v2.3+:
  - `packages[].externalRefs[]` with `referenceCategory: PACKAGE-MANAGER` → PURL
  - `packages[].externalRefs[]` with `referenceCategory: SECURITY` → CPE
- SPDX v3.0.1+:
  - `software_Package.externalIdentifier` with `externalIdentifierType: packageUrl` → PURL
  - `software_Package.externalIdentifier` with `externalIdentifierType: cpe23` → CPE
- CycloneDX v1.4+:
  - `components[].purl` → PURL
  - `components[].cpe` → CPE
  - `components[].swid` → SWID

---

### 15. Component Comment

**CERT-In Requirement:**
> "Additional comments or notes that describe the software component, its characteristics, or usage context."

**sbomqs Interpretation:**
Every component should include a non-empty comment or note. For SPDX, this is the per-package `comment` field. CycloneDX has no standard per-component comment field, so this field is evaluated only for SPDX formats.

**Accepted Values:**

- Non-empty string describing the component
- Must not be placeholder text like `N/A` or `NOASSERTION`

**Evaluation Results:**

- `compliant` — comment is present and meaningful
- `missing` — no comment is declared

**SBOM Mappings:**

- SPDX v2.3+:
  - `packages[].comment`
- SPDX v3.0.1+:
  - `software_Package.comment` (inherited from `Element`)
- CycloneDX v1.4+:
  - No standard per-component comment field (evaluated as N/A)

---

## Summary Table

| # | Field | Level | CERT-In Section | SPDX v2.3 Mapping | SPDX v3.0 Mapping | CycloneDX Mapping |
|---|-------|-------|-----------------|-------------------|-------------------|-------------------|
| 1 | Component Name | Component | §4.2 #1 | `packages[].name` | `software_Package.name` | `components[].name` |
| 2 | Component Version | Component | §4.2 #2 | `packages[].versionInfo` | `software_Package.software_packageVersion` | `components[].version` |
| 3 | Component Description | Component | §4.2 #3 | `packages[].summary` (primary) <br> `packages[].description` (fallback) | `software_Package.summary` (primary) <br> `software_Package.description` (fallback) | `components[].description` |
| 4 | Component Supplier | Component | §4.2 #4 | `packages[].supplier` (name or email) | `software_Package.suppliedBy` → `Organization` / `Person` (name or email) | `components[].supplier.name` or `components[].supplier.contact.email` |
| 5 | Component License | Component | §4.2 #5 | `packages[].licenseConcluded` (primary) <br> `packages[].licenseDeclared` (fallback) | `Relationship` + `hasConcludedLicense` (primary) <br> `Relationship` + `hasDeclaredLicense` (fallback) | `components[].licenses[].id` / `.name` / `.expression` <br> v1.6+: `licenses[].license.acknowledgement` (`concluded` / `declared`) |
| 6 | Component Dependencies | Document + Component | §4.2 #7 | `relationships[]` (`DEPENDS_ON`, `CONTAINS`, `DESCRIBES`) | `Relationship` (`dependsOn`, `contains`, `describes`) | `dependencies[]` (graph) |
| 7 | Known Unknowns (completeness) | Document + Component | Practices #3 | **Ignored** — no native field | `Relationship.completeness` (`complete` / `incomplete` / `noAssertion`) | `compositions[].aggregate` (`complete` / `incomplete` / `unknown`) |
| 8 | Checksums or Hashes | Component | §4.2 #14 | `packages[].checksums[]` | `software_File.verifiedUsing[]` / `software_Package.verifiedUsing[]` | `components[].hashes[]` |
| 9 | Author of SBOM Data | Document | §4.2 #16 | `creationInfo.creators[]` (Tool/Person/Organization) | `CreationInfo.createdBy[]` / `createdUsing[]` | `metadata.authors[]` / `metadata.tools[]` |
| 10 | Timestamp | Document | §4.2 #17 | `creationInfo.created` | `CreationInfo.created` | `metadata.timestamp` |
| 11 | Executable Property | Component | §4.2 #18 | Limited support | `software_File.additionalPurpose` (`executable`) | Component `properties[]` / inferred from `type` |
| 12 | Archive Property | Component | §4.2 #19 | Limited support | `software_File.additionalPurpose` (`archive`) | Component `properties[]` / inferred from `type` |
| 13 | Structured Property | Component | §4.2 #20 | Limited support | `software_File.additionalPurpose` (`container`) | Component `properties[]` / inferred from `type` |
| 14 | Unique Identifier | Component | §4.2 #21 | `packages[].externalRefs[]` (PURL/CPE/SWID) | `software_Package.externalIdentifier` (PURL/CPE) | `components[].purl` / `components[].cpe` / `components[].swid` |
| 15 | Component Comment | Component | §4.2 #15 | `packages[].comment` | `software_Package.comment` | No standard per-component comment field |

## Fields Not Supported by SBOM Formats

| CERT-In Requirement | Why Ignored |
|---------------------|-------------|
| Component Origin (§4.2 #6) | No unambiguous standard mapping. SPDX has `originator` (entity that created), but this is distinct from `supplier` (entity that distributes). CERT-In's definition overlaps with both concepts. |
| Vulnerabilities (§4.2 #8) | No standard SBOM data field. Vulnerability information requires external CVE/VEX lookups and is typically provided in separate VEX documents. |
| Patch Status (§4.2 #9) | Runtime/process metadata. Describes whether patches are available, which is determined by external vulnerability databases, not the SBOM contents. |
| Release Date (§4.2 #10) | No standard SBOM data field for component-level release dates. The upstream package repository (npm, PyPI, Maven) is the authoritative source. |
| End-of-Life (EOL) Date (§4.2 #11) | No standard SBOM data field for lifecycle dates. Requires external data sources such as vendor pages or endoflife.date. |
| Criticality (§4.2 #12) | Organizational classification. Describes importance to the application, which is subjective and not machine-readable in SBOM formats. |
| Usage Restrictions (§4.2 #13) | Governance metadata. Describes export controls and IP rights, which are not represented in standard SBOM data fields. |
| Frequency (Practice) | Process metadata. Describes how often the SBOM is refreshed, not data within the SBOM. |
| Depth (Practice) | Process metadata. Describes the granularity of dependency enumeration, which is a generator configuration, not SBOM content. |
| Distribution and Delivery (Practice) | Operational procedure. Describes secure sharing mechanisms, not what the SBOM contains. |
| Access Control (Practice) | Governance metadata. Describes who can access the SBOM, not what it contains. |
| Accommodation of Mistakes (Practice) | Process/policy attribute. Describes organizational error-handling practices, not SBOM data. |

Organizations seeking full CERT-In compliance must address these 12 requirements through **operational procedures, external vulnerability databases, and governance frameworks** outside the scope of automated SBOM tooling.

---

## Scoring Model

The CERT-In profile in `sbomqs` uses a simple proportional scoring model:

- Each of the 15 scored fields is weighted equally.
- For component-level fields, the score is proportional to the fraction of components that satisfy the field.
- The 12 ignored fields appear in the report but do not contribute to the score.

### Score Interpretation

| Score | Grade | Interpretation |
|-------|-------|----------------|
| 10.0 | A | All 15 scored fields fully satisfied |
| 7.5–9.9 | B | Most fields satisfied, minor gaps |
| 5.0–7.4 | C | Significant gaps in one or more fields |
| 2.5–4.9 | D | Major gaps, limited SBOM utility |
| 0.0–2.4 | F | Critical gaps, insufficient for CERT-In compliance |

---

## References

- CERT-In Technical Guidelines on SBOM, Version 2.0 (09.07.2025) — Official CERT-In document
- SPDX Specification: <https://spdx.dev/specifications/>
- CycloneDX Specification: <https://cyclonedx.org/specification/>
