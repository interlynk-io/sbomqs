# Compliance Reports

`sbomqs` helps generating compliance reports for your SBOMs. We support industry standard regulations/guidelines including NTIA minimum elements, BSI TR-03183-2 (v1.1, v2.0, v2.1), OpenChain Telco, SEBI CSCRF, and CERT-In Technical Guidelines v2.0. The goal of these compliance reports is to assess to which extent an SBOM file adheres to these standards, before it is distributed.

Our mapping of the various requirements to CycloneDX's and SPDX's SBOM format tags is documented below.

## TR-03183-2: Technical Guideline for SBOMs by BSI

TR-03183-2 by the German Federal Office for Information Security (BSI) follows a transitional system: To comply with BSI TR-03183-2, SBOMs must be generated using its most recent version, though the previous version is still allowed for six months after a new version was published, and SBOMs remain compliant indefinitely when based on a version of TR-03183-2 valid at their delivery date.

### [BSI TR-03183-2 v2.1.0](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03183/BSI-TR-03183-2.pdf)

- Released: August 20th 2025
- Contact: <TR03183@bsi.bund.de>

Key changes from v2.0.0:
- CycloneDX minimum version bumped from 1.5 to **1.6**
- SPDX minimum version bumped from 2.2.1 to **3.0.1** (SPDX v2 no longer allowed)
- Previously "Additional" fields are now **SHALL** (required): SBOM-URI, Source code URI, URI of deployable form, Other unique identifiers, Original licences
- New data fields: Filename, Executable property, Archive property, Structured property, Effective licence, URL of security.txt
- Digital signature removed from required (recommendation only)
- Vulnerability info: SBOM **MUST NOT** contain it

| TR-03183-2 Section | Data Field | Required | CycloneDX v1.6+ | SPDX v3.0.1 | SPDX v2 | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 5.2.1 SBOM Fields | Creator of the SBOM | SHALL | `metadata.authors[].email`, then `metadata.manufacturer` (`.email`, `.url`, `.contact[].email`), then `metadata.supplier` (`.email`, `.url`, `.contact[].email`) | `CreationInfo.createdBy` → `Person`/`Organization` with `externalIdentifiers` (email or URL) | N/A | First contactable field wins; a name without email or URL is not sufficient |
| | Timestamp | SHALL | `metadata.timestamp` | `CreationInfo.created` | N/A | |
| | SBOM-URI | SHALL | `serialNumber` (BOM-Link: `urn:cdx:{serialNumber}/{version}`) | `SpdxDocument.namespaceMap[].namespace` or `SpdxDocument.spdxId` | N/A | Promoted from additional in v2.0 |
| 5.2.2 Component Fields | Component creator | SHALL | `components[].authors[].email`, then `components[].manufacturer` (`.email`, `.url`, `.contact[].email`), then `components[].supplier` (`.email`, `.url`, `.contact[].email`) | `software_Package.originatedBy` → `Person`/`Organization` with `externalIdentifiers` (email or URL) | N/A | First contactable field wins; a name without email or URL is not sufficient |
| | Component name | SHALL | `components[].name` | `software_Package.name` | N/A | |
| | Component version | SHALL | `components[].version` | `software_Package.software_packageVersion` | N/A | |
| | Filename | SHALL | `components[].properties[].name="bsi:component:filename"` | `software_File.name` linked via `hasDistributionArtifact` relationship | N/A | New in v2.1 |
| | Dependencies | SHALL | `dependencies[]` + `compositions` | `Relationship` with `relationshipType: "contains"` or `"dependsOn"` + `completeness` | N/A | |
| | Distribution licences | SHALL | `components[].licenses[].expression` + `acknowledgement="concluded"` | `Relationship` `hasConcludedLicense` → `simplelicensing_LicenseExpression.licenseExpression` | N/A | Requires CDX 1.6+ acknowledgement field |
| | Hash of deployable component | SHALL | `components[].externalReferences[].hashes[]` with `type="distribution"` | `software_File.verifiedUsing` with `algorithm: "sha512"` linked via `hasDistributionArtifact` | N/A | Changed from component hash in v2.0 |
| | Executable property | SHALL | `components[].properties[].name="bsi:component:executable"` | `software_File.software_additionalPurpose: ["executable"]` linked via `hasDistributionArtifact` | N/A | New in v2.1 |
| | Archive property | SHALL | `components[].properties[].name="bsi:component:archive"` | `software_File.software_additionalPurpose: ["archive"]` linked via `hasDistributionArtifact` | N/A | New in v2.1 |
| | Structured property | SHALL | `components[].properties[].name="bsi:component:structured"` | Structured: `software_File.software_additionalPurpose: ["container"]`; Unstructured: absence of `"container"` linked via `hasDistributionArtifact` | N/A | New in v2.1 |
| | Source code URI | SHALL | `components[].externalReferences[].type="source-distribution"` | `software_Package.software_sourceInfo` or `software_SoftwareArtifact.externalRef` type `"SourceArtifact"` via `generates` relationship | N/A | Promoted from additional in v2.0 |
| | URI of the deployable form | SHALL | `components[].externalReferences[].type="distribution"` + `.url` | `software_Package.software_downloadLocation` or `software_File.externalRef` type `"binaryArtifact"` linked via `hasDistributionArtifact` | N/A | Promoted from additional in v2.0 |
| | Other unique identifiers | SHALL | `components[].cpe` OR `components[].swid` OR `components[].purl` | `software_Package.externalIdentifiers` with types `"packageUrl"`, `"cpe23"`, `"swid"` | N/A | Promoted from additional in v2.0 |
| | Original licences | SHALL | `components[].licenses[].expression` + `acknowledgement="declared"` | `Relationship` `hasDeclaredLicense` → `simplelicensing_LicenseExpression.licenseExpression` | N/A | New in v2.1 (SHALL) |
| 5.2.3 Optional Fields | Effective licence | MAY | `components[].properties[].name="bsi:component:effectiveLicense"` | `Relationship` `other` with `comment: "hasEffectiveLicense"` → `simplelicensing_LicenseExpression` | N/A | New in v2.1 |
| | Hash of source code | MAY | `components[].externalReferences[].hashes[]` with `type="source-distribution"` | `software_SoftwareArtifact.verifiedUsing` with `algorithm: "sha512"` linked via `generates` relationship | N/A | |
| | URL of the security.txt | MAY | `components[].externalReferences[].type="rfc-9116"` + `.url` | `software_Package.externalRef` with `externalRefType: "securityOther"` | N/A | New in v2.1 |

> **Note:** SPDX v2 SBOMs scored against BSI v2.1.0 receive a hard fail on the format version check. All individual field checks return N/A. Full SPDX v3 support is required for complete v2.1.0 compliance.

---

### [BSI TR-03183-2 v2.0.0](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03183/BSI-TR-03183-2-2_0_0.pdf)

- Released: September 20th 2024
- Contact: <TR03183@bsi.bund.de>

| TR-03183-2                                    | TR-03183-2 field             | CycloneDX                                                              | SPDX(2.2.1)                                                                | SPDX(3.0) | Notes                                                                                                                                         |
| :-------------------------------------------- | :--------------------------- | :--------------------------------------------------------------------- | :------------------------------------------------------------------------- | :-------- | :-------------------------------------------------------------------------------------------------------------------------------------------- |
| 3.1 Definition of SBOM                        | `vuln`                       | vulnerabilities                                                        | non-deterministic                                                          | TBD       | Presence of Vuln Info is non-compliant, for SPDX package->externalReference->comment could be used, but non-deterministic                      |
| 4. SBOM formats                               | `specification`              | BomFormat                                                              | SPDXversion                                                                | TBD       | CycloneDX and SPDX only                                                                                                                       |
|                                               | `specification version`      | SpecVersion                                                            | SPDXversion                                                                | TBD       | CycloneDX 1.5 and above, SPDX 2.2.1 and above                                                                                                 |
| 5.1 Level of Detail                           | `Build SBOM`                 | metadata->lifecycles                                                   | no-deterministic-field                                                     | TBD       |                                                                                                                                               |
| 5.2.1 Required SBOM fields                    | `creator`                    | metadata->(authors/supplier/manufacturer)                              | creator->(Person/Organization)                                             | TBD       | Email or url only, if the name exists but email/url missing its deemed non-compliant                                                          |
|                                               | `timestamp`                  | metadata->timestamp                                                    | created                                                                    | TBD       | Non conformant time format is deemed non-compliant                                                                                            |
| 5.2.2 Required Component fields               | `creator`                    | component(supplier/authors)                                            | packageSupplier, packageOriginator                                         | TBD       | Looking for email or url, for spdx, we check supplier then originator(manufacturer)                                                           |
|                                               | `name`                       | component->name                                                        | package->name                                                              | TBD       |                                                                                                                                               |
|                                               | `version`                    | component->version                                                     | package->version                                                           | TBD       |                                                                                                                                               |
|                                               | `filename`                   | component->type(file), name                                            | PackageFileName                                                            | TBD       | For CycloneDX properties could be used                                                                                                        |
|                                               | `dependencies`               | dependencies, compositions                                             | relationships                                                              | TBD       | If a component declares dependencies, they must exist in the SBOM. Leaf components are valid.                                                 |
|                                               | `associated license`         | component->license->Expression                                         | packageConcluded                                                           | TBD       | we lookup sdpx,spdx-exceptions,aboutcode, and licenseRef-                                                                                     |
|                                               | `hash`                       | component->hashes                                                      | package->checksums                                                         | TBD       | we only look for sha-256                                                                                                                      |
|                                               | `executable`                 |                                                                        |                                                                            | TBD       | Open to suggestions                                                                                                                           |
|                                               | `archive`                    |                                                                        |                                                                            | TBD       | Open to suggestions                                                                                                                           |
|                                               | `structured`                 |                                                                        |                                                                            | TBD       | Open to suggestions                                                                                                                           |
| 5.3.1 Additional SBOM fields                  | `SBOM-URI`                   | serialNumber, version                                                  | namespace                                                                  | TBD       | for cdx bom-link is considered a URN                                                                                                          |
| 5.3.2 Additional Component fields             | `source code uri`            | component->externalReferences->type (vcs)                              | no-deterministic-field                                                     | TBD       |                                                                                                                                               |
|                                               | `URI of the executable form` | component->externalReferences->type (distribution/distribution-intake) | PackageDownloadLocation                                                    | TBD       |                                                                                                                                               |
|                                               | `hash of source code`        | no-deterministic-field                                                 | package->PackageVerificationCode                                           | TBD       |                                                                                                                                               |
|                                               | `other uniq identifiers`     | component->cpe, component->purl                                        | externalReference->security->cpe, externalReference->package_manager->purl | TBD       |                                                                                                                                               |
|                                               | `concluded licenses`         | license->acknowledgement(1.6+)                                          | PackagConcluded                                                            | TBD       | For cyclonedx only 1.6+ spec, it can be determined.                                                                                           |
| 5.4.1 Optional data fields for each component | `Declared licences`          | comp->license->acknowledgement(1.6+)                                   | PackageDeclared                                                            | TBD       | For cyclonedx only 1.6+ spec, it can be determined                                                                                            |
|                                               | `Sourcecode Hash`            | non-deterministic                                                      | packageVerificationCode                                                    | TBD       |                                                                                                                                               |
| 8.1.11 Optional Digital Signature             | `signature`                  | signature                                                              | non-deterministic                                                          | TBD       | DPX would normally provide this externally to the SBOM                                                                                        |
| 8.1.12 Optional Bom Links                     | `bomlinks`                   | externalReference->Type(Bom)                                           | externalDocumentRefs                                                       | TBD       | SPDX if packages are prefixed with external Doc, those should be referenced. In both specs, sbomqs will check existence via url & localfile   |

---

### [BSI TR-03183-2 v1.1](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03183/BSI-TR-03183-2.pdf)

- Released: Nov 28th 2023
- Contact: <TR03183@bsi.bund.de>

| TR-03183-2                        | TR-03183-2 field             | CycloneDx                                                              | SPDX(2.3)                                       | Notes                                                                                                                          |
| :-------------------------------- | :--------------------------- | :--------------------------------------------------------------------- | :---------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------- |
| 4. SBOM formats                   | `specification`              | BomFormat                                                              | SPDXversion                                     | CycloneDX and SPDX only                                                                                                        |
|                                   | `specification version`      | SpecVersion                                                            | SPDXversion                                     | CycloneDX 1.4 and above, SPDX 2.3 and above                                                                                    |
| 5.1 Level of Detail               | `Build SBOM`                 | metadata->lifecycles (1.5 and above)                                   | no-deterministic-field                          |                                                                                                                                |
| 5.2.1 Required SBOM fields        | `creator`                    | metadata->authors, metadata->supplier                                  | creator                                         | We are primarily looking for email or url from these fields, if the name exists but email/url missing its deemed non-compliant |
|                                   |                              | metadata->manufacturer                                                 |                                                 |                                                                                                                                |
|                                   | `timestamp`                  | metadata->timestamp                                                    | created                                         |                                                                                                                                |
| 5.2.2 Required Component fields   | `creator`                    | component->supplier                                                    | packageSupplier, packageOriginator              | Looking for email or url, for spdx, we check supplier then originatior(manufacturer)                                           |
|                                   | `name`                       | component->name                                                        | package->name                                   |                                                                                                                                |
|                                   | `version`                    | component->version                                                     | package->version                                |                                                                                                                                |
|                                   | `dependencies`               | dependencies, compositions                                             | relationships                                       | if a component declares dependencies, they must exist in the SBOM. Leaf components are valid |
|                                   | `license`                    | component->license                                                     | packageConcluded, packageDeclated               | we lookup sdpx,spdx-exceptions,aboutcode, and licenseRef-                                                                      |
|                                   | `hash`                       | component->hashes                                                      | package->checksums                              | we only look for sha-256                                                                                                       |
| 5.3.1 Additional SBOM fields      | `SBOM-URI`                   | serialNumber, version                                                  | namespace                                       | for cdx bom-link is considered a URN                                                                                           |
| 5.3.2 Additional Component fields | `source code uri`            | component->externalReferences->type (vcs)                              | no-deterministic-field                          |                                                                                                                                |
|                                   | `URI of the executable form` | component->externalReferences->type (distribution/distribution-intake) | PackageDownloadLocation                         |                                                                                                                                |
|                                   | `hash of source code`        | no-deterministic-field                                                 | package->PackageVerificationCode                |                                                                                                                                |
|                                   | `other uniq identifiers`     | component->cpe, component->purl                                        | package->externalReference->security (cpe/purl) |                                                                                                                                |

## OpenChain Telco: SBOM Requirements

The [OpenChain Telco](https://github.com/OpenChain-Project/Reference-Material/blob/master/SBOM-Quality-Management/Telco-SBOM-Guide/Version-1.1/en/OpenChain-Telco-SBOM-Guide_EN.md) specifies mandatory properties for an SBOM. Below is how we have derived all the values.

- Released: May 22nd 2024
- Contact: <https://lists.openchainproject.org/g/telco>

| OpenTelco                    | Section ID | OpenTelco field                   | SPDX(2.3)               | Notes                                                    |
| :--------------------------- | :--------- | :-------------------------------- | :---------------------- | :------------------------------------------------------- |
| DataFormat                   | 3.1        | `SBOM data format`                | specs                   | SPDX2.2 and SPDX2.3 only                                 |
| SPDX elements                | 3.2        | `SBOM info`                       | SBOM type               | SPDX only                                                |
|                              | 3.2.2      | `spec version field`              | SPDXVersion             | SPDX 2.3 and above                                       |
|                              | 3.2.3      | `SBOM license field`              | DataLicense             |                                                          |
|                              | 3.2.4      | `spec identifier field`           | SPDXID                  |                                                          |
|                              | 3.2.5      | `SBOM name field`                 | DocumentName            |                                                          |
|                              | 3.2.6      | `SBOM namespace field`            | DocumentNamespace       |                                                          |
|                              | 3.2.7      | `SBOM Creator field`              | creator                 | Tools and Organization must be present                   |
|                              | 3.2.8      | `SBOM Created field`              | created                 | Time at which document was created.                      |
|                              | 3.2.9      | `SBOM Creator comment field`      | comment                 | Some comment from the document creators                  |
|                              | 3.2.10     | `Package Info`                    | package info            |                                                          |
|                              | 3.2.11     | `Package name field`              | PackageName             |                                                          |
|                              | 3.2.12     | `Package SPDX identifier field`   | SPDXID                  |                                                          |
|                              | 3.2.13     | `Package version field`           | PackageVersion          |                                                          |
|                              | 3.2.14     | `Package supplier field`          | PackageSupplier         |                                                          |
|                              | 3.2.15     | `Package download location field` | PackageDownloadLocation |                                                          |
|                              | 3.2.16     | `Files analyzed field`            | FilesAnalyzed           |                                                          |
|                              | 3.2.17     | `Package checksum field`          | PackageChecksum         | we only look for sha-256                                 |
|                              | 3.2.18     | `Concluded license field`         | PackageLicenseConcluded |                                                          |
|                              | 3.2.19     | `Declared license field`          | PackageLicenseDeclared  |                                                          |
|                              | 3.2.20     | `Copyright text field`            | PackageCopyrightText    |                                                          |
|                              | 3.2.21     | `External reference field`        | ExternalRef             |                                                          |
| Machine Readable Data Format | 3.3        | `SBOM machine readable format`    | specs                   | SPDX data-format in Tag-value or JSON                    |
| Human Readable Data Format   | 3.4        | `SBOM human readable format`      | SBOM file format        | Tag:Value or JSON                                        |
| SBOM Build Information       | 3.5        | `SBOM Creator field`              | SBOM creator            | It must contain tool name, tool version and Organization |
| Timing of SBOM delivery      | 3.6        | `SBOM delivery time`              | delivery time           |                                                          |
| Method of SBOM delivery      | 3.7        | `SBOM delivery method`            | delivery method         |                                                          |
| SBOM Scope                   | 3.8        | `SBOM scope`                      | sbom scope              |                                                          |

## CISA 2026 SBOM Minimum Elements

The [CISA 2026 SBOM Minimum Elements](https://www.cisa.gov/sites/default/files/2026-07/2026_cisa_sbom_minimum_elements_508c.pdf) specifies mandatory properties for an SBOM. It supersedes the NTIA 2021 Minimum Elements and the August 2025 draft. Below is how we have derived all the values.

| CISA 2026 Field | Category | Required | CycloneDX | SPDX(2.3) | SPDX(3.0) | Notes |
| :---------------------- | :--------- | :-------- | :------------------------------------ | :------------------------------------------------------ | :------------------------------------------------------ | :------------------------------------------------------------- |
| SBOM Author | SBOM Metadata | Yes | `metadata->authors` (preferred), then `metadata->manufacturer` | `creator->Person`, `creator->Organization` | `creationInfo.createdBy` → `Person` / `Organization` | Tool entries are **not** accepted as authors |
| SBOM Author Signature | SBOM Metadata | Yes | `signature` (JSF) | `--signature` / `--public-key` CLI flags (detached envelope) | `SpdxDocument.verifiedUsing` with `type: "Signature"` (embedded), or `--signature` / `--public-key` CLI flags (detached) | sbomqs detects embedded CycloneDX JSF signatures; SPDX 2.x and 3.x detached signatures via `--signature` + `--public-key`; SPDX 3.x embedded signatures via `verifiedUsing` |
| SBOM Data Format Name | SBOM Metadata | Yes | `bomFormat` | `spdxVersion` | `creationInfo.specVersion` | |
| SBOM Data Format Version | SBOM Metadata | Yes | `specVersion` | `spdxVersion` | `creationInfo.specVersion` | |
| SBOM Generation Context | SBOM Metadata | Yes | `metadata->lifecycles` | `creationInfo->comment` | `Software/Sbom.sbomType` | |
| SBOM Timestamp | SBOM Metadata | Yes | `metadata->timestamp` | `created` | `creationInfo.created` | RFC 9557 compliant |
| SBOM Tool Name | SBOM Metadata | Yes | `metadata->tools->components->name` (1.5+), `metadata->tools->name` (1.4) | `creator->Tool` | `createdUsing` → `Tool.name` | |
| SBOM Tool Version | SBOM Metadata | Yes | `metadata->tools->components->version` (1.5+), `metadata->tools->version` (1.4) | Extracted from `creator->Tool` | Extracted from `createdUsing` → `Tool.name` | `UNKNOWN` / `NOASSERTION` / `NONE` accepted as valid non-empty |
| SBOM Version | SBOM Metadata | Yes | `version` + `serialNumber` | N/A | N/A | SPDX does not support author-assigned document versions |
| Component Producer | Component Data | Yes | `component->manufacturer` (1.6+), then `component->author` (1.5) | `package->originator` | `Package.originatedBy` | Per-component; replaces "Supplier Name" from NTIA 2021 |
| Component Dependency Relationship | Component Data | Yes | `dependencies` | `relationships` (`DEPENDS_ON`) | `relationships` (`dependsOn`) | Primary component only; top-level direct dependencies minimum |
| Component Hash Value | Component Data | Yes | `component->hashes->content` | `package->checksums->checksumValue` | `software.verifiedUsing.hashValue` | Per-component percentage |
| Component Hash Algorithm | Component Data | Yes | `component->hashes->alg` | `package->checksums->algorithm` | `software.verifiedUsing.algorithm` | Per-component percentage |
| Component Identifiers | Component Data | Yes | `component->purl`, `component->cpe`, `component->swid`, `component->omniborId`, `component->swhid` | `package->externalRefs` (PURL, CPE), `REFERENCE_CATEGORY_OTHER` (SWID, OmniBOR, commit) | `externalIdentifiers` (`packageUrl`, `cpe23`, `swid`); `contentIdentifier` (`gitoid`, `swhid`) | Per-component percentage; at least one identifier sufficient |
| Component License | Component Data | Yes | `component->licenses` (1.4/1.5); `component->licenses` with `acknowledgement=declared` (1.6+) | `package->licenseDeclared` | Linked via `hasDeclaredLicense` relationship type | Per-component percentage; declared licenses only |
| Component Name | Component Data | Yes | `component->name` | `package->name` | `package.name` | Per-component percentage |
| Component Version | Component Data | Yes | `component->version` | `package->versionInfo` | `package.packageVersion` | Per-component percentage; `UNKNOWN` / `NOASSERTION` / `NONE` accepted |

## NTIA minimum elements: SBOM Requirements for NTIA

The [NTIA](https://www.ntia.doc.gov/files/ntia/publications/sbom_minimum_elements_report.pdf) specifies mandatory properties for an SBOM. Below is how we have derived all the values.

- Released:
- Contact:

| NTIA minimum elements   | Section ID | NTIA Fields               | CycloneDX                             | SPDX(2.3)                                               | Notes                                                          |
| :---------------------- | :--------- | :------------------------ | :------------------------------------ | :------------------------------------------------------ | :------------------------------------------------------------- |
| Automation Support      | 1.1        | `Machine Readable Format` | BomFormat & data forrmat              | SPDXversion & data forrmat                              | optional                                                       |
| SBOM Data Fields        | 2.1        | `SBOM Authors`            | metadata->authors, metadata->supplier | creator->Person, creator->organization or creator->tool | Mandatory                                                      |
|                         | 2.2        | `SBOM Timestamp`          | metadata->timestamp                   | created                                                 | Mandatory                                                      |
|                         | 2.3        | `SBOM Dependencies`       | dependencies                          | relationships                                           | Only the primary component’s direct dependencies are evaluated |
| Package Data Fields     | 2.4        | `Component Name`          | component->name                       | package->name                                           | Mandatory                                                      |
|                         | 2.3        | `Component Dependencies`  | dependencies                          | relationships                                           | Optional (Component to component dependencies)                 |
|                         | 2.6        | `Component Supplier Name` | component->supplier                   | packageSupplier, packageOriginator                      | Mandatory                                                      |
|                         | 2.7        | `Component Version`       | component->version                    | package->version                                        | Mandatory                                                      |
|                         | 2.8        | `Component with Uniq IDs` | component->cpe, component->purl       | externalRef->cpe, externalRef->purl                     | Mandatory                                                      |
| Practices and Processes | 3.1        | `Depth`                   | dependencies, compositions            | relationships                                           | optional                                                       |
|                         | 3.2        | `Known Unknowns`          |                                       |                                                         | optional                                                       |

## CERT-In Technical Guidelines v2.0

The [Indian Computer Emergency Response Team (CERT-In)](https://www.cert-in.org.in) — Technical Guidelines on SBOM, Version 2.0 (09.07.2025) mandates that government departments, public sector organizations, essential services, and software export/services organizations maintain Software Bill of Materials (SBOMs) for transparency, vulnerability management, and supply chain security.

- Released: July 2025
- Issuer: Ministry of Electronics and Information Technology (MeitY), Government of India

CERT-In defines **21 data fields** (Table 5, Section 4.2) plus **6 practices and processes** areas. `sbomqs` evaluates **15 fields** that can be directly represented in SPDX and CycloneDX formats. The remaining **12 fields and process areas** are included in the profile but ignored in scoring because they either lack standard SBOM data fields, require external API lookups, or describe operational procedures rather than SBOM content.

| # | Requirement | Score Impact | CycloneDX v1.4+ | SPDX v2.3+ | SPDX v3.0.1+ | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| §4.2 #1 | Component Name | ✅ Scored | `components[].name` | `packages[].name` | `software_Package.name` | — |
| §4.2 #2 | Component Version | ✅ Scored | `components[].version` | `packages[].versionInfo` | `software_Package.software_packageVersion` | — |
| §4.2 #3 | Component Description | ✅ Scored | `components[].description` | `packages[].summary` / `.description` | `software_Package.summary` / `.description` | — |
| §4.2 #4 | Component Supplier | ✅ Scored | `components[].supplier.name` / `.contact[].email` | `packages[].supplier` | `software_Package.suppliedBy` → `Organization` / `Person` | Strict — no originator fallback; rejects `NOASSERTION` / `NONE` |
| §4.2 #5 | Component License | ✅ Scored | `components[].licenses[].license.id` / `.expression` | `packages[].licenseConcluded` / `.licenseDeclared` | `Relationship` `hasConcludedLicense` / `hasDeclaredLicense` → `simplelicensing_LicenseExpression` | Concluded preferred; declared fallback |
| §4.2 #7 | Component Dependencies | ✅ Scored | `dependencies[]` + `compositions[]` | `relationships[]` (`DESCRIBES`, `DEPENDS_ON`, `CONTAINS`) | `Relationship` (`dependsOn`, `contains`, `describes`) | Graph completeness check |
| Practices #3 | Known Unknowns | ✅ Scored | `compositions[].aggregate` | N/A — ignored | `Relationship.completeness` | SPDX 2.3 lacks native completeness field |
| §4.2 #14 | Checksums or Hashes | ✅ Scored | `components[].hashes[]` | `packages[].checksums[]` | `software_File.verifiedUsing[]` / `software_Package.verifiedUsing[]` | Any algorithm accepted |
| §4.2 #16 | Author of SBOM Data | ✅ Scored | `metadata.authors[]` / `metadata.tools[]` | `creationInfo.creators[]` | `CreationInfo.createdBy[]` / `.createdUsing[]` | Tool, Person, or Organization |
| §4.2 #17 | Timestamp | ✅ Scored | `metadata.timestamp` | `creationInfo.created` | `CreationInfo.created` | — |
| §4.2 #18 | Executable Property | ✅ Scored | Component `properties[]` / inferred from `type` | Limited support | `software_File.additionalPurpose` (`executable`) via `hasDistributionArtifact` | Logical components exempt |
| §4.2 #19 | Archive Property | ✅ Scored | Component `properties[]` / inferred from `type` | Limited support | `software_File.additionalPurpose` (`archive`) via `hasDistributionArtifact` | Logical components exempt |
| §4.2 #20 | Structured Property | ✅ Scored | Component `properties[]` / inferred from `type` | Limited support | `software_File.additionalPurpose` (`container`) via `hasDistributionArtifact` | Logical components exempt |
| §4.2 #21 | Unique Identifier | ✅ Scored | `components[].purl` / `.cpe` / `.swid` | `packages[].externalRefs[]` | `software_Package.externalIdentifier` | PURL, CPE, or SWID |
| §4.2 #15 | Component Comment | ✅ Scored | No standard per-component comment field | `packages[].comment` | `software_Package.comment` | SPDX only; CycloneDX not supported |
| §4.2 #6 | Component Origin | ⚪ Ignored | — | — | — | No unambiguous standard mapping |
| §4.2 #8 | Vulnerabilities | ⚪ Ignored | — | — | — | Requires external CVE/VEX lookup |
| §4.2 #9 | Patch Status | ⚪ Ignored | — | — | — | Runtime/process metadata |
| §4.2 #10 | Release Date | ⚪ Ignored | — | — | — | No standard SBOM data field |
| §4.2 #11 | End-of-Life (EOL) Date | ⚪ Ignored | — | — | — | No standard SBOM data field |
| §4.2 #12 | Criticality | ⚪ Ignored | — | — | — | Organizational classification |
| §4.2 #13 | Usage Restrictions | ⚪ Ignored | — | — | — | Governance metadata |
| — | Frequency | ⚪ Ignored | — | — | — | Process metadata |
| — | Depth | ⚪ Ignored | — | — | — | Process metadata |
| — | Distribution and Delivery | ⚪ Ignored | — | — | — | Operational procedure |
| — | Access Control | ⚪ Ignored | — | — | — | Governance metadata |
| — | Accommodation of Mistakes | ⚪ Ignored | — | — | — | Process/policy attribute |

> **Further reading:**
> - [CERT-In Compliance Reference](cert-in-compliance.md) — Detailed field mappings and sbomqs scoring logic

## SEBI CSCRF: SBOM Requirements

The [SEBI Cyber Security and Cyber Resilience Framework (CSCRF)](https://www.sebi.gov.in) mandates that regulated entities (stock exchanges, clearing corporations, and depositories) maintain Software Bill of Materials (SBOMs) for their critical technology infrastructure.

- Released: 2024
- Issuer: Securities and Exchange Board of India (SEBI)

SEBI CSCRF §4 lists nine SBOM requirements. `sbomqs` evaluates **five** that can be directly represented in SPDX and CycloneDX formats. The remaining **four** are included in the profile but ignored in scoring because the SBOM formats do not provide standard data fields for them.

| SEBI §4 | Requirement | Score Impact | CycloneDX v1.4+ | SPDX v2.3+ | SPDX v3.0.1+ | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| §4.a | License information | ✅ Scored | `components[].licenses[].license.id` / `.expression` | `packages[].licenseConcluded` / `.licenseDeclared` | `Relationship` `hasConcludedLicense` → `simplelicensing_LicenseExpression` | Concluded preferred; declared fallback |
| §4.b | Name of the supplier | ✅ Scored | `components[].supplier.name` / `.contact[].email` | `packages[].supplier` | `software_Package.suppliedBy` → `Organization.name` | Strict check — no originator/manufacturer fallback; rejects `NOASSERTION` / `NONE` |
| §4.c | All primary components with transitive dependencies | ✅ Scored | `dependencies[]` + `compositions[]` | `relationships` (non-`DESCRIBES`) | `Relationship` (`dependsOn`, `contains`, etc.) | Graph reachability + orphan detection |
| §4.e | Cryptographic hash of the components | ✅ Scored | `components[].hashes[]` | `packages[].checksums[]` | `software_File.verifiedUsing` linked via `hasDistributionArtifact` | Direct checksums + distribution artifact hashes |
| §4.g | Known unknown (incomplete dependency graph) | ✅ Scored | `compositions[].aggregate` | N/A — ignored | `Relationship.completeness` | SPDX 2.3 lacks native completeness field → ignored |
| §4.d | Encryption used | ⚪ Ignored | — | — | — | No standard SBOM data field |
| §4.f | Frequency of updates | ⚪ Ignored | — | — | — | Process metadata, not SBOM content |
| §4.h | Access control | ⚪ Ignored | — | — | — | Governance metadata, not SBOM content |
| §4.i | Methods for accommodating occasional incidental errors | ⚪ Ignored | — | — | — | Process/policy attribute, not SBOM data |

> **Note:** SEBI CSCRF does not mandate a specific SBOM format. `sbomqs` accepts CycloneDX 1.4+, SPDX 2.3+, and SPDX 3.0.1+ in JSON and XML serializations.
>
> **Further reading:**
> - [SEBI CSCRF Official Circular (2024)](../specs/SEBI-CSCRF-India-2024.pdf) — Original SEBI framework document
> - [SEBI CSCRF Compliance Reference](sebi-cscrf-compliance.md) — Detailed field mappings and sbomqs scoring logic
