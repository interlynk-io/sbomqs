// Copyright 2026 Interlynk.io
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package compliance

import (
	"context"
	"fmt"
	"strings"

	"github.com/interlynk-io/sbomqs/v2/pkg/compliance/db"
	"github.com/interlynk-io/sbomqs/v2/pkg/logger"
	"github.com/interlynk-io/sbomqs/v2/pkg/sbom"
	"github.com/samber/lo"
)

// CERT-In Technical Guidelines v2.0 compliance check identifiers.
//
//nolint:revive,stylecheck
const (
	CERTIN_COMP_NAME = iota + 4000
	CERTIN_COMP_VERSION
	CERTIN_COMP_DESCRIPTION
	CERTIN_COMP_SUPPLIER
	CERTIN_COMP_LICENSE
	CERTIN_COMP_DEPENDENCIES
	CERTIN_COMP_KNOWN_UNKNOWN
	CERTIN_COMP_HASH
	CERTIN_SBOM_AUTHOR
	CERTIN_SBOM_TIMESTAMP
	CERTIN_COMP_EXECUTABLE_PROP
	CERTIN_COMP_ARCHIVE_PROP
	CERTIN_COMP_STRUCTURED_PROP
	CERTIN_COMP_UNIQ_ID
	CERTIN_COMP_COMMENT
	// Ignored fields
	CERTIN_COMP_ORIGIN
	CERTIN_COMP_VULNERABILITIES
	CERTIN_COMP_PATCH_STATUS
	CERTIN_COMP_RELEASE_DATE
	CERTIN_COMP_EOL_DATE
	CERTIN_COMP_CRITICALITY
	CERTIN_COMP_USAGE_RESTRICTIONS
	CERTIN_COMP_COMMENTS
	CERTIN_SBOM_FREQUENCY
	CERTIN_SBOM_DEPTH
	CERTIN_SBOM_DISTRIBUTION
	CERTIN_SBOM_ACCESS_CONTROL
	CERTIN_SBOM_ACCOMMODATION
)

func certinResult(ctx context.Context, doc sbom.Document, fileName string, outFormat string, coloredOutput bool) {
	log := logger.FromContext(ctx)
	log.Debug("compliance.certinResult()")

	dtb := db.NewDB()

	// Component-level checks (12 scored fields)
	dtb.AddRecords(certinComponents(doc))

	// Document-level checks (2 scored SBOM fields + 13 ignored fields)
	dtb.AddRecord(certinSBOMAuthor(doc, nil, "doc"))
	dtb.AddRecord(certinSBOMTimestamp(doc, nil, "doc"))
	dtb.AddRecord(certinCompOrigin(doc))
	dtb.AddRecord(certinCompVulnerabilities(doc))
	dtb.AddRecord(certinCompPatchStatus(doc))
	dtb.AddRecord(certinCompReleaseDate(doc))
	dtb.AddRecord(certinCompEOLDate(doc))
	dtb.AddRecord(certinCompCriticality(doc))
	dtb.AddRecord(certinCompUsageRestrictions(doc))
	dtb.AddRecord(certinCompComments(doc))
	dtb.AddRecord(certinFrequency(doc))
	dtb.AddRecord(certinDepth(doc))
	dtb.AddRecord(certinDistribution(doc))
	dtb.AddRecord(certinAccessControl(doc))
	dtb.AddRecord(certinAccommodation(doc))

	if outFormat == "json" {
		certinJSONReport(dtb, fileName)
		return
	}
	if outFormat == "basic" {
		certinBasicReport(dtb, fileName)
		return
	}
	certinDetailedReport(dtb, fileName, coloredOutput)
}

// ============================================================================
// Component-level checks (12 scored fields)
// ============================================================================

func certinComponents(doc sbom.Document) []*db.Record {
	var records []*db.Record
	for _, comp := range doc.Components() {
		id := comp.GetID()
		if id == "" {
			id = fmt.Sprintf("comp-%s", comp.GetName())
		}
		records = append(records, certinCompName(doc, comp, id))
		records = append(records, certinCompVersion(doc, comp, id))
		records = append(records, certinCompDescription(doc, comp, id))
		records = append(records, certinCompSupplier(doc, comp, id))
		records = append(records, certinCompLicense(doc, comp, id))
		records = append(records, certinCompDependencies(doc, comp, id))
		records = append(records, certinCompKnownUnknown(doc, comp, id))
		records = append(records, certinCompHash(doc, comp, id))
		records = append(records, certinCompExecutableProp(doc, comp, id))
		records = append(records, certinCompArchiveProp(doc, comp, id))
		records = append(records, certinCompStructuredProp(doc, comp, id))
		records = append(records, certinCompUniqID(doc, comp, id))
		records = append(records, certinCompComment(doc, comp, id))
	}
	return records
}

// compName checks that a component has a non-empty name.
func certinCompName(_ sbom.Document, comp sbom.GetComponent, id string) *db.Record {
	if strings.TrimSpace(comp.GetName()) != "" {
		return db.NewRecordStmt(CERTIN_COMP_NAME, id, "compliant", 10.0, "")
	}
	return db.NewRecordStmt(CERTIN_COMP_NAME, id, "missing", 0.0, "")
}

// compVersion checks that a component has a non-empty version.
func certinCompVersion(_ sbom.Document, comp sbom.GetComponent, id string) *db.Record {
	if strings.TrimSpace(comp.GetVersion()) != "" {
		return db.NewRecordStmt(CERTIN_COMP_VERSION, id, "compliant", 10.0, "")
	}
	return db.NewRecordStmt(CERTIN_COMP_VERSION, id, "missing", 0.0, "")
}

// compDescription checks that a component has a non-empty description.
func certinCompDescription(_ sbom.Document, comp sbom.GetComponent, id string) *db.Record {
	desc := strings.TrimSpace(comp.GetDescription())
	if desc != "" && !strings.EqualFold(desc, "N/A") && !strings.EqualFold(desc, "NOASSERTION") {
		return db.NewRecordStmt(CERTIN_COMP_DESCRIPTION, id, "compliant", 10.0, "")
	}
	return db.NewRecordStmt(CERTIN_COMP_DESCRIPTION, id, "missing", 0.0, "")
}

// compSupplier checks that a component has an identifiable supplier.
func certinCompSupplier(_ sbom.Document, comp sbom.GetComponent, id string) *db.Record {
	s := comp.Suppliers()
	if s == nil || s.IsAbsent() {
		return db.NewRecordStmt(CERTIN_COMP_SUPPLIER, id, "missing", 0.0, "")
	}

	name := strings.TrimSpace(s.GetName())
	if strings.EqualFold(name, "NOASSERTION") || strings.EqualFold(name, "NONE") {
		return db.NewRecordStmt(CERTIN_COMP_SUPPLIER, id, "rejected-placeholder", 0.0, "")
	}

	// Reject SPDX 3.0 parser copies
	if mfr := comp.Manufacturer(); mfr != nil && !mfr.IsAbsent() {
		if strings.EqualFold(name, strings.TrimSpace(mfr.GetName())) {
			return db.NewRecordStmt(CERTIN_COMP_SUPPLIER, id, "rejected-originator-copy", 0.0, "")
		}
	}

	if name != "" {
		return db.NewRecordStmt(CERTIN_COMP_SUPPLIER, id, "compliant", 10.0, "")
	}
	for _, c := range s.GetContacts() {
		if strings.TrimSpace(c.GetEmail()) != "" {
			return db.NewRecordStmt(CERTIN_COMP_SUPPLIER, id, "compliant", 10.0, "")
		}
	}
	return db.NewRecordStmt(CERTIN_COMP_SUPPLIER, id, "missing", 0.0, "")
}

// compLicense checks that a component has a declared or concluded license.
func certinCompLicense(_ sbom.Document, comp sbom.GetComponent, id string) *db.Record {
	var have bool
	for _, l := range comp.ConcludedLicenses() {
		if l == nil {
			continue
		}
		if s := strings.TrimSpace(l.ShortID()); s != "" && s != "NONE" && s != "NOASSERTION" {
			have = true
			break
		}
	}
	if !have {
		for _, l := range comp.DeclaredLicenses() {
			if l == nil {
				continue
			}
			if s := strings.TrimSpace(l.ShortID()); s != "" && s != "NONE" && s != "NOASSERTION" {
				have = true
				break
			}
		}
	}
	if have {
		return db.NewRecordStmt(CERTIN_COMP_LICENSE, id, "compliant", 10.0, "")
	}
	return db.NewRecordStmt(CERTIN_COMP_LICENSE, id, "missing", 0.0, "")
}

// compDependencies checks structural completeness of the dependency graph.
func certinCompDependencies(doc sbom.Document, comp sbom.GetComponent, id string) *db.Record {
	primary := doc.PrimaryComp()
	if !primary.IsPresent() {
		return db.NewRecordStmt(CERTIN_COMP_DEPENDENCIES, id, "missing-primary", 0.0, "")
	}

	rels := doc.GetRelationships()
	if len(rels) == 0 {
		return db.NewRecordStmt(CERTIN_COMP_DEPENDENCIES, id, "missing-relationships", 0.0, "")
	}

	componentMap := make(map[string]sbom.GetComponent)
	for _, c := range doc.Components() {
		componentMap[c.GetID()] = c
	}
	for _, f := range doc.Files() {
		componentMap[f.GetID()] = f
	}
	componentMap[primary.GetID()] = primary.Component()

	for _, r := range rels {
		if r.GetType() == "DESCRIBES" {
			continue
		}
		if _, ok := componentMap[r.GetFrom()]; !ok {
			return db.NewRecordStmt(CERTIN_COMP_DEPENDENCIES, id, "broken-source-ref", 0.0, "")
		}
		if _, ok := componentMap[r.GetTo()]; !ok {
			return db.NewRecordStmt(CERTIN_COMP_DEPENDENCIES, id, "broken-target-ref", 0.0, "")
		}
	}

	visited := make(map[string]bool)
	var dfs func(string)
	dfs = func(cid string) {
		if visited[cid] {
			return
		}
		visited[cid] = true
		for _, rel := range doc.GetOutgoingRelations(cid) {
			if rel.GetType() == "DEPENDS_ON" || rel.GetType() == "CONTAINS" {
				dfs(rel.GetTo())
			}
		}
	}
	dfs(primary.GetID())

	if visited[comp.GetID()] {
		return db.NewRecordStmt(CERTIN_COMP_DEPENDENCIES, id, "compliant", 10.0, "")
	}
	return db.NewRecordStmt(CERTIN_COMP_DEPENDENCIES, id, "not-reachable-from-primary", 0.0, "")
}

// compKnownUnknown checks explicit completeness declaration.
func certinCompKnownUnknown(doc sbom.Document, comp sbom.GetComponent, id string) *db.Record {
	_ = comp
	spec := strings.TrimSpace(strings.ToLower(doc.Spec().GetSpecType()))
	ver := strings.TrimSpace(doc.Spec().GetVersion())

	switch spec {
	case string(sbom.SBOMSpecCDX):
		compositions := doc.Composition()
		have := lo.CountBy(compositions, func(c sbom.GetComposition) bool {
			agg := strings.TrimSpace(string(c.Aggregate()))
			return agg != "" && (agg == "complete" || agg == "incomplete" || agg == "unknown")
		})
		if have > 0 {
			return db.NewRecordStmt(CERTIN_COMP_KNOWN_UNKNOWN, id, "compliant", 10.0, "")
		}
		return db.NewRecordStmt(CERTIN_COMP_KNOWN_UNKNOWN, id, "missing-declaration", 0.0, "")

	case string(sbom.SBOMSpecSPDX):
		if strings.HasPrefix(ver, "3.") {
			rels := doc.GetRelationships()
			have := lo.CountBy(rels, func(r sbom.GetRelationship) bool {
				return strings.TrimSpace(r.GetCompleteness()) != ""
			})
			if have > 0 {
				return db.NewRecordStmt(CERTIN_COMP_KNOWN_UNKNOWN, id, "compliant", 10.0, "")
			}
			return db.NewRecordStmt(CERTIN_COMP_KNOWN_UNKNOWN, id, "missing-declaration", 0.0, "")
		}
		return db.NewRecordStmtAdditional(CERTIN_COMP_KNOWN_UNKNOWN, id, "SPDX-2.x-no-native-field", 0.0, true)

	default:
		return db.NewRecordStmt(CERTIN_COMP_KNOWN_UNKNOWN, id, "unknown-spec", 0.0, "")
	}
}

// compHash checks that a component has a cryptographic hash.
func certinCompHash(_ sbom.Document, comp sbom.GetComponent, id string) *db.Record {
	for _, c := range comp.GetChecksums() {
		algo := strings.TrimSpace(c.GetAlgo())
		content := strings.TrimSpace(c.GetContent())
		if algo != "" && content != "" {
			return db.NewRecordStmt(CERTIN_COMP_HASH, id, "compliant", 10.0, "")
		}
	}
	for _, h := range comp.DistributionArtifact().GetHashes() {
		algo := strings.TrimSpace(h.GetAlgo())
		content := strings.TrimSpace(h.GetContent())
		if algo != "" && content != "" {
			return db.NewRecordStmt(CERTIN_COMP_HASH, id, "compliant", 10.0, "")
		}
	}
	return db.NewRecordStmt(CERTIN_COMP_HASH, id, "missing", 0.0, "")
}

// sbomAuthor checks that the SBOM has an identifiable author.
func certinSBOMAuthor(doc sbom.Document, _ sbom.GetComponent, id string) *db.Record {
	auths := doc.Authors()
	if len(auths) == 0 {
		return db.NewRecordStmt(CERTIN_SBOM_AUTHOR, id, "missing", 0.0, "")
	}
	for _, a := range auths {
		if strings.TrimSpace(a.GetName()) != "" {
			return db.NewRecordStmt(CERTIN_SBOM_AUTHOR, id, "compliant", 10.0, "")
		}
	}
	return db.NewRecordStmt(CERTIN_SBOM_AUTHOR, id, "missing", 0.0, "")
}

// sbomTimestamp checks that the SBOM has a creation timestamp.
func certinSBOMTimestamp(doc sbom.Document, _ sbom.GetComponent, id string) *db.Record {
	if strings.TrimSpace(doc.Spec().GetCreationTimestamp()) != "" {
		return db.NewRecordStmt(CERTIN_SBOM_TIMESTAMP, id, "compliant", 10.0, "")
	}
	return db.NewRecordStmt(CERTIN_SBOM_TIMESTAMP, id, "missing", 0.0, "")
}

// compExecutableProp checks that components declare executable/non-executable.
// Logical components (no filename) are exempt.
func certinCompExecutableProp(_ sbom.Document, comp sbom.GetComponent, id string) *db.Record {
	if !hasFilename(comp) {
		return db.NewRecordStmtAdditional(CERTIN_COMP_EXECUTABLE_PROP, id, "exempt-logical-component", 10.0, true)
	}
	da := comp.DistributionArtifact()
	if !da.IsExecDeclared() {
		return db.NewRecordStmt(CERTIN_COMP_EXECUTABLE_PROP, id, "not-declared", 0.0, "")
	}
	if da.IsExecutable() {
		return db.NewRecordStmt(CERTIN_COMP_EXECUTABLE_PROP, id, "executable", 10.0, "")
	}
	return db.NewRecordStmt(CERTIN_COMP_EXECUTABLE_PROP, id, "non-executable", 10.0, "")
}

// compArchiveProp checks that components declare archive/no-archive.
// Logical components (no filename) are exempt.
func certinCompArchiveProp(_ sbom.Document, comp sbom.GetComponent, id string) *db.Record {
	if !hasFilename(comp) {
		return db.NewRecordStmtAdditional(CERTIN_COMP_ARCHIVE_PROP, id, "exempt-logical-component", 10.0, true)
	}
	da := comp.DistributionArtifact()
	if !da.IsArchDeclared() {
		return db.NewRecordStmt(CERTIN_COMP_ARCHIVE_PROP, id, "not-declared", 0.0, "")
	}
	if da.IsArchive() {
		return db.NewRecordStmt(CERTIN_COMP_ARCHIVE_PROP, id, "archive", 10.0, "")
	}
	return db.NewRecordStmt(CERTIN_COMP_ARCHIVE_PROP, id, "no-archive", 10.0, "")
}

// compStructuredProp checks that components declare structured/unstructured.
// Logical components (no filename) are exempt.
func certinCompStructuredProp(_ sbom.Document, comp sbom.GetComponent, id string) *db.Record {
	if !hasFilename(comp) {
		return db.NewRecordStmtAdditional(CERTIN_COMP_STRUCTURED_PROP, id, "exempt-logical-component", 10.0, true)
	}
	da := comp.DistributionArtifact()
	if !da.IsStructDeclared() {
		return db.NewRecordStmt(CERTIN_COMP_STRUCTURED_PROP, id, "not-declared", 0.0, "")
	}
	if da.IsStructured() {
		return db.NewRecordStmt(CERTIN_COMP_STRUCTURED_PROP, id, "structured", 10.0, "")
	}
	return db.NewRecordStmt(CERTIN_COMP_STRUCTURED_PROP, id, "unstructured", 10.0, "")
}

// compUniqID checks that a component has at least one unique identifier.
// SPDXID is an internal SBOM reference, not an interoperability identifier.
func certinCompUniqID(_ sbom.Document, comp sbom.GetComponent, id string) *db.Record {
	if len(comp.GetPurls()) > 0 || len(comp.GetCpes()) > 0 || len(comp.Swids()) > 0 {
		return db.NewRecordStmt(CERTIN_COMP_UNIQ_ID, id, "compliant", 10.0, "")
	}
	return db.NewRecordStmt(CERTIN_COMP_UNIQ_ID, id, "missing", 0.0, "")
}

// compComment checks that a component has a non-empty comment or note.
// CycloneDX has no standard per-component comment field, so this field
// is treated as optional for CDX.
func certinCompComment(doc sbom.Document, comp sbom.GetComponent, id string) *db.Record {
	spec := strings.TrimSpace(strings.ToLower(doc.Spec().GetSpecType()))
	if spec == string(sbom.SBOMSpecCDX) {
		return db.NewRecordStmtAdditional(CERTIN_COMP_COMMENT, id, "no-cyclonedx-per-component-comment-field", 0.0, true)
	}
	comment := strings.TrimSpace(comp.GetComment())
	if comment != "" && !strings.EqualFold(comment, "N/A") && !strings.EqualFold(comment, "NOASSERTION") {
		return db.NewRecordStmt(CERTIN_COMP_COMMENT, id, "compliant", 10.0, "")
	}
	return db.NewRecordStmt(CERTIN_COMP_COMMENT, id, "missing", 0.0, "")
}

// ============================================================================
// Ignored fields (shown for awareness, do not affect score)
// ============================================================================

func certinCompOrigin(_ sbom.Document) *db.Record {
	return db.NewRecordStmtAdditional(CERTIN_COMP_ORIGIN, "doc", "not-supported-by-sbom-formats", 0.0, true)
}

func certinCompVulnerabilities(_ sbom.Document) *db.Record {
	return db.NewRecordStmtAdditional(CERTIN_COMP_VULNERABILITIES, "doc", "requires-external-cve-vex-lookup", 0.0, true)
}

func certinCompPatchStatus(_ sbom.Document) *db.Record {
	return db.NewRecordStmtAdditional(CERTIN_COMP_PATCH_STATUS, "doc", "process-metadata-not-sbom-field", 0.0, true)
}

func certinCompReleaseDate(_ sbom.Document) *db.Record {
	return db.NewRecordStmtAdditional(CERTIN_COMP_RELEASE_DATE, "doc", "no-standard-sbom-field", 0.0, true)
}

func certinCompEOLDate(_ sbom.Document) *db.Record {
	return db.NewRecordStmtAdditional(CERTIN_COMP_EOL_DATE, "doc", "no-standard-sbom-field", 0.0, true)
}

func certinCompCriticality(_ sbom.Document) *db.Record {
	return db.NewRecordStmtAdditional(CERTIN_COMP_CRITICALITY, "doc", "organizational-classification-not-sbom-field", 0.0, true)
}

func certinCompUsageRestrictions(_ sbom.Document) *db.Record {
	return db.NewRecordStmtAdditional(CERTIN_COMP_USAGE_RESTRICTIONS, "doc", "governance-metadata-not-sbom-field", 0.0, true)
}

func certinCompComments(_ sbom.Document) *db.Record {
	return db.NewRecordStmtAdditional(CERTIN_COMP_COMMENTS, "doc", "scored-per-component-for-spdx", 0.0, true)
}

func certinFrequency(_ sbom.Document) *db.Record {
	return db.NewRecordStmtAdditional(CERTIN_SBOM_FREQUENCY, "doc", "process-attribute-not-sbom-field", 0.0, true)
}

func certinDepth(_ sbom.Document) *db.Record {
	return db.NewRecordStmtAdditional(CERTIN_SBOM_DEPTH, "doc", "generator-configuration-not-sbom-field", 0.0, true)
}

func certinDistribution(_ sbom.Document) *db.Record {
	return db.NewRecordStmtAdditional(CERTIN_SBOM_DISTRIBUTION, "doc", "operational-procedure-not-sbom-field", 0.0, true)
}

func certinAccessControl(_ sbom.Document) *db.Record {
	return db.NewRecordStmtAdditional(CERTIN_SBOM_ACCESS_CONTROL, "doc", "governance-attribute-not-sbom-field", 0.0, true)
}

func certinAccommodation(_ sbom.Document) *db.Record {
	return db.NewRecordStmtAdditional(CERTIN_SBOM_ACCOMMODATION, "doc", "process-policy-attribute-not-sbom-field", 0.0, true)
}

// hasFilename returns true if the component has a non-empty filename.
func hasFilename(c sbom.GetComponent) bool {
	fn := strings.TrimSpace(c.GetFilename())
	return fn != ""
}
