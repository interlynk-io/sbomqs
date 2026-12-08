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

// SEBI CSCRF compliance check identifiers.
//
//nolint:revive,stylecheck
const (
	SEBI_COMP_LICENSE = iota + 3000
	SEBI_COMP_SUPPLIER
	SEBI_COMP_DEPENDENCIES
	SEBI_COMP_HASH
	SEBI_COMP_KNOWN_UNKNOWN
	SEBI_COMP_ENCRYPTION
	SEBI_SBOM_UPDATE_FREQUENCY
	SEBI_SBOM_ACCESS_CONTROL
	SEBI_SBOM_ERROR_HANDLING
)

func sebiResult(ctx context.Context, doc sbom.Document, fileName string, outFormat string, coloredOutput bool) {
	log := logger.FromContext(ctx)
	log.Debug("compliance.sebiResult()")

	dtb := db.NewDB()

	// Component-level checks (5 scored fields)
	dtb.AddRecords(sebiComponents(doc))

	// Document-level checks (ignored fields — shown for awareness)
	dtb.AddRecord(sebiCompEncryption(doc))
	dtb.AddRecord(sebiUpdateFrequency(doc))
	dtb.AddRecord(sebiAccessControl(doc))
	dtb.AddRecord(sebiErrorHandling(doc))

	if outFormat == "json" {
		sebiJSONReport(dtb, fileName)
		return
	}
	if outFormat == "basic" {
		sebiBasicReport(dtb, fileName)
		return
	}
	sebiDetailedReport(dtb, fileName, coloredOutput)
}

// ============================================================================
// Component-level checks
// ============================================================================

func sebiComponents(doc sbom.Document) []*db.Record {
	var records []*db.Record
	for _, comp := range doc.Components() {
		id := comp.GetID()
		if id == "" {
			id = fmt.Sprintf("comp-%s", comp.GetName())
		}
		records = append(records, sebiCompLicense(doc, comp, id))
		records = append(records, sebiCompSupplier(doc, comp, id))
		records = append(records, sebiCompDependencies(doc, comp, id))
		records = append(records, sebiCompHash(doc, comp, id))
		records = append(records, sebiCompKnownUnknown(doc, comp, id))
	}
	return records
}

// sebiCompLicense checks that a component has a declared or concluded license.
func sebiCompLicense(_ sbom.Document, comp sbom.GetComponent, id string) *db.Record {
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
		return db.NewRecordStmt(SEBI_COMP_LICENSE, id, "compliant", 10.0, "")
	}
	return db.NewRecordStmt(SEBI_COMP_LICENSE, id, "missing", 0.0, "")
}

// sebiCompSupplier checks that a component has an identifiable supplier.
// Strict: no originator/manufacturer fallback; rejects NOASSERTION/NONE.
func sebiCompSupplier(_ sbom.Document, comp sbom.GetComponent, id string) *db.Record {
	s := comp.Suppliers()
	if s == nil || s.IsAbsent() {
		return db.NewRecordStmt(SEBI_COMP_SUPPLIER, id, "missing", 0.0, "")
	}

	name := strings.TrimSpace(s.GetName())
	if strings.EqualFold(name, "NOASSERTION") || strings.EqualFold(name, "NONE") {
		return db.NewRecordStmt(SEBI_COMP_SUPPLIER, id, "rejected-placeholder", 0.0, "")
	}

	// Reject SPDX 3.0 parser copies
	if mfr := comp.Manufacturer(); mfr != nil && !mfr.IsAbsent() {
		if strings.EqualFold(name, strings.TrimSpace(mfr.GetName())) {
			return db.NewRecordStmt(SEBI_COMP_SUPPLIER, id, "rejected-originator-copy", 0.0, "")
		}
	}

	if name != "" {
		return db.NewRecordStmt(SEBI_COMP_SUPPLIER, id, "compliant", 10.0, "")
	}
	for _, c := range s.GetContacts() {
		if strings.TrimSpace(c.GetEmail()) != "" {
			return db.NewRecordStmt(SEBI_COMP_SUPPLIER, id, "compliant", 10.0, "")
		}
	}
	return db.NewRecordStmt(SEBI_COMP_SUPPLIER, id, "missing", 0.0, "")
}

// sebiCompDependencies checks structural completeness of the dependency graph.
func sebiCompDependencies(doc sbom.Document, comp sbom.GetComponent, id string) *db.Record {
	primary := doc.PrimaryComp()
	if !primary.IsPresent() {
		return db.NewRecordStmt(SEBI_COMP_DEPENDENCIES, id, "missing-primary", 0.0, "")
	}

	rels := doc.GetRelationships()
	if len(rels) == 0 {
		return db.NewRecordStmt(SEBI_COMP_DEPENDENCIES, id, "missing-relationships", 0.0, "")
	}

	// Build component map
	componentMap := make(map[string]sbom.GetComponent)
	for _, c := range doc.Components() {
		componentMap[c.GetID()] = c
	}
	for _, f := range doc.Files() {
		componentMap[f.GetID()] = f
	}
	componentMap[primary.GetID()] = primary.Component()

	// Validate relationships
	for _, r := range rels {
		if r.GetType() == "DESCRIBES" {
			continue
		}
		if _, ok := componentMap[r.GetFrom()]; !ok {
			return db.NewRecordStmt(SEBI_COMP_DEPENDENCIES, id, "broken-source-ref", 0.0, "")
		}
		if _, ok := componentMap[r.GetTo()]; !ok {
			return db.NewRecordStmt(SEBI_COMP_DEPENDENCIES, id, "broken-target-ref", 0.0, "")
		}
	}

	// Reachability from primary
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
		return db.NewRecordStmt(SEBI_COMP_DEPENDENCIES, id, "compliant", 10.0, "")
	}
	return db.NewRecordStmt(SEBI_COMP_DEPENDENCIES, id, "not-reachable-from-primary", 0.0, "")
}

// sebiCompHash checks that a component has a cryptographic hash.
func sebiCompHash(_ sbom.Document, comp sbom.GetComponent, id string) *db.Record {
	for _, c := range comp.GetChecksums() {
		algo := strings.TrimSpace(c.GetAlgo())
		content := strings.TrimSpace(c.GetContent())
		if algo != "" && content != "" {
			return db.NewRecordStmt(SEBI_COMP_HASH, id, "compliant", 10.0, "")
		}
	}
	for _, h := range comp.DistributionArtifact().GetHashes() {
		algo := strings.TrimSpace(h.GetAlgo())
		content := strings.TrimSpace(h.GetContent())
		if algo != "" && content != "" {
			return db.NewRecordStmt(SEBI_COMP_HASH, id, "compliant", 10.0, "")
		}
	}
	return db.NewRecordStmt(SEBI_COMP_HASH, id, "missing", 0.0, "")
}

// sebiCompKnownUnknown checks explicit completeness declaration.
// SPDX 2.3: no native field → Ignore.
func sebiCompKnownUnknown(doc sbom.Document, comp sbom.GetComponent, id string) *db.Record {
	_ = comp // per-component ID only; completeness is document-level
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
			return db.NewRecordStmt(SEBI_COMP_KNOWN_UNKNOWN, id, "compliant", 10.0, "")
		}
		return db.NewRecordStmt(SEBI_COMP_KNOWN_UNKNOWN, id, "missing-declaration", 0.0, "")

	case string(sbom.SBOMSpecSPDX):
		if strings.HasPrefix(ver, "3.") {
			rels := doc.GetRelationships()
			have := lo.CountBy(rels, func(r sbom.GetRelationship) bool {
				return strings.TrimSpace(r.GetCompleteness()) != ""
			})
			if have > 0 {
				return db.NewRecordStmt(SEBI_COMP_KNOWN_UNKNOWN, id, "compliant", 10.0, "")
			}
			return db.NewRecordStmt(SEBI_COMP_KNOWN_UNKNOWN, id, "missing-declaration", 0.0, "")
		}
		// SPDX 2.x: no native field → marked as ignored in compliance model
		return db.NewRecordStmtAdditional(SEBI_COMP_KNOWN_UNKNOWN, id, "SPDX-2.x-no-native-field", 0.0, true)

	default:
		return db.NewRecordStmt(SEBI_COMP_KNOWN_UNKNOWN, id, "unknown-spec", 0.0, "")
	}
}

// ============================================================================
// Ignored fields (shown for awareness, do not affect score)
// ============================================================================

func sebiCompEncryption(_ sbom.Document) *db.Record {
	return db.NewRecordStmtAdditional(SEBI_COMP_ENCRYPTION, "doc", "not-supported-by-sbom-formats", 0.0, true)
}

func sebiUpdateFrequency(_ sbom.Document) *db.Record {
	return db.NewRecordStmtAdditional(SEBI_SBOM_UPDATE_FREQUENCY, "doc", "process-metadata-not-sbom-field", 0.0, true)
}

func sebiAccessControl(_ sbom.Document) *db.Record {
	return db.NewRecordStmtAdditional(SEBI_SBOM_ACCESS_CONTROL, "doc", "governance-metadata-not-sbom-field", 0.0, true)
}

func sebiErrorHandling(_ sbom.Document) *db.Record {
	return db.NewRecordStmtAdditional(SEBI_SBOM_ERROR_HANDLING, "doc", "process-policy-not-sbom-field", 0.0, true)
}
