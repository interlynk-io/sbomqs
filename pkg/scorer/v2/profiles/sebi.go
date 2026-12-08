// Copyright 2025 Interlynk.io
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package profiles

import (
	"strings"

	"github.com/interlynk-io/sbomqs/v2/pkg/sbom"
	"github.com/interlynk-io/sbomqs/v2/pkg/scorer/v2/catalog"
	"github.com/interlynk-io/sbomqs/v2/pkg/scorer/v2/common"
	"github.com/interlynk-io/sbomqs/v2/pkg/scorer/v2/formulae"
	"github.com/samber/lo"
)

// ---- SEBI CSCRF §4 Scored Fields -------------------------------------------

// SEBICompLicense checks that components have a declared or concluded license.
// sbomqs prefers concluded license, falling back to declared license.
func SEBICompLicense(doc sbom.Document) catalog.ProfFeatScore {
	comps := doc.Components()
	if len(comps) == 0 {
		return formulae.ScoreProfNA(true)
	}

	have := lo.CountBy(comps, func(c sbom.GetComponent) bool {
		// Prefer concluded, fallback to declared
		if common.ComponentHasAnyConcluded(c) {
			return true
		}
		return common.ComponentHasAnyDeclared(c)
	})

	return formulae.ScoreProfFull(have, len(comps), false)
}

// SEBICompSupplier checks that components have an identifiable supplier.
// SEBI specifically asks for "Name of the supplier", not originator or manufacturer.
// The supplier must have a name or a valid email; URLs alone are not sufficient.
func SEBICompSupplier(doc sbom.Document) catalog.ProfFeatScore {
	comps := doc.Components()
	if len(comps) == 0 {
		return formulae.ScoreProfNA(true)
	}

	have := lo.CountBy(comps, func(c sbom.GetComponent) bool {
		supplier := c.Suppliers()
		if supplier == nil || supplier.IsAbsent() {
			return false
		}
		// Reject placeholder values
		name := strings.TrimSpace(supplier.GetName())
		if strings.EqualFold(name, "NOASSERTION") || strings.EqualFold(name, "NONE") {
			return false
		}

		// SPDX 3.0 parser copies originatedBy (manufacturer) to Supplier when
		// suppliedBy is absent. SEBI requires explicit supplier — reject copies.
		mfr := c.Manufacturer()
		if mfr != nil && !mfr.IsAbsent() {
			if strings.EqualFold(name, strings.TrimSpace(mfr.GetName())) {
				// Supplier name identical to manufacturer → copied from originator
				return false
			}
		}

		// Name is primary; email is accepted as machine-readable identifier
		if name != "" {
			return true
		}
		for _, contact := range supplier.GetContacts() {
			if strings.TrimSpace(contact.GetEmail()) != "" {
				return true
			}
		}
		return false
	})

	return formulae.ScoreProfFull(have, len(comps), false)
}

// SEBIDependencies checks the structural completeness of the dependency graph:
// whether dependencies are declared, all references resolve to actual components,
// and the graph is reachable from the primary component.
func SEBIDependencies(doc sbom.Document) catalog.ProfFeatScore {
	primary := doc.PrimaryComp()
	if !primary.IsPresent() {
		return catalog.ProfFeatScore{
			Score:  0.0,
			Desc:   "Primary component is missing",
			Ignore: false,
		}
	}

	rels := doc.GetRelationships()
	if len(rels) == 0 {
		return catalog.ProfFeatScore{
			Score:  0.0,
			Desc:   "Dependency information is missing",
			Ignore: false,
		}
	}

	// Build component map for validation
	componentMap := make(map[string]sbom.GetComponent)
	for _, c := range doc.Components() {
		componentMap[c.GetID()] = c
	}
	for _, f := range doc.Files() {
		componentMap[f.GetID()] = f
	}
	componentMap[primary.GetID()] = primary.Component()

	// Validate all relationships reference valid components
	for _, r := range rels {
		if r.GetType() == "DESCRIBES" {
			continue
		}
		if _, ok := componentMap[r.GetFrom()]; !ok {
			return catalog.ProfFeatScore{
				Score:  0.0,
				Desc:   "Broken dependency: source ref points to undefined component",
				Ignore: false,
			}
		}
		if _, ok := componentMap[r.GetTo()]; !ok {
			return catalog.ProfFeatScore{
				Score:  0.0,
				Desc:   "Broken dependency: target ref points to undefined component",
				Ignore: false,
			}
		}
	}

	// Recursive traversal to verify reachability from primary.
	// A leaf primary (no outgoing DEPENDS_ON/CONTAINS) is valid —
	// "all its transitive dependencies" is vacuously complete.
	visited := make(map[string]bool)
	var dfs func(string)
	dfs = func(id string) {
		if visited[id] {
			return
		}
		visited[id] = true
		for _, rel := range doc.GetOutgoingRelations(id) {
			if rel.GetType() == "DEPENDS_ON" || rel.GetType() == "CONTAINS" {
				dfs(rel.GetTo())
			}
		}
	}
	dfs(primary.GetID())

	// Count reachable components (files excluded — they are leaf nodes linked via
	// non-dependency relationships and should not affect dependency scoring).
	comps := doc.Components()
	total := len(comps)
	if total == 0 {
		return formulae.ScoreProfNA(true)
	}

	reachable := 0
	for _, c := range comps {
		if visited[c.GetID()] {
			reachable++
		}
	}

	return formulae.ScoreProfFull(reachable, total, false)
}

// SEBICompHash checks that components have a cryptographic hash.
// For SPDX 3.0, hashes are on distribution artifacts (software_File.verifiedUsing)
// linked via hasDistributionArtifact; for SPDX 2.x and CDX they are on the component.
func SEBICompHash(doc sbom.Document) catalog.ProfFeatScore {
	comps := doc.Components()
	if len(comps) == 0 {
		return formulae.ScoreProfNA(true)
	}

	have := lo.CountBy(comps, func(c sbom.GetComponent) bool {
		// Check 1: direct component checksums (SPDX 2.x, CDX)
		if common.HasAnyChecksum(c) {
			return true
		}
		// Check 2: distribution artifact hashes (SPDX 3.0)
		for _, h := range c.DistributionArtifact().GetHashes() {
			algo := common.NormalizeAlgoName(h.GetAlgo())
			content := strings.TrimSpace(h.GetContent())
			if content != "" && (common.IsWeakChecksum(algo) || common.IsStrongChecksum(algo)) {
				return true
			}
		}
		return false
	})

	return formulae.ScoreProfFull(have, len(comps), false)
}

// SEBIKnownUnknown checks that the SBOM explicitly declares dependency completeness.
// SEBI requires producers to acknowledge when the dependency graph is incomplete.
//
// SPDX 2.x: no native field — completeness is implicit (assumed complete if relationships exist).
// SPDX 3.0: Relationship.completeness field.
// CycloneDX: compositions[].aggregate field.
func SEBIKnownUnknown(doc sbom.Document) catalog.ProfFeatScore {
	spec := strings.TrimSpace(strings.ToLower(doc.Spec().GetSpecType()))
	ver := strings.TrimSpace(doc.Spec().GetVersion())

	switch spec {
	case string(sbom.SBOMSpecCDX):
		compositions := doc.Composition()
		if len(compositions) > 0 {
			// Check if any composition declares completeness (complete, incomplete, or unknown)
			haveDeclaration := lo.CountBy(compositions, func(comp sbom.GetComposition) bool {
				agg := strings.TrimSpace(string(comp.Aggregate()))
				return agg != "" && (agg == "complete" || agg == "incomplete" || agg == "unknown")
			})
			if haveDeclaration > 0 {
				return formulae.ScoreSBOMProfFull("completeness declared", false)
			}
			return formulae.ScoreSBOMProfMissingNA("completeness declaration", false)
		}
		return formulae.ScoreSBOMProfMissingNA("completeness declaration", false)

	case string(sbom.SBOMSpecSPDX):
		if strings.HasPrefix(ver, "3.") {
			// SPDX 3.0: check per-Relationship completeness
			rels := doc.GetRelationships()
			if len(rels) > 0 {
				haveDeclaration := lo.CountBy(rels, func(r sbom.GetRelationship) bool {
					return strings.TrimSpace(r.GetCompleteness()) != ""
				})
				if haveDeclaration > 0 {
					return formulae.ScoreSBOMProfFull("completeness declared", false)
				}
				return formulae.ScoreSBOMProfMissingNA("completeness declaration", false)
			}
			return formulae.ScoreSBOMProfMissingNA("completeness declaration", false)
		}
		// SPDX 2.x: no native completeness field. There is no standard way for a
		// producer to declare whether the dependency graph is complete, incomplete,
		// or unknown. Without an explicit declaration, sbomqs cannot evaluate
		// honesty about coverage — only structural integrity (see SEBIDependencies).
		// Therefore this field is ignored for SPDX 2.x.
		return catalog.ProfFeatScore{
			Score:  0.0,
			Desc:   "SPDX 2.x does not provide a standard field for dependency completeness declarations",
			Ignore: true,
		}

	default:
		return catalog.ProfFeatScore{
			Score:  formulae.BooleanScore(false),
			Desc:   formulae.UnknownSpec(),
			Ignore: true,
		}
	}
}

// ─── SEBI CSCRF §4 Ignored Fields ────────────────────────────────────────────

// SEBICompEncryption is ignored because no standard SBOM format provides a
// field for "encryption used" on arbitrary software components.
func SEBICompEncryption(_ sbom.Document) catalog.ProfFeatScore {
	return catalog.ProfFeatScore{
		Score:  0.0,
		Desc:   "Not supported by SPDX/CycloneDX — no standard field for encryption status",
		Ignore: true,
	}
}

// SEBIUpdateFrequency is ignored because SBOM formats do not provide a field
// for "frequency of updates" (process metadata, not SBOM content).
func SEBIUpdateFrequency(_ sbom.Document) catalog.ProfFeatScore {
	return catalog.ProfFeatScore{
		Score:  0.0,
		Desc:   "Not supported by SPDX/CycloneDX — no standard field for update frequency",
		Ignore: true,
	}
}

// SEBIAccessControl is ignored because SBOM formats do not provide a field
// for "access control" (governance metadata, not SBOM content).
func SEBIAccessControl(_ sbom.Document) catalog.ProfFeatScore {
	return catalog.ProfFeatScore{
		Score:  0.0,
		Desc:   "Not supported by SPDX/CycloneDX — no standard field for access control",
		Ignore: true,
	}
}

// SEBIErrorHandling is ignored because SBOM formats do not provide a field
// for "methods for accommodating occasional incidental errors".
func SEBIErrorHandling(_ sbom.Document) catalog.ProfFeatScore {
	return catalog.ProfFeatScore{
		Score:  0.0,
		Desc:   "Not supported by SPDX/CycloneDX — no standard field for error-handling methods",
		Ignore: true,
	}
}
