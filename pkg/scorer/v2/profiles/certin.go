// Copyright 2026 Interlynk.io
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
	"fmt"
	"strings"
	"time"

	"github.com/interlynk-io/sbomqs/v2/pkg/sbom"
	"github.com/interlynk-io/sbomqs/v2/pkg/scorer/v2/catalog"
	"github.com/interlynk-io/sbomqs/v2/pkg/scorer/v2/common"
	"github.com/interlynk-io/sbomqs/v2/pkg/scorer/v2/formulae"
	"github.com/samber/lo"
)

// certinComponentScore returns a standard proportional score with a human-readable
// description for component-level CERT-In fields. Mirrors sebiComponentScore.
func certinComponentScore(valid, total int, fieldLabel string) catalog.ProfFeatScore {
	if total == 0 {
		return formulae.ScoreProfNA(true)
	}
	if valid == total {
		return catalog.ProfFeatScore{
			Score: 10.0,
			Desc:  fmt.Sprintf("%s declared for all components", fieldLabel),
		}
	}
	if valid > 0 {
		return catalog.ProfFeatScore{
			Score: formulae.PerComponentScore(valid, total),
			Desc:  fmt.Sprintf("%d/%d components declare %s", valid, total, fieldLabel),
		}
	}
	return catalog.ProfFeatScore{
		Score: 0.0,
		Desc:  fmt.Sprintf("no components declare %s", fieldLabel),
	}
}

// hasFilename returns true if the component has a non-empty filename
// (distribution artifact present). Used for logical component exemption.
func hasFilename(c sbom.GetComponent) bool {
	fn := strings.TrimSpace(c.GetFilename())
	return fn != ""
}

// ---- CERT-In v2.0 Scored Fields (14 total) ---------------------------------

// CertInCompName checks that components have a non-empty name.
func CertInCompName(doc sbom.Document) catalog.ProfFeatScore {
	comps := doc.Components()
	if len(comps) == 0 {
		return formulae.ScoreProfNA(true)
	}
	have := lo.CountBy(comps, func(c sbom.GetComponent) bool {
		return strings.TrimSpace(c.GetName()) != ""
	})
	return certinComponentScore(have, len(comps), "name")
}

// CertInCompVersion checks that components have a non-empty version.
func CertInCompVersion(doc sbom.Document) catalog.ProfFeatScore {
	comps := doc.Components()
	if len(comps) == 0 {
		return formulae.ScoreProfNA(true)
	}
	have := lo.CountBy(comps, func(c sbom.GetComponent) bool {
		return strings.TrimSpace(c.GetVersion()) != ""
	})
	return certinComponentScore(have, len(comps), "version")
}

// CertInCompDescription checks that components have a non-empty description.
func CertInCompDescription(doc sbom.Document) catalog.ProfFeatScore {
	comps := doc.Components()
	have := lo.CountBy(comps, func(c sbom.GetComponent) bool {
		desc := strings.TrimSpace(c.GetDescription())
		return desc != "" && !strings.EqualFold(desc, "N/A") && !strings.EqualFold(desc, "NOASSERTION")
	})
	return certinComponentScore(have, len(comps), "description")
}

// CertInCompSupplier checks that components have an identifiable supplier.
// Strict: no originator/manufacturer fallback; rejects NOASSERTION/NONE.
func CertInCompSupplier(doc sbom.Document) catalog.ProfFeatScore {
	comps := doc.Components()
	have := lo.CountBy(comps, func(c sbom.GetComponent) bool {
		supplier := c.Suppliers()
		if supplier == nil || supplier.IsAbsent() {
			return false
		}
		name := strings.TrimSpace(supplier.GetName())
		if strings.EqualFold(name, "NOASSERTION") || strings.EqualFold(name, "NONE") {
			return false
		}
		// Reject SPDX 3.0 parser copies (originatedBy copied to Supplier)
		mfr := c.Manufacturer()
		if mfr != nil && !mfr.IsAbsent() {
			if strings.EqualFold(name, strings.TrimSpace(mfr.GetName())) {
				return false
			}
		}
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
	return certinComponentScore(have, len(comps), "supplier")
}

// CertInCompLicense checks that components have a declared or concluded license.
// Prefers concluded; falls back to declared.
func CertInCompLicense(doc sbom.Document) catalog.ProfFeatScore {
	comps := doc.Components()
	have := lo.CountBy(comps, func(c sbom.GetComponent) bool {
		if common.ComponentHasAnyConcluded(c) {
			return true
		}
		return common.ComponentHasAnyDeclared(c)
	})
	return certinComponentScore(have, len(comps), "license information (concluded or declared)")
}

// CertInCompDependencies checks the structural completeness of the dependency graph.
func CertInCompDependencies(doc sbom.Document) catalog.ProfFeatScore {
	primary := doc.PrimaryComp()
	if !primary.IsPresent() {
		return catalog.ProfFeatScore{
			Score: 0.0,
			Desc:  "Primary component is missing",
		}
	}

	rels := doc.GetRelationships()
	if len(rels) == 0 {
		return catalog.ProfFeatScore{
			Score: 0.0,
			Desc:  "Dependency information is missing",
		}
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
			return catalog.ProfFeatScore{
				Score: 0.0,
				Desc:  "Broken dependency: source ref points to undefined component",
			}
		}
		if _, ok := componentMap[r.GetTo()]; !ok {
			return catalog.ProfFeatScore{
				Score: 0.0,
				Desc:  "Broken dependency: target ref points to undefined component",
			}
		}
	}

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

	comps := doc.Components()
	total := len(comps)
	if total == 0 {
		return formulae.ScoreProfNA(true)
	}

	reachable := 0
	orphanCount := 0
	for _, c := range comps {
		if visited[c.GetID()] {
			reachable++
		} else {
			orphanCount++
		}
	}

	if orphanCount > 0 {
		return catalog.ProfFeatScore{
			Score: formulae.PerComponentScore(reachable, total),
			Desc:  fmt.Sprintf("Dependency graph incomplete: %d orphan component(s) found", orphanCount),
		}
	}

	return certinComponentScore(reachable, total, "dependency relationships")
}

// CertInCompHash checks that components have a cryptographic hash.
func CertInCompHash(doc sbom.Document) catalog.ProfFeatScore {
	comps := doc.Components()
	have := lo.CountBy(comps, func(c sbom.GetComponent) bool {
		if common.HasAnyChecksum(c) {
			return true
		}
		for _, h := range c.DistributionArtifact().GetHashes() {
			algo := common.NormalizeAlgoName(h.GetAlgo())
			content := strings.TrimSpace(h.GetContent())
			if content != "" && (common.IsWeakChecksum(algo) || common.IsStrongChecksum(algo)) {
				return true
			}
		}
		return false
	})
	return certinComponentScore(have, len(comps), "cryptographic hash")
}

// CertInKnownUnknown checks that the SBOM explicitly declares dependency completeness.
// SPDX 2.x: no native field — marked as ignored.
// SPDX 3.0: Relationship.completeness field.
// CycloneDX: compositions[].aggregate field.
func CertInKnownUnknown(doc sbom.Document) catalog.ProfFeatScore {
	spec := strings.TrimSpace(strings.ToLower(doc.Spec().GetSpecType()))
	ver := strings.TrimSpace(doc.Spec().GetVersion())

	switch spec {
	case string(sbom.SBOMSpecCDX):
		compositions := doc.Composition()
		if len(compositions) > 0 {
			haveDeclaration := lo.CountBy(compositions, func(comp sbom.GetComposition) bool {
				agg := strings.TrimSpace(string(comp.Aggregate()))
				return agg != "" && (agg == "complete" || agg == "incomplete" || agg == "unknown")
			})
			if haveDeclaration > 0 {
				return catalog.ProfFeatScore{
					Score: 10.0,
					Desc:  "Completeness declaration found in CycloneDX compositions",
				}
			}
			return catalog.ProfFeatScore{
				Score: 0.0,
				Desc:  "CycloneDX compositions present but aggregate not declared",
			}
		}
		return catalog.ProfFeatScore{
			Score: 0.0,
			Desc:  "No CycloneDX compositions found",
		}

	case string(sbom.SBOMSpecSPDX):
		if strings.HasPrefix(ver, "3.") {
			rels := doc.GetRelationships()
			if len(rels) > 0 {
				haveDeclaration := lo.CountBy(rels, func(r sbom.GetRelationship) bool {
					return strings.TrimSpace(r.GetCompleteness()) != ""
				})
				if haveDeclaration > 0 {
					return catalog.ProfFeatScore{
						Score: 10.0,
						Desc:  "Completeness declaration found in SPDX 3.0 relationships",
					}
				}
				return catalog.ProfFeatScore{
					Score: 0.0,
					Desc:  "SPDX 3.0 relationships present but completeness not declared",
				}
			}
			return catalog.ProfFeatScore{
				Score: 0.0,
				Desc:  "No SPDX 3.0 relationships found",
			}
		}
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

// CertInSBOMAuthor checks that the SBOM has an identifiable author.
// Accepts Tool, Person, or Organization.
func CertInSBOMAuthor(doc sbom.Document) catalog.ProfFeatScore {
	auths := doc.Authors()
	if len(auths) == 0 {
		return catalog.ProfFeatScore{
			Score: 0.0,
			Desc:  "no authors found",
		}
	}
	var names []string
	for _, a := range auths {
		if n := strings.TrimSpace(a.GetName()); n != "" {
			names = append(names, n)
		}
	}
	if len(names) > 0 {
		return catalog.ProfFeatScore{
			Score: 10.0,
			Desc:  fmt.Sprintf("%d author(s): %s", len(names), strings.Join(names, ", ")),
		}
	}
	return catalog.ProfFeatScore{
		Score: 0.0,
		Desc:  "authors present but no names found",
	}
}

// CertInSBOMTimestamp checks that the SBOM has a creation timestamp.
func CertInSBOMTimestamp(doc sbom.Document) catalog.ProfFeatScore {
	ts := strings.TrimSpace(doc.Spec().GetCreationTimestamp())
	if ts == "" {
		return catalog.ProfFeatScore{
			Score: 0.0,
			Desc:  "creation timestamp missing",
		}
	}
	if _, err := time.Parse(time.RFC3339, ts); err != nil {
		if _, err2 := time.Parse(time.RFC3339Nano, ts); err2 != nil {
			return catalog.ProfFeatScore{
				Score: 0.0,
				Desc:  fmt.Sprintf("invalid timestamp: %s", ts),
			}
		}
	}
	return catalog.ProfFeatScore{
		Score: 10.0,
		Desc:  fmt.Sprintf("created %s", ts),
	}
}

// certinComponentPropCheck mirrors componentPropCheck from bsiv21.go but adds
// the logical component exemption: components without a filename are skipped.
func certinComponentPropCheck(doc sbom.Document, posLabel, negLabel string, check func(sbom.GetComponent) PropCheckResult) catalog.ProfFeatScore {
	comps := doc.Components()
	total := len(comps)

	if total == 0 {
		return catalog.ProfFeatScore{Score: 0.0, Desc: "no components found"}
	}

	posCount := 0
	negCount := 0
	exemptCount := 0 // logical components (no filename)

	for _, c := range comps {
		if !hasFilename(c) {
			exemptCount++
			continue
		}
		switch check(c) {
		case PropPositive:
			posCount++
		case PropNegative:
			negCount++
		}
	}

	// Only count non-exempt components in the denominator
	applicable := total - exemptCount
	valid := posCount + negCount

	if applicable == 0 {
		return catalog.ProfFeatScore{
			Score: 10.0,
			Desc:  fmt.Sprintf("%d/%d: all logical components (exempt)", exemptCount, total),
		}
	}

	if valid == applicable {
		return catalog.ProfFeatScore{
			Score: 10.0,
			Desc:  fmt.Sprintf("%d/%d: %d %s, %d %s (%d logical exempt)", applicable, applicable, posCount, posLabel, negCount, negLabel, exemptCount),
		}
	}

	if valid > 0 {
		return catalog.ProfFeatScore{
			Score: float64(valid) / float64(applicable) * 10.0,
			Desc:  fmt.Sprintf("%d/%d: %d %s, %d %s (%d logical exempt)", valid, applicable, posCount, posLabel, negCount, negLabel, exemptCount),
		}
	}

	return catalog.ProfFeatScore{
		Score: 0.0,
		Desc:  fmt.Sprintf("0/%d: not declared (%d logical exempt)", applicable, exemptCount),
	}
}

// CertInCompExecutableProp checks that components declare an executable/non-executable
// distribution artifact. Logical components (no filename) are exempt.
func CertInCompExecutableProp(doc sbom.Document) catalog.ProfFeatScore {
	return certinComponentPropCheck(doc, "executable", "non-executable", func(c sbom.GetComponent) PropCheckResult {
		da := c.DistributionArtifact()
		if !da.IsExecDeclared() {
			return PropUndeclared
		}
		if da.IsExecutable() {
			return PropPositive
		}
		return PropNegative
	})
}

// CertInCompArchiveProp checks that components declare an archive/no-archive
// distribution artifact. Logical components (no filename) are exempt.
func CertInCompArchiveProp(doc sbom.Document) catalog.ProfFeatScore {
	return certinComponentPropCheck(doc, "archive", "no-archive", func(c sbom.GetComponent) PropCheckResult {
		da := c.DistributionArtifact()
		if !da.IsArchDeclared() {
			return PropUndeclared
		}
		if da.IsArchive() {
			return PropPositive
		}
		return PropNegative
	})
}

// CertInCompStructuredProp checks that components declare a structured/unstructured
// distribution artifact. Logical components (no filename) are exempt.
func CertInCompStructuredProp(doc sbom.Document) catalog.ProfFeatScore {
	return certinComponentPropCheck(doc, "structured", "unstructured", func(c sbom.GetComponent) PropCheckResult {
		da := c.DistributionArtifact()
		if !da.IsStructDeclared() {
			return PropUndeclared
		}
		if da.IsStructured() {
			return PropPositive
		}
		return PropNegative
	})
}

// CertInCompComment checks that components have a non-empty comment or note.
// CycloneDX has no standard per-component comment field, so this field
// is evaluated only for SPDX formats.
func CertInCompComment(doc sbom.Document) catalog.ProfFeatScore {
	spec := strings.TrimSpace(strings.ToLower(doc.Spec().GetSpecType()))
	comps := doc.Components()

	// CycloneDX has no standard per-component comment field
	if spec == string(sbom.SBOMSpecCDX) {
		return catalog.ProfFeatScore{
			Score:  0.0,
			Desc:   "CycloneDX has no standard per-component comment field",
			Ignore: true,
		}
	}

	have := lo.CountBy(comps, func(c sbom.GetComponent) bool {
		comment := strings.TrimSpace(c.GetComment())
		return comment != "" && !strings.EqualFold(comment, "N/A") && !strings.EqualFold(comment, "NOASSERTION")
	})
	return certinComponentScore(have, len(comps), "component comment")
}

// CertInCompUniqueID checks that components have at least one unique identifier
// (PURL, CPE, or SWID). SPDXID is an internal SBOM reference, not an
// interoperability identifier, and is therefore not counted.
func CertInCompUniqueID(doc sbom.Document) catalog.ProfFeatScore {
	comps := doc.Components()
	have := lo.CountBy(comps, func(c sbom.GetComponent) bool {
		// Check PURL
		if len(c.GetPurls()) > 0 {
			return true
		}
		// Check CPE
		if len(c.GetCpes()) > 0 {
			return true
		}
		// Check SWID
		if len(c.Swids()) > 0 {
			return true
		}
		return false
	})
	return certinComponentScore(have, len(comps), "unique identifier")
}

// ─── CERT-In v2.0 Ignored Fields ───────────────────────────────────────────

// CertInCompOrigin is ignored because no standard SBOM format provides an
// unambiguous field for "component origin" (proprietary vs open-source vs third-party).
func CertInCompOrigin(_ sbom.Document) catalog.ProfFeatScore {
	return catalog.ProfFeatScore{
		Score:  0.0,
		Desc:   "Not supported by SPDX/CycloneDX — no standard field for component origin type",
		Ignore: true,
	}
}

// CertInCompVulnerabilities is ignored because vulnerability information requires
// external CVE/VEX lookups (separate document type).
func CertInCompVulnerabilities(_ sbom.Document) catalog.ProfFeatScore {
	return catalog.ProfFeatScore{
		Score:  0.0,
		Desc:   "Not supported by SPDX/CycloneDX — vulnerability data requires external CVE/VEX lookup",
		Ignore: true,
	}
}

// CertInCompPatchStatus is ignored because patch status is runtime/process metadata.
func CertInCompPatchStatus(_ sbom.Document) catalog.ProfFeatScore {
	return catalog.ProfFeatScore{
		Score:  0.0,
		Desc:   "Not supported by SPDX/CycloneDX — patch status is process metadata, not SBOM content",
		Ignore: true,
	}
}

// CertInCompReleaseDate is ignored because no standard SBOM field exists for
// component-level release dates.
func CertInCompReleaseDate(_ sbom.Document) catalog.ProfFeatScore {
	return catalog.ProfFeatScore{
		Score:  0.0,
		Desc:   "Not supported by SPDX/CycloneDX — no standard field for component release date",
		Ignore: true,
	}
}

// CertInCompEOLDate is ignored because no standard SBOM field exists for lifecycle dates.
func CertInCompEOLDate(_ sbom.Document) catalog.ProfFeatScore {
	return catalog.ProfFeatScore{
		Score:  0.0,
		Desc:   "Not supported by SPDX/CycloneDX — no standard field for end-of-life date",
		Ignore: true,
	}
}

// CertInCompCriticality is ignored because criticality is organizational classification.
func CertInCompCriticality(_ sbom.Document) catalog.ProfFeatScore {
	return catalog.ProfFeatScore{
		Score:  0.0,
		Desc:   "Not supported by SPDX/CycloneDX — criticality is organizational classification, not SBOM data",
		Ignore: true,
	}
}

// CertInCompUsageRestrictions is ignored because usage restrictions are governance metadata.
func CertInCompUsageRestrictions(_ sbom.Document) catalog.ProfFeatScore {
	return catalog.ProfFeatScore{
		Score:  0.0,
		Desc:   "Not supported by SPDX/CycloneDX — usage restrictions are governance metadata, not SBOM content",
		Ignore: true,
	}
}

// CertInCompComments is ignored because CycloneDX has no standard per-component comment field.
func CertInCompComments(_ sbom.Document) catalog.ProfFeatScore {
	return catalog.ProfFeatScore{
		Score:  0.0,
		Desc:   "Not supported by CycloneDX — no standard per-component comment field",
		Ignore: true,
	}
}

// CertInFrequency is ignored because SBOM formats do not provide a field for update frequency.
func CertInFrequency(_ sbom.Document) catalog.ProfFeatScore {
	return catalog.ProfFeatScore{
		Score:  0.0,
		Desc:   "Not supported by SPDX/CycloneDX — no standard field for update frequency",
		Ignore: true,
	}
}

// CertInDepth is ignored because dependency depth is generator configuration, not SBOM content.
func CertInDepth(_ sbom.Document) catalog.ProfFeatScore {
	return catalog.ProfFeatScore{
		Score:  0.0,
		Desc:   "Not supported by SPDX/CycloneDX — dependency depth is generator configuration, not SBOM content",
		Ignore: true,
	}
}

// CertInDistributionDelivery is ignored because distribution is an operational procedure.
func CertInDistributionDelivery(_ sbom.Document) catalog.ProfFeatScore {
	return catalog.ProfFeatScore{
		Score:  0.0,
		Desc:   "Not supported by SPDX/CycloneDX — distribution and delivery are operational procedures, not SBOM data",
		Ignore: true,
	}
}

// CertInAccessControl is ignored because access control is governance metadata.
func CertInAccessControl(_ sbom.Document) catalog.ProfFeatScore {
	return catalog.ProfFeatScore{
		Score:  0.0,
		Desc:   "Not supported by SPDX/CycloneDX — access control is governance metadata, not SBOM content",
		Ignore: true,
	}
}

// CertInAccommodationMistakes is ignored because error-handling is a process attribute.
func CertInAccommodationMistakes(_ sbom.Document) catalog.ProfFeatScore {
	return catalog.ProfFeatScore{
		Score:  0.0,
		Desc:   "Not supported by SPDX/CycloneDX — accommodation of mistakes is a process/policy attribute, not SBOM data",
		Ignore: true,
	}
}
