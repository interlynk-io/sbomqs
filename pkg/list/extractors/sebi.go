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

// SEBI CSCRF extractors for the list command.
//
// These mirror the logic in pkg/scorer/v2/profiles/sebi.go but return raw
// field values rather than scores.  The strict supplier check (no originator
// or manufacturer fallback, rejection of NOASSERTION / NONE) is the main
// behavioural difference from the generic extractors.

package extractors

import (
	"fmt"
	"strings"

	"github.com/interlynk-io/sbomqs/v2/pkg/sbom"
)

// ============================================================
// SEBI CSCRF — Component-level extractors (CompExtractor)
// ============================================================

// SEBICompLicense shows the component license.
// Prefers concluded license; falls back to declared license.
// Mirrors: profiles.SEBICompLicense
func SEBICompLicense(_ sbom.Document, comp sbom.GetComponent) (bool, string, error) {
	// Concluded first
	for _, l := range comp.ConcludedLicenses() {
		if l == nil {
			continue
		}
		if id := strings.TrimSpace(l.ShortID()); id != "" {
			return true, fmt.Sprintf("concluded: %s", id), nil
		}
	}
	// Declared fallback
	for _, l := range comp.DeclaredLicenses() {
		if l == nil {
			continue
		}
		if id := strings.TrimSpace(l.ShortID()); id != "" {
			return true, fmt.Sprintf("declared: %s", id), nil
		}
	}
	return false, "missing", nil
}

// SEBICompSupplier shows the component supplier.
// Strict check: no originator or manufacturer fallback.
// Rejects NOASSERTION / NONE and SPDX 3.0 parser copies (supplier name
// identical to manufacturer name).
// Mirrors: profiles.SEBICompSupplier
func SEBICompSupplier(_ sbom.Document, comp sbom.GetComponent) (bool, string, error) {
	s := comp.Suppliers()
	if s == nil || s.IsAbsent() {
		return false, "missing", nil
	}

	name := strings.TrimSpace(s.GetName())

	// Reject placeholder values
	if strings.EqualFold(name, "NOASSERTION") || strings.EqualFold(name, "NONE") {
		return false, fmt.Sprintf("rejected placeholder: %s", name), nil
	}

	// Reject SPDX 3.0 parser copies (originatedBy copied to Supplier)
	if mfr := comp.Manufacturer(); mfr != nil && !mfr.IsAbsent() {
		if strings.EqualFold(name, strings.TrimSpace(mfr.GetName())) {
			return false, "rejected: copied from originator/manufacturer", nil
		}
	}

	var parts []string
	if name != "" {
		parts = append(parts, name)
	}

	for _, c := range s.GetContacts() {
		if email := strings.TrimSpace(c.GetEmail()); email != "" {
			parts = append(parts, email)
			break
		}
	}

	if u := strings.TrimSpace(s.GetURL()); u != "" {
		parts = append(parts, u)
	}

	if len(parts) > 0 {
		return true, strings.Join(parts, ", "), nil
	}
	return false, "missing", nil
}

// SEBICompHash shows the component cryptographic hash.
// Checks both direct checksums (SPDX 2.x / CDX) and distribution-artifact
// hashes (SPDX 3.0 via hasDistributionArtifact).
// Mirrors: profiles.SEBICompHash
func SEBICompHash(_ sbom.Document, comp sbom.GetComponent) (bool, string, error) {
	// Direct checksums
	for _, c := range comp.GetChecksums() {
		algo := strings.TrimSpace(c.GetAlgo())
		content := strings.TrimSpace(c.GetContent())
		if algo != "" && content != "" {
			return true, fmt.Sprintf("%s: %s", algo, content), nil
		}
	}

	// Distribution artifact hashes (SPDX 3.0)
	for _, h := range comp.DistributionArtifact().GetHashes() {
		algo := strings.TrimSpace(h.GetAlgo())
		content := strings.TrimSpace(h.GetContent())
		if algo != "" && content != "" {
			return true, fmt.Sprintf("%s: %s", algo, content), nil
		}
	}

	return false, "missing", nil
}

// SEBICompDependencies shows per-component dependency information.
// For the list command this reports direct dependencies by name,
// or "leaf component" if none.  This is a per-component view of the
// structural graph checked by profiles.SEBIDependencies.
//
// Unlike GenericCompDepth, this filters out non-dependency relationships
// such as hasDistributionArtifact (SPDX 3.0) so orphan components that
// only have artifact links are correctly reported as "not in dependency graph".
func SEBICompDependencies(doc sbom.Document, comp sbom.GetComponent) (bool, string, error) {
	// Only count actual dependency relationships.
	var outgoing []sbom.GetRelationship
	for _, r := range doc.GetOutgoingRelations(comp.GetID()) {
		t := strings.ToUpper(r.GetType())
		// Skip artifact-only links; keep everything else that represents
		// a structural dependency (dependsOn, contains, etc.).
		if t == "HAS_DISTRIBUTION_ARTIFACT" {
			continue
		}
		outgoing = append(outgoing, r)
	}
	count := len(outgoing)

	// A component is "in the graph" if it has outgoing deps OR appears as
	// a target of any other component's relationship.
	inGraph := count > 0
	if !inGraph {
		for _, r := range doc.GetRelationships() {
			if r.GetTo() == comp.GetID() {
				inGraph = true
				break
			}
		}
	}

	if !inGraph {
		// Orphan component: exists in SBOM but is not referenced by any
		// dependency relationship. Show it so the user is aware.
		return true, "orphan component (not referenced by any dependency)", nil
	}
	if count == 0 {
		return true, "leaf component", nil
	}

	// Build an ID→name lookup so we can show human-readable names.
	nameByID := make(map[string]string, len(doc.Components()))
	for _, c := range doc.Components() {
		nameByID[c.GetID()] = c.GetName()
	}

	depNames := make([]string, 0, count)
	for _, r := range outgoing {
		id := r.GetTo()
		if name := nameByID[id]; name != "" {
			depNames = append(depNames, name)
		} else {
			depNames = append(depNames, id)
		}
	}
	return true, fmt.Sprintf("%d direct deps: %s", count, strings.Join(depNames, ", ")), nil
}

// SEBICompKnownUnknown reports the SBOM's explicit completeness declaration.
// Because completeness is a document-level property, every component
// receives the same value.  Output deduplicates values and shows a count
// so the user knows the scope (e.g. "complete (7/7 relationships)").
// SPDX 3.0: Relationship.completeness.  CDX: compositions[].aggregate.
// SPDX 2.3: not supported — reported as "not supported by format".
// Mirrors: profiles.SEBIKnownUnknown
func SEBICompKnownUnknown(doc sbom.Document, _ sbom.GetComponent) (bool, string, error) {
	spec := strings.TrimSpace(strings.ToLower(doc.Spec().GetSpecType()))
	ver := strings.TrimSpace(doc.Spec().GetVersion())

	switch spec {
	case string(sbom.SBOMSpecCDX):
		compositions := doc.Composition()
		if len(compositions) == 0 {
			return false, "no compositions found", nil
		}
		values := make(map[string]int)
		for _, comp := range compositions {
			agg := strings.TrimSpace(string(comp.Aggregate()))
			if agg != "" {
				values[agg]++
			}
		}
		if len(values) == 0 {
			return false, "compositions present but aggregate not declared", nil
		}
		total := len(compositions)
		return true, formatCompletenessValues(values, total, "compositions"), nil

	case string(sbom.SBOMSpecSPDX):
		if strings.HasPrefix(ver, "3.") {
			rels := doc.GetRelationships()
			if len(rels) == 0 {
				return false, "no relationships found", nil
			}
			values := make(map[string]int)
			for _, r := range rels {
				c := strings.TrimSpace(r.GetCompleteness())
				if c != "" {
					values[c]++
				}
			}
			if len(values) == 0 {
				return false, "relationships present but completeness not declared", nil
			}
			total := len(rels)
			return true, formatCompletenessValues(values, total, "relationships"), nil
		}
		// SPDX 2.x has no native completeness field
		return false, "SPDX 2.x does not support completeness declarations", nil

	default:
		return false, fmt.Sprintf("unknown spec: %s", spec), nil
	}
}

// formatCompletenessValues builds a human-readable summary:
//   - "complete (7/7 relationships)"   when all identical
//   - "complete, incomplete (5/7 relationships)"  when mixed
func formatCompletenessValues(values map[string]int, total int, noun string) string {
	var parts []string
	declared := 0
	for v, count := range values {
		parts = append(parts, v)
		declared += count
	}
	// Deterministic order (complete → incomplete → unknown → everything else)
	order := []string{"complete", "incomplete", "unknown", "noAssertion"}
	sortPartsByOrder(parts, order)

	if declared == total {
		return fmt.Sprintf("%s (%d/%d %s)", strings.Join(parts, ", "), declared, total, noun)
	}
	return fmt.Sprintf("%s (%d/%d %s declared)", strings.Join(parts, ", "), declared, total, noun)
}

func sortPartsByOrder(parts []string, order []string) {
	// simple stable sort by preferred order
	for i := 0; i < len(parts)-1; i++ {
		for j := i + 1; j < len(parts); j++ {
			ifi := indexOf(order, strings.ToLower(parts[i]))
			ifj := indexOf(order, strings.ToLower(parts[j]))
			if ifi == -1 {
				ifi = len(order)
			}
			if ifj == -1 {
				ifj = len(order)
			}
			if ifi > ifj {
				parts[i], parts[j] = parts[j], parts[i]
			}
		}
	}
}

func indexOf(sl []string, s string) int {
	for i, v := range sl {
		if v == s {
			return i
		}
	}
	return -1
}
