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

package policy

import (
	"context"
	"sort"
	"strings"

	"github.com/interlynk-io/sbomqs/v2/pkg/logger"
	"github.com/interlynk-io/sbomqs/v2/pkg/sbom"
	"go.uber.org/zap"
)

// Extractor provides a simple mapping from canonical field names to
// component-level or document-level.
type Extractor struct {
	Doc         sbom.Document
	compGetters map[string]func(sbom.GetComponent) []string
	docGetters  map[string]func(sbom.Document) []string
}

func NewExtractor(doc sbom.Document) *Extractor {
	return &Extractor{
		Doc:         doc,
		compGetters: map[string]func(sbom.GetComponent) []string{},
		docGetters:  map[string]func(sbom.Document) []string{},
	}
}

// MapFieldWithFunction creates an Extractor for SBOM fields.
// quick mapping of fields with respective funtions
func (extractor *Extractor) MapFieldWithFunction(ctx context.Context) {
	log := logger.FromContext(ctx)
	log.Debug("Initializing SBOM field extractor")

	// component-level mappings (canonical keys are lowercase)
	extractor.compGetters["name"] = func(c sbom.GetComponent) []string {
		if s := c.GetName(); s != "" {
			return []string{s}
		}
		return nil
	}

	extractor.compGetters["version"] = func(c sbom.GetComponent) []string {
		if s := c.GetVersion(); s != "" {
			return []string{s}
		}
		return nil
	}

	extractor.compGetters["license"] = func(c sbom.GetComponent) []string {
		licenses := []string{}
		for _, l := range c.GetLicenses() {
			// preferring ID instead of Name, coz, user prefer ID over names.
			if ln := l.ShortID(); ln != "" {
				licenses = append(licenses, ln)
			}
		}
		return nilOrSlice(licenses)
	}

	// concluded_license: extract licenses with acknowledgement=concluded (CycloneDX 1.6+)
	extractor.compGetters["concluded_license"] = func(c sbom.GetComponent) []string {
		licenses := []string{}
		for _, l := range c.ConcludedLicenses() {
			if ln := l.ShortID(); ln != "" {
				licenses = append(licenses, ln)
			}
		}
		return nilOrSlice(licenses)
	}

	// declared_license: extract licenses with acknowledgement=declared (CycloneDX 1.6+)
	extractor.compGetters["declared_license"] = func(c sbom.GetComponent) []string {
		licenses := []string{}
		for _, l := range c.DeclaredLicenses() {
			if ln := l.ShortID(); ln != "" {
				licenses = append(licenses, ln)
			}
		}
		return nilOrSlice(licenses)
	}

	extractor.compGetters["purl"] = func(c sbom.GetComponent) []string {
		purls := []string{}
		for _, p := range c.GetPurls() {
			if s := p.String(); s != "" {
				purls = append(purls, s)
			}
		}
		return nilOrSlice(purls)
	}

	extractor.compGetters["cpe"] = func(c sbom.GetComponent) []string {
		cpes := []string{}
		for _, cp := range c.GetCpes() {
			if s := cp.String(); s != "" {
				cpes = append(cpes, s)
			}
		}
		return nilOrSlice(cpes)
	}

	extractor.compGetters["copyright"] = func(c sbom.GetComponent) []string {
		if s := c.GetCopyRight(); s != "" {
			return []string{s}
		}
		return nil
	}

	// keep canonical key lowercase: "downloadlocation" to avoid special chars in lookups
	extractor.compGetters["downloadlocation"] = func(c sbom.GetComponent) []string {
		if s := c.GetDownloadLocationURL(); s != "" {
			return []string{s}
		}
		return nil
	}

	// canonical "type" (primary purpose)
	extractor.compGetters["type"] = func(c sbom.GetComponent) []string {
		if s := c.PrimaryPurpose(); s != "" {
			return []string{s}
		}
		return nil
	}

	// filename: distribution artifact filename
	extractor.compGetters["filename"] = func(c sbom.GetComponent) []string {
		if s := c.GetFilename(); s != "" {
			return []string{s}
		}
		return nil
	}

	// executable: whether the distribution artifact is executable
	extractor.compGetters["executable"] = func(c sbom.GetComponent) []string {
		if c.DistributionArtifact().IsExecutable() {
			return []string{"true"}
		}
		return nil
	}

	// archive: whether the distribution artifact is an archive
	extractor.compGetters["archive"] = func(c sbom.GetComponent) []string {
		if c.DistributionArtifact().IsArchive() {
			return []string{"true"}
		}
		return nil
	}

	// structured: whether the distribution artifact is structured
	extractor.compGetters["structured"] = func(c sbom.GetComponent) []string {
		if c.DistributionArtifact().IsStructured() {
			return []string{"true"}
		}
		return nil
	}

	// supplier: aggregate common supplier fields
	extractor.compGetters["supplier"] = func(c sbom.GetComponent) []string {
		suppliers := []string{}
		if sup := c.Suppliers(); sup != nil {
			if name := sup.GetName(); name != "" {
				suppliers = append(suppliers, name)
			}

			var email string
			for _, s := range sup.GetContacts() {
				email = strings.TrimSpace(s.GetEmail())
			}

			if email != "" {
				suppliers = append(suppliers, email)
			}
			if u := sup.GetURL(); u != "" {
				suppliers = append(suppliers, u)
			}
		}
		return nilOrSlice(suppliers)
	}

	// author: aggregate common author fields
	extractor.compGetters["author"] = func(c sbom.GetComponent) []string {
		authors := []string{}

		if c != nil {
			for _, a := range c.Authors() {
				authors = append(authors, a.GetName())
				authors = append(authors, a.GetEmail())
			}
		}
		return nilOrSlice(authors)
	}

	// author: aggregate common author fields
	extractor.compGetters["checksum"] = func(c sbom.GetComponent) []string {
		var cheksums []string
		for _, chk := range c.GetChecksums() {
			cheksums = append(cheksums, chk.GetContent())
		}
		return nilOrSlice(cheksums)
	}

	// ---------------------
	// document-level mappings (require sbom_ prefix in policy)
	// ---------------------

	// sbom_timestamp -> try doc.Spec().Created() or similar
	extractor.docGetters["sbom_timestamp"] = func(d sbom.Document) []string {
		if d == nil {
			return nil
		}
		// assume Spec() returns a type with Created() string
		spec := d.Spec()
		// be defensive: check method presence by calling and guard zero values
		if spec != nil {
			if created := spec.GetCreationTimestamp(); created != "" {
				return []string{created}
			}
		}
		return nil
	}

	// sbom_author/sbom_authors -> aggregate d.Authors()
	extractor.docGetters["sbom_author"] = func(d sbom.Document) []string {
		sbomAuthors := []string{}
		for _, a := range d.Authors() {
			if n := a.GetName(); n != "" {
				sbomAuthors = append(sbomAuthors, n)
			}
			if n := a.GetEmail(); n != "" {
				sbomAuthors = append(sbomAuthors, n)
			}
			if n := a.GetURL(); n != "" {
				sbomAuthors = append(sbomAuthors, n)
			}
		}
		return nilOrSlice(sbomAuthors)
	}
	// Alias: sbom_authors -> same as sbom_author
	extractor.docGetters["sbom_authors"] = extractor.docGetters["sbom_author"]

	// sbom_supplier -> doc-level supplier
	extractor.docGetters["sbom_supplier"] = func(d sbom.Document) []string {
		sbomSuppliers := []string{}
		if s := d.Supplier(); s != nil {
			if name := s.GetName(); name != "" {
				sbomSuppliers = append(sbomSuppliers, name)
			}

			var email string
			for _, s := range s.GetContacts() {
				email = strings.TrimSpace(s.GetEmail())
			}

			if email != "" {
				sbomSuppliers = append(sbomSuppliers, email)
			}

			if url := s.GetURL(); url != "" {
				sbomSuppliers = append(sbomSuppliers, url)
			}
		}
		return nilOrSlice(sbomSuppliers)
	}

	// sbom_tool -> doc-level tool
	extractor.docGetters["sbom_tool"] = func(d sbom.Document) []string {
		sbomTools := []string{}
		for _, t := range d.Tools() {
			sbomTools = append(sbomTools, t.GetName())
		}
		return nilOrSlice(sbomTools)
	}

	// sbom_lifecycle -> doc-level lifecycle
	extractor.docGetters["sbom_lifecycle"] = func(d sbom.Document) []string {
		return nilOrSlice(d.Lifecycles())
	}

	// sbom_pc -> doc-level pc
	extractor.docGetters["sbom_pc"] = func(d sbom.Document) []string {
		primaryComp := []string{}
		primaryComp = append(primaryComp, d.PrimaryComp().GetName())
		primaryComp = append(primaryComp, d.PrimaryComp().GetID())
		return nilOrSlice(primaryComp)
	}

	log.Debug("SBOM field extractor initialized",
		zap.Int("component_fields", len(extractor.compGetters)),
		zap.Int("document_fields", len(extractor.docGetters)),
	)
}

// nilOrSlice returns nil if the provided slice is empty,
// otherwise the slice itself.
func nilOrSlice(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}

// Values returns a slice of string values for the given field on the
// provided component. Lookup rules:
//   - If field starts with "sbom_" → resolve against doc-level getters only.
//   - Otherwise → resolve against component-level getters only.
//
// Field name is normalized to lowercase.
func (e *Extractor) RetrieveValues(comp sbom.GetComponent, field string) []string {
	if e == nil {
		return nil
	}
	f := strings.ToLower(strings.TrimSpace(field))

	// document-level
	if strings.HasPrefix(f, "sbom_") {
		if getDocField, ok := e.docGetters[f]; ok {
			return getDocField(e.Doc)
		}
		return nil
	}

	// component-level
	if getCompField, ok := e.compGetters[f]; ok {
		return getCompField(comp)
	}
	return nil
}

// HasField returns true if the given field exists and has at least one
// non-empty value. Uses the same prefix rules as Values().
func (extract *Extractor) HasField(comp sbom.GetComponent, field string) bool {
	vals := extract.RetrieveValues(comp, field)
	return len(vals) > 0
}

// supportsField reports whether the field can be read from an SBOM. Like
// RetrieveValues, it ignores case and surrounding whitespace.
func (e *Extractor) supportsField(field string) bool {
	f := strings.ToLower(strings.TrimSpace(field))
	if _, ok := e.docGetters[f]; ok {
		return true
	}
	_, ok := e.compGetters[f]
	return ok
}

// supportedFields returns the names of all fields, sorted.
func (e *Extractor) supportedFields() []string {
	fields := make([]string, 0, len(e.compGetters)+len(e.docGetters))
	for f := range e.compGetters {
		fields = append(fields, f)
	}
	for f := range e.docGetters {
		fields = append(fields, f)
	}
	sort.Strings(fields)
	return fields
}
