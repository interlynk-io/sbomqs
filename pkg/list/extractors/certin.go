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

// CERT-In Technical Guidelines v2.0 extractors for the list command.
//
// These mirror the logic in pkg/scorer/v2/profiles/certin.go but return raw
// field values rather than scores.

package extractors

import (
	"fmt"
	"strings"

	"github.com/interlynk-io/sbomqs/v2/pkg/sbom"
)

// ============================================================
// CERT-In v2.0 — Component-level extractors (CompExtractor)
// ============================================================

// CertInCompName returns the component name.
func CertInCompName(_ sbom.Document, comp sbom.GetComponent) (bool, string, error) {
	name := strings.TrimSpace(comp.GetName())
	if name != "" {
		return true, name, nil
	}
	return false, "missing", nil
}

// CertInCompVersion returns the component version.
func CertInCompVersion(_ sbom.Document, comp sbom.GetComponent) (bool, string, error) {
	ver := strings.TrimSpace(comp.GetVersion())
	if ver != "" {
		return true, ver, nil
	}
	return false, "missing", nil
}

// CertInCompDescription returns the component description.
func CertInCompDescription(_ sbom.Document, comp sbom.GetComponent) (bool, string, error) {
	desc := strings.TrimSpace(comp.GetDescription())
	if desc != "" {
		return true, desc, nil
	}
	return false, "missing", nil
}

// CertInCompSupplier shows the component supplier.
// Strict check: no originator or manufacturer fallback.
// Reuses SEBI logic since CERT-In uses the same strict supplier check.
func CertInCompSupplier(_ sbom.Document, comp sbom.GetComponent) (bool, string, error) {
	return SEBICompSupplier(nil, comp)
}

// CertInCompLicense shows the component license.
// Prefers concluded; falls back to declared.
// Reuses SEBI logic since CERT-In uses the same license check.
func CertInCompLicense(_ sbom.Document, comp sbom.GetComponent) (bool, string, error) {
	return SEBICompLicense(nil, comp)
}

// CertInCompDependencies shows per-component dependency information.
// Reuses SEBI logic since CERT-In uses the same dependency graph check.
func CertInCompDependencies(doc sbom.Document, comp sbom.GetComponent) (bool, string, error) {
	return SEBICompDependencies(doc, comp)
}

// CertInCompKnownUnknown reports the SBOM's explicit completeness declaration.
// Reuses SEBI logic since CERT-In uses the same known-unknown check.
func CertInCompKnownUnknown(doc sbom.Document, comp sbom.GetComponent) (bool, string, error) {
	return SEBICompKnownUnknown(doc, comp)
}

// CertInCompHash shows the component cryptographic hash.
// Reuses SEBI logic since CERT-In uses the same hash check.
func CertInCompHash(_ sbom.Document, comp sbom.GetComponent) (bool, string, error) {
	return SEBICompHash(nil, comp)
}

// CertInCompExecutableProp shows whether the component is executable or not.
// Logical components (no filename) are reported as "exempt".
func CertInCompExecutableProp(_ sbom.Document, comp sbom.GetComponent) (bool, string, error) {
	if !hasFilename(comp) {
		return true, "exempt (logical component)", nil
	}
	da := comp.DistributionArtifact()
	if !da.IsExecDeclared() {
		return false, "not declared", nil
	}
	if da.IsExecutable() {
		return true, "executable", nil
	}
	return true, "non-executable", nil
}

// CertInCompArchiveProp shows whether the component is an archive or not.
// Logical components (no filename) are reported as "exempt".
func CertInCompArchiveProp(_ sbom.Document, comp sbom.GetComponent) (bool, string, error) {
	if !hasFilename(comp) {
		return true, "exempt (logical component)", nil
	}
	da := comp.DistributionArtifact()
	if !da.IsArchDeclared() {
		return false, "not declared", nil
	}
	if da.IsArchive() {
		return true, "archive", nil
	}
	return true, "no-archive", nil
}

// CertInCompStructuredProp shows whether the component is structured or unstructured.
// Logical components (no filename) are reported as "exempt".
func CertInCompStructuredProp(_ sbom.Document, comp sbom.GetComponent) (bool, string, error) {
	if !hasFilename(comp) {
		return true, "exempt (logical component)", nil
	}
	da := comp.DistributionArtifact()
	if !da.IsStructDeclared() {
		return false, "not declared", nil
	}
	if da.IsStructured() {
		return true, "structured", nil
	}
	return true, "unstructured", nil
}

// CertInCompUniqID shows the component's unique identifiers (PURL, CPE, SWID).
// SPDXID is an internal SBOM reference, not an interoperability identifier.
func CertInCompUniqID(_ sbom.Document, comp sbom.GetComponent) (bool, string, error) {
	var ids []string

	if len(comp.GetPurls()) > 0 {
		ids = append(ids, fmt.Sprintf("purl: %s", comp.GetPurls()[0].String()))
	}
	if len(comp.GetCpes()) > 0 {
		ids = append(ids, fmt.Sprintf("cpe: %s", comp.GetCpes()[0].String()))
	}
	if len(comp.Swids()) > 0 {
		ids = append(ids, fmt.Sprintf("swid: %s", comp.Swids()[0].String()))
	}

	if len(ids) > 0 {
		return true, strings.Join(ids, ", "), nil
	}
	return false, "missing", nil
}

// CertInCompComment returns the component's comment or notes.
// For CycloneDX, always returns "not supported" since there is no
// standard per-component comment field.
func CertInCompComment(doc sbom.Document, comp sbom.GetComponent) (bool, string, error) {
	spec := strings.TrimSpace(strings.ToLower(doc.Spec().GetSpecType()))
	if spec == string(sbom.SBOMSpecCDX) {
		return true, "not supported by CycloneDX", nil
	}
	comment := strings.TrimSpace(comp.GetComment())
	if comment != "" {
		return true, comment, nil
	}
	return false, "missing", nil
}

// ============================================================
// CERT-In v2.0 — Document-level extractors (DocExtractor)
// ============================================================

// CertInSBOMAuthor returns the SBOM author information.
// Accepts Tool, Person, or Organization.
func CertInSBOMAuthor(doc sbom.Document) (bool, string, error) {
	auths := doc.Authors()
	if len(auths) == 0 {
		return false, "missing", nil
	}

	var parts []string
	for _, a := range auths {
		name := strings.TrimSpace(a.GetName())
		email := strings.TrimSpace(a.GetEmail())

		if name != "" && email != "" {
			parts = append(parts, name+", "+email)
		} else if name != "" {
			parts = append(parts, name)
		} else if email != "" {
			parts = append(parts, email)
		}
	}

	if len(parts) > 0 {
		return true, strings.Join(parts, "; "), nil
	}
	return false, "missing", nil
}

// CertInSBOMTimestamp returns the SBOM creation timestamp.
func CertInSBOMTimestamp(doc sbom.Document) (bool, string, error) {
	ts := strings.TrimSpace(doc.Spec().GetCreationTimestamp())
	if ts != "" {
		return true, ts, nil
	}
	return false, "missing", nil
}

// hasFilename returns true if the component has a non-empty filename.
func hasFilename(c sbom.GetComponent) bool {
	fn := strings.TrimSpace(c.GetFilename())
	return fn != ""
}
