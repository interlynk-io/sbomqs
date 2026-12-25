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

// Package licenses provides license validation and handling functionality
// for processing and validating license identifiers in SBOM documents.
package licenses

import (
	"errors"
	"strings"

	"github.com/github/go-spdx/v2/spdxexp"
)

type License interface {
	Name() string
	ShortID() string
	Deprecated() bool
	OsiApproved() bool
	FsfLibre() bool
	FreeAnyUse() bool
	Restrictive() bool
	Exception() bool
	Source() string
	Custom() bool
	Spdx() bool
	AboutCode() bool
}

type meta struct {
	name        string
	short       string
	deprecated  bool
	osiApproved bool
	fsfLibre    bool
	freeAnyUse  bool
	restrictive bool
	exception   bool
	source      string
}

func (m meta) Name() string {
	return m.name
}

func (m meta) ShortID() string {
	return m.short
}

func (m meta) Deprecated() bool {
	return m.deprecated
}

func (m meta) OsiApproved() bool {
	return m.osiApproved
}

func (m meta) FsfLibre() bool {
	return m.fsfLibre
}

func (m meta) FreeAnyUse() bool {
	return m.freeAnyUse
}

func (m meta) Restrictive() bool {
	return m.restrictive
}

func (m meta) Exception() bool {
	return m.exception
}

func (m meta) Source() string {
	return m.source
}

func (m meta) Custom() bool {
	return m.source == "custom"
}

func (m meta) Spdx() bool {
	return m.source == "spdx"
}

func (m meta) AboutCode() bool {
	return m.source == "aboutcode"
}

func LookupSpdxLicense(licenseKey string) (License, error) {
	if licenseKey == "" {
		return nil, errors.New("license not found")
	}

	if strings.EqualFold(licenseKey, "none") || strings.EqualFold(licenseKey, "noassertion") {
		return nil, errors.New("license not found")
	}

	// Lookup spdx & exception list
	license, ok := licenseList[licenseKey]
	if !ok {
		return nil, errors.New("license not found")
	}

	license = overlayRestrictiveFromAboutCode(license)
	license = overlayFreeAnyUseFromAboutCode(license)

	return license, nil
}

func LookupAboutCodeLicense(licenseKey string) (License, error) {
	if licenseKey == "" {
		return nil, errors.New("license not found")
	}

	if strings.EqualFold(licenseKey, "none") || strings.EqualFold(licenseKey, "noassertion") {
		return nil, errors.New("license not found")
	}

	tLicKey := strings.TrimRight(licenseKey, "+")

	license, ok := licenseListAboutCode[tLicKey]

	if !ok {
		return nil, errors.New("license not found")
	}

	return license, nil
}

// lookupLicense tries SPDX, AboutCode, and custom lookups for a single key.
type lookupFunc func(string) (License, error)

func lookupLicense(key string, lookups ...lookupFunc) License {
	for _, lookup := range lookups {
		if lic, err := lookup(key); err == nil {
			return lic
		}
	}
	return CreateCustomLicense(key, key)
}

// tryWithExpression parses license expression that contains WITH by
// splitting on " WITH " and looking up the license and exception parts separately.
func tryWithExpression(expression string, lookups []lookupFunc) []License {
	if !strings.Contains(expression, " WITH ") {
		return nil
	}

	parts := strings.SplitN(expression, " WITH ", 2)
	licID := strings.TrimSpace(parts[0])
	excID := strings.TrimSpace(parts[1])

	return []License{
		lookupLicense(licID, lookups...),
		lookupLicense(excID, lookups...),
	}
}

func LookupExpression(expression string, customLicenses []License) []License {
	customLookup := func(licenseKey string) (License, error) {
		if len(customLicenses) == 0 {
			return nil, errors.New("license not found")
		}

		for _, l := range customLicenses {
			if l.ShortID() == licenseKey {
				return l, nil
			}
		}
		return nil, errors.New("license not found")
	}

	lookups := []lookupFunc{LookupSpdxLicense, LookupAboutCodeLicense, customLookup}

	if expression == "" || strings.EqualFold(expression, "none") || strings.EqualFold(expression, "noassertion") {
		return []License{}
	}

	var extLicenses []string
	var err error

	// --- IMPORTANT FIX ---
	// SPDX expression parser treats '+' as a grammatical operator.
	// Deprecated SPDX IDs ending with '+' (e.g. LGPL-2.0+) get normalized
	// and lose their original deprecated form.
	if lis, ok := licenseList[expression]; ok &&
		lis.deprecated && strings.HasSuffix(lis.ShortID(), "+") {

		// Preserve deprecated '+' license exactly as authored
		extLicenses = []string{lis.ShortID()}

	} else {
		// Normal path: semantic parsing
		// spdxexp replaces "+" operator
		//
		// Complex license expressions with many AND/OR operators can cause
		// the SPDX expression parser to hang due to exponential parsing
		// complexity (e.g., kernel-headers license strings).
		// Split top-level AND clauses and parse each independently to
		// avoid the pathological behavior.
		extLicenses, err = extractLicensesSafe(expression)
		if err != nil {
			// spdxexp library rejects WITH expressions (e.g. when the exception
			// is not on the SPDX exception list).
			// Instead parse WITH manually before falling back to a single custom license.
			if withLics := tryWithExpression(expression, lookups); withLics != nil {
				return withLics
			}
			return []License{CreateCustomLicense(expression, expression)}
		}
	}

	licenses := []License{}

	for _, l := range extLicenses {
		// SPDX expressions containing WITH are returned by spdxexp as a single
		// token (e.g. "MIT WITH fmt-exception"). Split and validate each part
		// against the SPDX license and exception lists.
		if strings.Contains(l, " WITH ") {
			licenses = append(licenses, tryWithExpression(l, lookups)...)
			continue
		}

		licenses = append(licenses, lookupLicense(l, lookups...))
	}

	return licenses
}

// maxDirectExtractOperators is the threshold above which we split the
// expression at top-level AND boundaries before feeding sub-expressions
// to spdxexp.ExtractLicenses. The go-spdx parser exhibits exponential
// behaviour on large compound expressions.
const maxDirectExtractOperators = 20

// extractLicensesSafe wraps spdxexp.ExtractLicenses with a guard against
// pathologically complex expressions. When the expression contains more
// than maxDirectExtractOperators boolean operators, it is split at top-level
// AND boundaries and each clause is parsed individually.
func extractLicensesSafe(expression string) ([]string, error) {
	if strings.Count(expression, " AND ")+strings.Count(expression, " OR ") <= maxDirectExtractOperators {
		return spdxexp.ExtractLicenses(expression)
	}

	// Split at top-level AND boundaries (outside parentheses).
	clauses := splitTopLevelAND(expression)

	seen := map[string]bool{}
	var all []string
	for _, clause := range clauses {
		lics, err := spdxexp.ExtractLicenses(strings.TrimSpace(clause))
		if err != nil {
			// Treat unparseable clauses as custom licenses.
			clause = strings.TrimSpace(clause)
			if !seen[clause] {
				all = append(all, clause)
				seen[clause] = true
			}
			continue
		}
		for _, l := range lics {
			if !seen[l] {
				all = append(all, l)
				seen[l] = true
			}
		}
	}
	return all, nil
}

// splitTopLevelAND splits an SPDX expression at top-level " AND " tokens,
// i.e. those not inside parentheses.
func splitTopLevelAND(expr string) []string {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(expr); i++ {
		switch expr[i] {
		case '(':
			depth++
		case ')':
			depth--
		case ' ':
			if depth == 0 && i+5 <= len(expr) && expr[i:i+5] == " AND " {
				parts = append(parts, expr[start:i])
				start = i + 5
				i += 4 // skip past " AND "
			}
		}
	}
	parts = append(parts, expr[start:])
	return parts
}

func CreateCustomLicense(id, name string) License {
	return meta{
		name:        name,
		short:       id,
		deprecated:  false,
		osiApproved: false,
		fsfLibre:    false,
		freeAnyUse:  false,
		restrictive: false,
		exception:   false,
		source:      "custom",
	}
}

// overlayRestrictiveFromAboutCode sets spdx.restrictive to true if AboutCode
// metadata marks the same license ID as restrictive. No other fields are changed.
func overlayRestrictiveFromAboutCode(spdx meta) meta {
	if spdx.restrictive {
		return spdx
	}

	// --NOTE--
	// SPDX itself does not define any “restrictive” flag or field for licenses.
	// We use AboutCode license categories to determine the resctriveness of a license.
	// So, if a category `Copyleft` or `Copyleft Limited` category, then it is
	// considered to be a “restrictive” license.
	if ac, ok := licenseListAboutCode[spdx.short]; ok && ac.restrictive {
		spdx.restrictive = true
	}
	return spdx
}

// overlayFreeAnyUseFromAboutCode sets spdx.freeAnyUse to true if AboutCode
// metadata marks the same license ID as public domain. No other fields are changed.
func overlayFreeAnyUseFromAboutCode(spdx meta) meta {
	if spdx.freeAnyUse {
		return spdx
	}

	// --NOTE--
	// The SPDX license list does not publish any "free for any use" flag. Its
	// entries carry only isOsiApproved and isFsfLibre, so meta.freeAnyUse is
	// always false for SPDX-sourced licenses and every document licence that
	// resolves through the SPDX list (including CC0-1.0, the dataLicense SPDX
	// itself mandates) scored 0 on sbom_sharable.
	//
	// We use the AboutCode `Public Domain` license category to fill the gap,
	// the same way restrictiveness is derived from its copyleft categories.
	if ac, ok := licenseListAboutCode[spdx.short]; ok && ac.freeAnyUse {
		spdx.freeAnyUse = true
	}
	return spdx
}
