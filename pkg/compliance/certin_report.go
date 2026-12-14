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
	"encoding/json"
	"fmt"
	"os"

	"github.com/interlynk-io/sbomqs/v2/pkg/compliance/common"
	db "github.com/interlynk-io/sbomqs/v2/pkg/compliance/db"
	"github.com/olekukonko/tablewriter"
)

var certinSectionDetails = map[int]bsiSection{
	// Scored fields
	CERTIN_COMP_NAME:            {Title: "CERT-In §4.2", ID: "1", Required: true, DataField: "Component Name"},
	CERTIN_COMP_VERSION:         {Title: "CERT-In §4.2", ID: "2", Required: true, DataField: "Component Version"},
	CERTIN_COMP_DESCRIPTION:     {Title: "CERT-In §4.2", ID: "3", Required: true, DataField: "Component Description"},
	CERTIN_COMP_SUPPLIER:        {Title: "CERT-In §4.2", ID: "4", Required: true, DataField: "Component Supplier"},
	CERTIN_COMP_LICENSE:         {Title: "CERT-In §4.2", ID: "5", Required: true, DataField: "Component License"},
	CERTIN_COMP_DEPENDENCIES:    {Title: "CERT-In §4.2", ID: "6", Required: true, DataField: "Component Dependencies"},
	CERTIN_COMP_KNOWN_UNKNOWN:   {Title: "CERT-In §4.2", ID: "7", Required: true, DataField: "Known Unknown"},
	CERTIN_COMP_HASH:            {Title: "CERT-In §4.2", ID: "8", Required: true, DataField: "Checksums or Hashes"},
	CERTIN_SBOM_AUTHOR:          {Title: "CERT-In §4.2", ID: "9", Required: true, DataField: "Author of SBOM Data"},
	CERTIN_SBOM_TIMESTAMP:       {Title: "CERT-In §4.2", ID: "10", Required: true, DataField: "Timestamp"},
	CERTIN_COMP_EXECUTABLE_PROP: {Title: "CERT-In §4.2", ID: "11", Required: true, DataField: "Executable Property"},
	CERTIN_COMP_ARCHIVE_PROP:    {Title: "CERT-In §4.2", ID: "12", Required: true, DataField: "Archive Property"},
	CERTIN_COMP_STRUCTURED_PROP: {Title: "CERT-In §4.2", ID: "13", Required: true, DataField: "Structured Property"},
	CERTIN_COMP_UNIQ_ID:         {Title: "CERT-In §4.2", ID: "14", Required: true, DataField: "Unique Identifier"},
	CERTIN_COMP_COMMENT:         {Title: "CERT-In §4.2", ID: "15", Required: true, DataField: "Component Comment"},
	// Ignored fields
	CERTIN_COMP_ORIGIN:            {Title: "CERT-In §4.2", ID: "16", Required: false, DataField: "Component Origin"},
	CERTIN_COMP_VULNERABILITIES:  {Title: "CERT-In §4.2", ID: "17", Required: false, DataField: "Vulnerabilities"},
	CERTIN_COMP_PATCH_STATUS:     {Title: "CERT-In §4.2", ID: "18", Required: false, DataField: "Patch Status"},
	CERTIN_COMP_RELEASE_DATE:     {Title: "CERT-In §4.2", ID: "19", Required: false, DataField: "Release Date"},
	CERTIN_COMP_EOL_DATE:         {Title: "CERT-In §4.2", ID: "20", Required: false, DataField: "EOL Date"},
	CERTIN_COMP_CRITICALITY:      {Title: "CERT-In §4.2", ID: "21", Required: false, DataField: "Criticality"},
	CERTIN_COMP_USAGE_RESTRICTIONS: {Title: "CERT-In §4.2", ID: "22", Required: false, DataField: "Usage Restrictions"},
	CERTIN_COMP_COMMENTS:         {Title: "CERT-In §4.2", ID: "23", Required: false, DataField: "Comments or Notes"},
	CERTIN_SBOM_FREQUENCY:        {Title: "CERT-In §4.2", ID: "24", Required: false, DataField: "Frequency"},
	CERTIN_SBOM_DEPTH:            {Title: "CERT-In §4.2", ID: "25", Required: false, DataField: "Depth"},
	CERTIN_SBOM_DISTRIBUTION:     {Title: "CERT-In §4.2", ID: "26", Required: false, DataField: "Distribution/Delivery"},
	CERTIN_SBOM_ACCESS_CONTROL:   {Title: "CERT-In §4.2", ID: "27", Required: false, DataField: "Access Control"},
	CERTIN_SBOM_ACCOMMODATION:    {Title: "CERT-In §4.2", ID: "28", Required: false, DataField: "Accommodation of Mistakes"},
}

func certinJSONReport(dtb *db.DB, fileName string) {
	name := "CERT-In Technical Guidelines v2.0 Compliance Report"
	revision := "CERT-In Technical Guidelines on SBOM, Version 2.0 (09.07.2025)"
	jr := newJSONReport(name, revision)
	jr.Run.FileName = fileName

	score := certinAggregateScore(dtb)
	summary := Summary{}
	summary.MaxScore = 10.0
	summary.TotalScore = score.totalScore()
	summary.TotalRequiredScore = score.totalRequiredScore()
	summary.TotalOptionalScore = score.totalOptionalScore()

	jr.Summary = summary
	jr.Sections = constructCERTINSections(dtb)

	o, _ := json.MarshalIndent(jr, "", "  ")
	fmt.Println(string(o))
}

func constructCERTINSections(dtb *db.DB) []bsiSection {
	allIDs := dtb.GetAllIDs()

	estimatedCapacity := len(allIDs) * 5
	sections := make([]bsiSection, 0, estimatedCapacity)

	for _, id := range allIDs {
		records := dtb.GetRecordsByID(id)

		for _, r := range records {
			section, ok := certinSectionDetails[r.CheckKey]
			if !ok {
				continue
			}
			// A field is effectively optional if the section says so OR
			// the actual record is marked Additional+Ignore (e.g. SPDX-2.x
			// fields that have no native equivalent).
			effectivelyRequired := section.Required && !(r.Additional && r.Ignore)
			newSection := bsiSection{
				Title:     section.Title,
				ID:        section.ID,
				DataField: section.DataField,
				Required:  effectivelyRequired,
			}
			score := certinKeyIDScore(dtb, r.CheckKey, r.ID)
			if effectivelyRequired {
				newSection.Score = score.totalScore()
			} else {
				newSection.Score = score.totalOptionalScore()
			}
			if r.ID == "doc" {
				newSection.ElementID = "SBOM"
			} else {
				newSection.ElementID = r.ID
			}

			newSection.ElementResult = r.CheckValue

			sections = append(sections, newSection)
		}
	}

	sectionsByElementID := make(map[string][]bsiSection)
	for _, section := range sections {
		sectionsByElementID[section.ElementID] = append(sectionsByElementID[section.ElementID], section)
	}

	sortedSections := make([]bsiSection, 0, len(sections))
	var sbomLevelSections []bsiSection
	for elementID, group := range sectionsByElementID {
		if elementID == "SBOM" {
			sbomLevelSections = group
		} else {
			sortedSections = append(sortedSections, group...)
		}
	}

	sortedSections = append(sbomLevelSections, sortedSections...)

	return sortedSections
}

func certinDetailedReport(dtb *db.DB, fileName string, colorOutput bool) {
	table := tablewriter.NewWriter(os.Stdout)
	score := certinAggregateScore(dtb)

	fmt.Printf("\nCERT-In Technical Guidelines v2.0 Compliance Report\n")
	fmt.Printf("Compliance score by Interlynk Score: %0.1f  RequiredScore: %0.1f  OptionalScore: %0.1f for %s\n", score.totalScore(), score.totalRequiredScore(), score.totalOptionalScore(), fileName)
	fmt.Println()
	table.SetHeader([]string{"ElementId", "Section", "Datafield", "Element Result", "Score"})
	table.SetRowLine(true)
	table.SetAutoMergeCellsByColumnIndex([]int{0})

	sections := constructCERTINSections(dtb)

	for _, section := range sections {
		sectionID := section.ID
		if !section.Required {
			sectionID += "*"
		}

		if colorOutput {
			table.SetAutoWrapText(false)
			columnWidth := 30
			common.SetHeaderColor(table, 5)

			table = common.ColorTable(table,
				section.ElementID,
				section.ID,
				section.ElementResult,
				section.DataField,
				section.Score,
				columnWidth)
		} else {
			table.Append([]string{section.ElementID, sectionID, section.DataField, wrapResult(section.ElementResult), fmt.Sprintf("%0.1f", section.Score)})
		}
	}
	table.Render()
	fmt.Printf("\nNOTE: * indicates optional / ignored fields\n")
}

func certinBasicReport(dtb *db.DB, fileName string) {
	score := certinAggregateScore(dtb)
	fmt.Printf("\nCERT-In Technical Guidelines v2.0 Compliance Report\n")
	fmt.Printf("Score: %0.1f  RequiredScore: %0.1f  OptionalScore: %0.1f for %s\n", score.totalScore(), score.totalRequiredScore(), score.totalOptionalScore(), fileName)
}
