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

var sebiSectionDetails = map[int]bsiSection{
	// §4.a — Scored
	SEBI_COMP_LICENSE: {Title: "SEBI §4.a", ID: "1", Required: true, DataField: "License Information"},
	// §4.b — Scored
	SEBI_COMP_SUPPLIER: {Title: "SEBI §4.b", ID: "2", Required: true, DataField: "Supplier Name"},
	// §4.c — Scored
	SEBI_COMP_DEPENDENCIES: {Title: "SEBI §4.c", ID: "3", Required: true, DataField: "Dependencies"},
	// §4.e — Scored
	SEBI_COMP_HASH: {Title: "SEBI §4.e", ID: "4", Required: true, DataField: "Cryptographic Hash"},
	// §4.g — Scored
	SEBI_COMP_KNOWN_UNKNOWN: {Title: "SEBI §4.g", ID: "5", Required: true, DataField: "Known Unknown"},
	// §4.d — Ignored
	SEBI_COMP_ENCRYPTION: {Title: "SEBI §4.d", ID: "6", Required: false, DataField: "Encryption Used"},
	// §4.f — Ignored
	SEBI_SBOM_UPDATE_FREQUENCY: {Title: "SEBI §4.f", ID: "7", Required: false, DataField: "Update Frequency"},
	// §4.h — Ignored
	SEBI_SBOM_ACCESS_CONTROL: {Title: "SEBI §4.h", ID: "8", Required: false, DataField: "Access Control"},
	// §4.i — Ignored
	SEBI_SBOM_ERROR_HANDLING: {Title: "SEBI §4.i", ID: "9", Required: false, DataField: "Error Handling"},
}

func sebiJSONReport(dtb *db.DB, fileName string) {
	name := "SEBI CSCRF Compliance Report"
	revision := "SEBI Cyber Security and Cyber Resilience Framework (2024)"
	jr := newJSONReport(name, revision)
	jr.Run.FileName = fileName

	score := sebiAggregateScore(dtb)
	summary := Summary{}
	summary.MaxScore = 10.0
	summary.TotalScore = score.totalScore()
	summary.TotalRequiredScore = score.totalRequiredScore()
	summary.TotalOptionalScore = score.totalOptionalScore()

	jr.Summary = summary
	jr.Sections = constructSEBISections(dtb)

	o, _ := json.MarshalIndent(jr, "", "  ")
	fmt.Println(string(o))
}

func constructSEBISections(dtb *db.DB) []bsiSection {
	allIDs := dtb.GetAllIDs()

	estimatedCapacity := len(allIDs) * 5
	sections := make([]bsiSection, 0, estimatedCapacity)

	for _, id := range allIDs {
		records := dtb.GetRecordsByID(id)

		for _, r := range records {
			section, ok := sebiSectionDetails[r.CheckKey]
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
			score := sebiKeyIDScore(dtb, r.CheckKey, r.ID)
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

func sebiDetailedReport(dtb *db.DB, fileName string, colorOutput bool) {
	table := tablewriter.NewWriter(os.Stdout)
	score := sebiAggregateScore(dtb)

	fmt.Printf("\nSEBI CSCRF Compliance Report\n")
	fmt.Printf("Compliance score by Interlynk Score: %0.1f  RequiredScore: %0.1f  OptionalScore: %0.1f for %s\n", score.totalScore(), score.totalRequiredScore(), score.totalOptionalScore(), fileName)
	fmt.Println()
	table.SetHeader([]string{"ElementId", "Section", "Datafield", "Element Result", "Score"})
	table.SetRowLine(true)
	table.SetAutoMergeCellsByColumnIndex([]int{0})

	sections := constructSEBISections(dtb)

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

func sebiBasicReport(dtb *db.DB, fileName string) {
	score := sebiAggregateScore(dtb)
	fmt.Printf("\nSEBI CSCRF Compliance Report\n")
	fmt.Printf("Score: %0.1f  RequiredScore: %0.1f  OptionalScore: %0.1f for %s\n", score.totalScore(), score.totalRequiredScore(), score.totalOptionalScore(), fileName)
}
