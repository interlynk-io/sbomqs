// Copyright 2025 Interlynk.io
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
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/interlynk-io/sbomqs/v2/pkg/compliance/common"
	db "github.com/interlynk-io/sbomqs/v2/pkg/compliance/db"
	"github.com/olekukonko/tablewriter"
	"sigs.k8s.io/release-utils/version"
)

var bsiSectionDetails = map[int]bsiSection{
	// §3 / §4 level fields
	SBOM_SPEC:            {Title: "SBOM formats", ID: "4", Required: true, DataField: "specification"},
	SBOM_SPEC_VERSION:    {Title: "SBOM formats", ID: "4", Required: true, DataField: "specification version"},
	SBOM_BUILD:           {Title: "Level of Detail", ID: "5.1", Required: true, DataField: "build process"},
	SBOM_VULNERABILITIES: {Title: "Definition of SBOM", ID: "3.1", Required: true, DataField: "vuln"},

	// §5.2 Required SBOM fields
	SBOM_CREATOR:    {Title: "Required SBOM fields", ID: "5.2.1", Required: true, DataField: "creator of SBOM"},
	SBOM_TIMESTAMP:  {Title: "Required SBOM fields", ID: "5.2.1", Required: true, DataField: "timestamp"},
	SBOM_COMPONENTS: {Title: "Required component fields", ID: "5.2.2", Required: true, DataField: "components"},
	SBOM_DEPTH:      {Title: "Level of Detail", ID: "5.2.1", Required: true, DataField: "dependency graph completeness"},

	// §5.2 Required component fields
	COMP_CREATOR:            {Title: "Required component fields", ID: "5.2.2", Required: true, DataField: "component creator"},
	COMP_NAME:               {Title: "Required component fields", ID: "5.2.2", Required: true, DataField: "component name"},
	COMP_VERSION:            {Title: "Required component fields", ID: "5.2.2", Required: true, DataField: "component version"},
	COMP_DEPTH:              {Title: "Required component fields", ID: "5.2.2", Required: true, DataField: "dependencies on other components"},
	COMP_LICENSE:            {Title: "Required component fields", ID: "5.2.2", Required: true, DataField: "license"},
	COMP_ASSOCIATED_LICENSE: {Title: "Required component fields", ID: "5.2.2", Required: true, DataField: "associated license"},
	COMP_HASH:               {Title: "Required component fields", ID: "5.2.2", Required: true, DataField: "hash value of executable component"},
	// v2.0 required component fields
	COMP_FILENAME:        {Title: "Required component fields", ID: "5.2.2", Required: true, DataField: "filename"},
	COMP_EXECUTABLE:      {Title: "Required component fields", ID: "5.2.2", Required: true, DataField: "executable property"},
	COMP_ARCHIVE:         {Title: "Required component fields", ID: "5.2.2", Required: true, DataField: "archive property"},
	COMP_STRUCTURED:      {Title: "Required component fields", ID: "5.2.2", Required: true, DataField: "structured property"},
	COMP_DEPLOYABLE_HASH: {Title: "Required component fields", ID: "5.2.2", Required: true, DataField: "hash value of deployable component"},

	// §5.3 Additional SBOM fields (conditional mandatory)
	SBOM_URI: {Title: "Additional SBOM fields", ID: "5.3.1", Required: false, DataField: "SBOM-URI"},

	// §5.3 Additional component fields (conditional mandatory)
	COMP_SOURCE_CODE_URL:   {Title: "Additional component fields", ID: "5.3.2", Required: false, DataField: "source code URI"},
	COMP_DOWNLOAD_URL:      {Title: "Additional component fields", ID: "5.3.2", Required: false, DataField: "URI of deployable form"},
	COMP_SOURCE_HASH:       {Title: "Additional component fields", ID: "5.3.2", Required: false, DataField: "hash value of source code"},
	COMP_OTHER_UNIQ_IDS:    {Title: "Additional component fields", ID: "5.3.2", Required: false, DataField: "other unique identifiers"},
	COMP_CONCLUDED_LICENSE: {Title: "Additional component fields", ID: "5.3.2", Required: false, DataField: "concluded license"},

	// §5.4 Optional fields (never counted in score)
	COMP_DECLARED_LICENSE: {Title: "Optional component fields", ID: "5.4.1", Required: false, DataField: "declared license"},
	SBOM_SIGNATURE:        {Title: "Optional SBOM fields", ID: "5.4", Required: false, DataField: "signature"},
	SBOM_BOM_LINKS:        {Title: "Optional SBOM fields", ID: "5.4", Required: false, DataField: "BOM links"},
}

type run struct {
	ID            string `json:"id"`
	GeneratedAt   string `json:"generated_at"`
	FileName      string `json:"file_name"`
	EngineVersion string `json:"compliance_engine_version"`
}
type tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Vendor  string `json:"vendor"`
}
type Summary struct {
	TotalScore           float64 `json:"total_score"`
	MaxScore             float64 `json:"max_score"`
	TotalRequiredScore   float64 `json:"required_elements_score"`
	TotalAdditionalScore float64 `json:"additional_elements_score"`
	TotalOptionalScore   float64 `json:"optional_elements_score"`
}
type bsiSection struct {
	Title         string  `json:"section_title"`
	ID            string  `json:"section_id"`
	DataField     string  `json:"section_data_field"`
	Required      bool    `json:"required"`
	ElementID     string  `json:"element_id"`
	ElementResult string  `json:"element_result"`
	Score         float64 `json:"score"`
	additional    bool
}
type bsiComplianceReport struct {
	Name     string       `json:"report_name"`
	Subtitle string       `json:"subtitle"`
	Revision string       `json:"revision"`
	Run      run          `json:"run"`
	Tool     tool         `json:"tool"`
	Summary  Summary      `json:"summary"`
	Sections []bsiSection `json:"sections"`
}

func newJSONReport(name, revision string) *bsiComplianceReport {
	return &bsiComplianceReport{
		Name:     name,
		Subtitle: "Part 2: Software Bill of Materials (SBOM)",
		Revision: revision,
		Run: run{
			ID:            uuid.New().String(),
			GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
			FileName:      "",
			EngineVersion: "1",
		},
		Tool: tool{
			Name:    "sbomqs",
			Version: version.GetVersionInfo().GitVersion,
			Vendor:  "Interlynk (support@interlynk.io)",
		},
	}
}

func bsiJSONReport(dtb *db.DB, fileName string) {
	name := "BSI TR-03183-2 v1.1 Compliance Report"
	revision := "TR-03183-2 (1.1)"
	jr := newJSONReport(name, revision)
	jr.Run.FileName = fileName

	score := bsiAggregateScore(dtb)
	summary := Summary{}
	summary.MaxScore = 10.0
	summary.TotalScore = score.totalScore()
	summary.TotalRequiredScore = score.totalRequiredScore()
	summary.TotalAdditionalScore = score.totalAdditionalScore()
	summary.TotalOptionalScore = score.totalOptionalScore()

	jr.Summary = summary
	jr.Sections = constructSections(dtb)

	o, _ := json.MarshalIndent(jr, "", "  ")
	fmt.Println(string(o))
}

func constructSections(dtb *db.DB) []bsiSection {
	allIDs := dtb.GetAllIDs()

	// Estimate capacity based on the number of IDs and potential records per ID
	estimatedCapacity := len(allIDs) * 5 // rough estimate
	sections := make([]bsiSection, 0, estimatedCapacity)

	for _, id := range allIDs {
		records := dtb.GetRecordsByID(id)

		for _, r := range records {
			section := bsiSectionDetails[r.CheckKey]
			// A field is effectively optional if the section says so OR
			// the actual record is marked Additional+Ignore.
			effectivelyRequired := section.Required && !(r.Additional && r.Ignore)
			newSection := bsiSection{
				Title:     section.Title,
				ID:        section.ID,
				DataField: section.DataField,
				Required:  effectivelyRequired,
			}
			score := bsiKeyIDScore(dtb, r.CheckKey, r.ID)
			if effectivelyRequired {
				newSection.Score = score.totalScore()
			} else {
				// Non-required sections may be Additional or Optional.
				// totalOptionalScore() only looks at optional records,
				// so combine both buckets to get the correct per-section score.
				totalRecords := score.additionalRecords + score.optionalRecords
				if totalRecords == 0 {
					newSection.Score = 0.0
				} else {
					newSection.Score = (score.additionalScore + score.optionalScore) / float64(totalRecords)
				}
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
	// Group sections by ElementID
	sectionsByElementID := make(map[string][]bsiSection)
	for _, section := range sections {
		sectionsByElementID[section.ElementID] = append(sectionsByElementID[section.ElementID], section)
	}

	// Sort each group of sections by section.ID and ensure "SBOM" comes first within its group if it exists
	sortedSections := make([]bsiSection, 0, len(sections))
	var sbomLevelSections []bsiSection
	for elementID, group := range sectionsByElementID {
		if elementID == "SBOM" {
			sbomLevelSections = group
		} else {
			sortedSections = append(sortedSections, group...)
		}
	}

	// Place "SBOM Level" sections at the top
	sortedSections = append(sbomLevelSections, sortedSections...)

	return sortedSections
}

func bsiDetailedReport(dtb *db.DB, fileName string, colorOutput bool) {
	table := tablewriter.NewWriter(os.Stdout)
	score := bsiAggregateScore(dtb)

	fmt.Printf("BSI TR-03183-2 v1.1 Compliance Report \n")
	fmt.Printf("Compliance score by Interlynk Score:%0.1f RequiredScore:%0.1f AdditionalScore:%0.1f for %s\n", score.totalScore(), score.totalRequiredScore(), score.totalAdditionalScore(), fileName)
	fmt.Printf("* indicates optional fields\n")
	table.SetHeader([]string{"ElementId", "Section", "Datafield", "Element Result", "Score"})
	table.SetRowLine(true)
	table.SetAutoMergeCellsByColumnIndex([]int{0})

	sections := constructSections(dtb)

	for _, section := range sections {
		sectionID := section.ID
		if !section.Required {
			sectionID += "*"
		}

		if colorOutput {
			// disable tablewriter's auto-wrapping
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
}

// wrapResult wraps text for table display at 60 chars.
// It breaks at the last space before the limit (word-aware), so normal sentences
// don't get split mid-word. For tokens with no spaces (e.g. hash hex values) it
// force-breaks at 60 chars.
func wrapResult(s string) string {
	const maxWidth = 60
	if len(s) <= maxWidth {
		return s
	}
	var lines []string
	for len(s) > maxWidth {
		breakAt := strings.LastIndex(s[:maxWidth], " ")
		if breakAt <= 0 {
			breakAt = maxWidth
		}
		lines = append(lines, strings.TrimRight(s[:breakAt], " "))
		s = strings.TrimLeft(s[breakAt:], " ")
	}
	if s != "" {
		lines = append(lines, s)
	}
	return strings.Join(lines, "\n")
}

func bsiBasicReport(dtb *db.DB, fileName string) {
	score := bsiAggregateScore(dtb)
	fmt.Printf("BSI TR-03183-2 v1.1 Compliance Report\n")
	fmt.Printf("Score:%0.1f RequiredScore:%0.1f AdditionalScore:%0.1f for %s\n", score.totalScore(), score.totalRequiredScore(), score.totalAdditionalScore(), fileName)
}
