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

package compliance

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/interlynk-io/sbomqs/v2/pkg/compliance/db"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBSIV21DetailedReportAdditionalFields(t *testing.T) {
	dtb := db.NewDB()
	dtb.AddRecords([]*db.Record{
		db.NewRecordStmtAdditional(SBOM_URI, "doc", "", 0, true),
		db.NewRecordStmt(COMP_NAME, "app", "Application", 10, ""),
		db.NewRecordStmtAdditional(COMP_SOURCE_CODE_URL, "app", "https://example.com/source", 10, false),
		db.NewRecordStmtAdditional(COMP_DOWNLOAD_URL, "app", "invalid URI", 0, false),
		db.NewRecordStmtAdditional(COMP_OTHER_UNIQ_IDS, "app", "", 0, true),
		db.NewRecordStmtAdditional(COMP_DECLARED_LICENSE, "app", "compliant", 10, false),
		db.NewRecordStmtOptional(COMP_EFFECTIVE_LICENSE, "app", "MIT", 10),
	})

	var output bytes.Buffer
	bsiV21JSONReport(&output, dtb, "app.json")

	var report bsiComplianceReport
	require.NoError(t, json.Unmarshal(output.Bytes(), &report))
	assert.Equal(t, Summary{
		TotalScore:           7.5,
		MaxScore:             10,
		TotalRequiredScore:   10,
		TotalAdditionalScore: 20.0 / 3,
		TotalOptionalScore:   10,
	}, report.Summary)

	sections := make(map[string]bsiSection)
	for _, section := range report.Sections {
		sections[section.DataField] = section
	}
	require.Contains(t, sections, "SBOM-URI")
	uri := sections["SBOM-URI"]
	assert.Equal(t, "SBOM", uri.ElementID)
	assert.Equal(t, "Additional SBOM fields", uri.Title)
	assert.Equal(t, "5.2.3", uri.ID)
	assert.False(t, uri.Required)
	assert.Zero(t, uri.Score)
	assert.True(t, sections["component name"].Required)

	for field, score := range map[string]float64{
		"source code URI":             10,
		"URI of deployable form":      0,
		"other unique identifiers":    0,
		"original licence (declared)": 10,
	} {
		require.Contains(t, sections, field)
		section := sections[field]
		assert.Equal(t, "Additional component fields", section.Title, field)
		assert.Equal(t, "5.2.4", section.ID, field)
		assert.False(t, section.Required, field)
		assert.Equal(t, score, section.Score, field)
	}

	output.Reset()
	bsiV21DetailedReport(&output, dtb, "app.json")
	assert.Contains(t, output.String(), "+ indicates additional fields (required if available), * indicates optional fields")
	assert.Regexp(t, `\|\s*SBOM\s*\|\s*5\.2\.3\+\s*\|\s*SBOM-URI\s*\|`, output.String())
	assert.Equal(t, 4, strings.Count(output.String(), "5.2.4+"))
	assert.Contains(t, output.String(), "5.2.3*")
}
