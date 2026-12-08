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

import db "github.com/interlynk-io/sbomqs/v2/pkg/compliance/db"

// sebiScoreResult accumulates per-element scores.
// SEBI CSCRF §4 has 5 scored fields (always counted) and 4 ignored fields
// (Additional with Ignore=true, excluded from scoring).
type sebiScoreResult struct {
	id              string
	requiredScore   float64
	optionalScore   float64
	requiredRecords int
	optionalRecords int
}

func newSebiScoreResult(id string) *sebiScoreResult {
	return &sebiScoreResult{id: id}
}

// totalScore = requiredScore / requiredRecords.
// Ignored fields (Additional with Ignore=true) are excluded entirely.
func (r *sebiScoreResult) totalScore() float64 {
	if r.requiredRecords == 0 {
		return 0.0
	}
	return r.requiredScore / float64(r.requiredRecords)
}

func (r *sebiScoreResult) totalRequiredScore() float64 {
	if r.requiredRecords == 0 {
		return 0.0
	}
	return r.requiredScore / float64(r.requiredRecords)
}

// totalOptionalScore is informational only — ignored fields excluded.
func (r *sebiScoreResult) totalOptionalScore() float64 {
	if r.optionalRecords == 0 {
		return 0.0
	}
	return r.optionalScore / float64(r.optionalRecords)
}

func sebiKeyIDScore(dtb *db.DB, key int, id string) *sebiScoreResult {
	records := dtb.GetRecordsByKeyID(key, id)
	if len(records) == 0 {
		return newSebiScoreResult(id)
	}

	res := newSebiScoreResult(id)
	for _, r := range records {
		if r.Required {
			res.requiredScore += r.Score
			res.requiredRecords++
		} else if r.Additional && !r.Ignore {
			res.optionalScore += r.Score
			res.optionalRecords++
		}
		// Ignore=true → excluded from all aggregates
	}
	return res
}

func sebiIDScore(dtb *db.DB, id string) *sebiScoreResult {
	records := dtb.GetRecordsByID(id)
	if len(records) == 0 {
		return newSebiScoreResult(id)
	}

	res := newSebiScoreResult(id)
	for _, r := range records {
		if r.Required {
			res.requiredScore += r.Score
			res.requiredRecords++
		} else if r.Additional && !r.Ignore {
			res.optionalScore += r.Score
			res.optionalRecords++
		}
	}
	return res
}

func sebiAggregateScore(dtb *db.DB) *sebiScoreResult {
	var final sebiScoreResult
	for _, id := range dtb.GetAllIDs() {
		r := sebiIDScore(dtb, id)
		final.requiredScore += r.requiredScore
		final.optionalScore += r.optionalScore
		final.requiredRecords += r.requiredRecords
		final.optionalRecords += r.optionalRecords
	}
	return &final
}
