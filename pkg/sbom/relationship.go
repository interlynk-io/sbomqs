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

package sbom

type GetRelationship interface {
	GetFrom() string
	GetTo() string
	GetType() string
	GetCompleteness() string
}

type Relationship struct {
	From        string // component ID
	To          string // component ID
	Type        string // relationship type
	Completeness string // SPDX 3.0 completeness value (e.g., "complete", "noAssertion")
}

func (r Relationship) GetFrom() string {
	return r.From
}

func (r Relationship) GetTo() string {
	return r.To
}

func (r Relationship) GetType() string {
	return r.Type
}

func (r Relationship) GetCompleteness() string {
	return r.Completeness
}

// DependencyState describes what is known about a component's outgoing relationships.
type DependencyState int

const (
	// DependencyOutsideGraph means the edge-based graph has no relationship for the component.
	DependencyOutsideGraph DependencyState = iota
	// DependencyRecordMissing means the document uses explicit records, and the component has none.
	DependencyRecordMissing
	// DependencyKnown includes declared leaves with no outgoing relationships.
	DependencyKnown
)

// GetComponentDependencyState returns the outgoing relationships and the component's
// dependency state. Explicit records distinguish declared leaves from missing records.
// For documents with only relationship edges, incoming edges identify leaves.
func GetComponentDependencyState(doc Document, compID string) ([]GetRelationship, DependencyState) {
	outgoing := doc.GetOutgoingRelations(compID)
	if len(outgoing) > 0 {
		return outgoing, DependencyKnown
	}

	if records, ok := doc.(interface{ HasDependencyRecord(string) bool }); ok {
		if records.HasDependencyRecord(compID) {
			return outgoing, DependencyKnown
		}
		return outgoing, DependencyRecordMissing
	}

	for _, rel := range doc.GetRelationships() {
		if rel.GetTo() == compID {
			return outgoing, DependencyKnown
		}
	}
	return outgoing, DependencyOutsideGraph
}
