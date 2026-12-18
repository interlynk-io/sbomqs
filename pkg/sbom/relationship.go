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
	From         string // component ID
	To           string // component ID
	Type         string // relationship type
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
	// DependencyKnown includes explicit records with no outgoing relationships.
	DependencyKnown
)

// DependencyPosition describes reachability from the declared primary component.
type DependencyPosition int

const (
	DependencyPositionUntracked DependencyPosition = iota // The format uses edge-based classification.
	DependencyPrimaryMissing                              // The BOM has no declared primary with a reference.
	DependencyReachable                                   // The component is the primary or reachable from it.
	DependencyOrphan                                      // The declared graph has no path from the primary.
)

// GetComponentDependencyState returns outgoing relationships, record state, and
// position. CycloneDX records describe outgoing dependencies independently of
// reachability. Edge-based formats retain their source-or-target check.
func GetComponentDependencyState(doc Document, compID string) ([]GetRelationship, DependencyState, DependencyPosition) {
	outgoing := doc.GetOutgoingRelations(compID)
	if records, ok := doc.(interface {
		HasDependencyRecord(string) bool
		dependencyPosition(string) DependencyPosition
	}); ok {
		position := records.dependencyPosition(compID)
		if len(outgoing) > 0 || records.HasDependencyRecord(compID) {
			return outgoing, DependencyKnown, position
		}
		return outgoing, DependencyRecordMissing, position
	}

	if len(outgoing) > 0 {
		return outgoing, DependencyKnown, DependencyPositionUntracked
	}

	for _, rel := range doc.GetRelationships() {
		if rel.GetTo() == compID {
			return outgoing, DependencyKnown, DependencyPositionUntracked
		}
	}
	return outgoing, DependencyOutsideGraph, DependencyPositionUntracked
}
