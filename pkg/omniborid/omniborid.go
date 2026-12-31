// Copyright 2025 Interlynk.io
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package omniborid provides OmniBOR identifier validation and handling
// functionality for processing GitOID-based identifiers in SBOM documents.
package omniborid

import "regexp"

// OMNIBORID represents an OmniBOR identifier that provides a GitOID-based
// unique identifier for software artifacts and their build relationships.
type OMNIBORID string

// omniRegex matches an OmniBOR artifact id, a gitoid of a blob hashed with
// SHA-1 or SHA-256, as described at https://github.com/omnibor/spec
const omniRegex = `^gitoid:blob:(sha1:[a-fA-F0-9]{40}|sha256:[a-fA-F0-9]{64})$`

// Valid checks whether the OMNIBORID string conforms to the OmniBOR
// specification format (gitoid:blob:sha1:<sha1_hash>).
func (omni OMNIBORID) Valid() bool {
	return regexp.MustCompile(omniRegex).MatchString(omni.String())
}

// NewOmni creates a new OMNIBORID instance from the provided string.
// It does not perform validation; use Valid() method to check format compliance.
func NewOmni(omni string) OMNIBORID {
	return OMNIBORID(omni)
}

func (omni OMNIBORID) String() string {
	return string(omni)
}
