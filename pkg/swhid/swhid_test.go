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

package swhid

import (
	"testing"
)

func TestValidSWHID(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  bool
	}{
		{"Is empty value a valid SWHID", "", false},
		{"Is XYZ a valid SWHID", "xyz", false},
		{"Is swh:1:cnt:94a9ed024d3859793618152ea559a168bbcbb5e2 a valid SWHID", "swh:1:cnt:94a9ed024d3859793618152ea559a168bbcbb5e2", true},
		{"Is swh:1:cnt:94a9ed024d3859793618152ea559a168bbcbb5e2a a valid SWHID", "swh:1:cnt:94a9ed024d3859793618152ea559a168bbcbb5e2a", false},
		{"Is a directory SWHID valid", "swh:1:dir:d198bc9d7a6bcf6db04f476d29314f157507d505", true},
		{"Is a revision SWHID valid", "swh:1:rev:309cf2674ee7a0749978cf8265ab91a60aea0f7d", true},
		{"Is a release SWHID valid", "swh:1:rel:22ece559cc7cc2364edc5e5593d63ae8bd229f9f", true},
		{"Is a snapshot SWHID valid", "swh:1:snp:c7c108084bc0bf3d81436bf980b46e98bd338453", true},
		{"Is a qualified SWHID valid", "swh:1:cnt:4d99d2d18326621ccdd70f5ea66c2e2ac236ad8b;origin=https://gitorious.org/ocamlp3l/ocamlp3l_cvs.git;lines=9-15", true},
		{"Is an unknown object type a valid SWHID", "swh:1:abc:94a9ed024d3859793618152ea559a168bbcbb5e2", false},
		{"Is a qualifier without a value a valid SWHID", "swh:1:cnt:94a9ed024d3859793618152ea559a168bbcbb5e2;origin", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			swhidInput := NewSWHID(tt.input)
			if swhidInput.Valid() != tt.want {
				t.Errorf("got %t, want %t", swhidInput.Valid(), tt.want)
			}
		})
	}
}

func TestString(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"Empty SWHID value", "", ""},
		{"Valid SWHID", "swh:1:cnt:94a9ed024d3859793618152ea559a168bbcbb5e2", "swh:1:cnt:94a9ed024d3859793618152ea559a168bbcbb5e2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			swhidInput := NewSWHID(tt.input)
			if swhidInput.String() != tt.want {
				t.Errorf("got %s, want %s", swhidInput.String(), tt.want)
			}
		})
	}
}
