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

package swid

import (
	"testing"
)

func TestValidSWID(t *testing.T) {
	tests := []struct {
		name    string
		tagID   string
		tagName string
		want    bool
	}{
		{"empty tag ID", "", "Example component", false},
		{"whitespace-only tag ID", " \t", "Example component", false},
		{"empty name", "example.swid", "", false},
		{"whitespace-only name", "example.swid", " \t", false},
		{"Is XYZ a valid SWID", "xyz", "example-name", true},
		{"Is example-swid a valid SWID", "example-swid", "example-name", true},
		{"Is example_swid a valid SWID", "example_swid", "example-name", true},
		{"Is example.swid a valid SWID", "example.swid", "Example component", true},
		{"valid SWID with surrounding whitespace", " example.swid\t", " Example component\t", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			swidInput := NewSWID(tt.tagID, tt.tagName)
			if got := swidInput.Valid(); got != tt.want {
				t.Errorf("Valid() = %t, want %t", got, tt.want)
			}
			if got := swidInput.GetTagID(); got != tt.tagID {
				t.Errorf("GetTagID() = %q, want %q", got, tt.tagID)
			}
			if got := swidInput.GetName(); got != tt.tagName {
				t.Errorf("GetName() = %q, want %q", got, tt.tagName)
			}
		})
	}
}

func TestGetName(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"Get name of SWID", "example-swid", "example-name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			swidInput := NewSWID(tt.input, "example-name")
			if swidInput.GetName() != tt.want {
				t.Errorf("got %s, want %s", swidInput.GetName(), tt.want)
			}
		})
	}
}

func TestGetTagID(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"Get TagID of SWID", "example-swid", "example-swid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			swidInput := NewSWID(tt.input, "example-name")
			if swidInput.GetTagID() != tt.want {
				t.Errorf("got %s, want %s", swidInput.GetTagID(), tt.want)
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
		{"String representation of SWID", "example-swid", "example-swid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			swidInput := NewSWID(tt.input, "example-name")
			if swidInput.String() != tt.want {
				t.Errorf("got %s, want %s", swidInput.String(), tt.want)
			}
		})
	}
}
