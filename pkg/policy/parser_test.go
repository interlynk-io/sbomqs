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

package policy

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseRuleString(t *testing.T) {
	const purl = "pkg:deb/debian/curl@7?arch=amd64"

	testCases := []struct {
		name string
		in   string
		want Rule
	}{
		{
			name: "purl with one qualifier",
			in:   "field=purl,values=" + purl,
			want: Rule{Field: "purl", Values: []string{purl}},
		},
		{
			name: "purl with two qualifiers",
			in:   "field=purl,values=" + purl + "&distro=debian-12,pkg:npm/foo@1.0.0",
			want: Rule{Field: "purl", Values: []string{purl + "&distro=debian-12", "pkg:npm/foo@1.0.0"}},
		},
		{
			name: "pattern with key=value text",
			in:   `field=purl,patterns=.*\?arch=amd64$`,
			want: Rule{Field: "purl", Patterns: []string{`.*\?arch=amd64$`}},
		},
		{
			name: "comma and space between keys",
			in:   "field=name, values=curl",
			want: Rule{Field: "name", Values: []string{"curl"}},
		},
		{
			name: "space between keys",
			in:   "field=name values=curl",
			want: Rule{Field: "name", Values: []string{"curl"}},
		},
		{
			name: "upper-case keys",
			in:   "FIELD=name,VALUES=curl",
			want: Rule{Field: "name", Values: []string{"curl"}},
		},
		{
			name: "unknown key in the middle",
			in:   "field=name,operator=in,values=curl",
			want: Rule{Field: "name", Values: []string{"curl"}},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseRuleString(tc.in)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}
