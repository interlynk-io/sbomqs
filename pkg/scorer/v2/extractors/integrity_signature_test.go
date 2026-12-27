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

package extractors

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/interlynk-io/sbomqs/v2/pkg/sbom"
	"github.com/interlynk-io/sbomqs/v2/pkg/scorer/v2/catalog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSBOMSignatureReportsVerificationNotPerformed(t *testing.T) {
	data, err := os.ReadFile("../../../../testdata/fixtures/cdx-with-complete-signature.json")
	require.NoError(t, err)

	doc, err := sbom.NewSBOMDocumentFromBytes(context.Background(), data, sbom.Signature{})
	require.NoError(t, err)

	got := SBOMSignature(context.Background(), catalog.EvalInput{Doc: doc})

	assert.InDelta(t, 10.0, got.Score, 1e-9)

	desc := strings.ToLower(got.Desc)
	assert.NotContains(t, desc, "succeeded")
	assert.NotContains(t, desc, "complete")
	assert.Contains(t, desc, "not performed")
}
