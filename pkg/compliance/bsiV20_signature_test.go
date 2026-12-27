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
	"context"
	"os"
	"strings"
	"testing"

	"github.com/interlynk-io/sbomqs/v2/pkg/sbom"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBSIV20SBOMSignatureReportsVerificationNotPerformed(t *testing.T) {
	data, err := os.ReadFile("../../testdata/fixtures/cdx-with-complete-signature.json")
	require.NoError(t, err)

	doc, err := sbom.NewSBOMDocumentFromBytes(context.Background(), data, sbom.Signature{})
	require.NoError(t, err)

	got := bsiV20SbomSignature(doc)
	require.NotNil(t, got)

	assert.Equal(t, SBOM_SIGNATURE, got.CheckKey)
	assert.InDelta(t, 10.0, got.Score, 1e-9)

	desc := strings.ToLower(got.CheckValue)
	assert.NotContains(t, desc, "succeeded")
	assert.NotContains(t, desc, "complete")
	assert.Contains(t, desc, "not performed")
}
