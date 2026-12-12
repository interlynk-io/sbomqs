// Copyright 2025 Interlynk.io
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

package sbom

import (
	"crypto/sha512"
	"encoding/hex"
)

// GetChecksum defines the interface for accessing cryptographic checksum information
//
//counterfeiter:generate . GetChecksum
type GetChecksum interface {
	// GetAlgo returns the cryptographic algorithm used for the checksum
	GetAlgo() string
	// GetContent returns the hexadecimal checksum value
	GetContent() string
}

// Checksum represents a concrete implementation of cryptographic checksum information
type Checksum struct {
	Alg     string
	Content string
}

// GetAlgo returns the cryptographic algorithm used for the checksum
func (c Checksum) GetAlgo() string {
	return c.Alg
}

// GetContent returns the hexadecimal checksum value
func (c Checksum) GetContent() string {
	return c.Content
}

// IsSHA512Digest reports whether value is a 512-bit digest encoded in hexadecimal.
func IsSHA512Digest(value string) bool {
	if len(value) != hex.EncodedLen(sha512.Size) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
