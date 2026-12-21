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

package profiles

import (
	"context"
	"testing"

	"github.com/interlynk-io/sbomqs/v2/pkg/sbom"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ============================================================================
// SPDX 2.3 Fixtures — base complete + field-specific missing variants
// ============================================================================

var certinSpdx23Complete = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "certin-test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {
    "created": "2024-01-01T00:00:00Z",
    "creators": ["Person: Test Author"]
  },
  "packages": [
    {
      "SPDXID": "SPDXRef-App",
      "name": "my-application",
      "versionInfo": "1.0.0",
      "description": "Application component",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "supplier": "Organization: Example Inc",
      "packageFileName": "app.jar",
      "checksums": [
        {"algorithm": "SHA256", "checksumValue": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
      ],
      "externalRefs": [
        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:maven/com.example/app@1.0.0"}
      ]
    },
    {
      "SPDXID": "SPDXRef-Lib",
      "name": "my-library",
      "versionInfo": "2.0.0",
      "description": "Library component",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "Apache-2.0",
      "supplier": "Organization: Open Source Org",
      "packageFileName": "lib.jar",
      "checksums": [
        {"algorithm": "SHA256", "checksumValue": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
      ],
      "externalRefs": [
        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:maven/com.example/lib@2.0.0"}
      ]
    }
  ],
  "relationships": [
    {"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-App", "relationshipType": "DESCRIBES"},
    {"spdxElementId": "SPDXRef-App", "relatedSpdxElement": "SPDXRef-Lib", "relationshipType": "DEPENDS_ON"}
  ]
}`)

var certinSpdx23NoName = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "certin-test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Person: Test Author"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-App",
      "versionInfo": "1.0.0",
      "description": "Application component",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "supplier": "Organization: Example Inc",
      "packageFileName": "app.jar",
      "checksums": [{"algorithm": "SHA256", "checksumValue": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],
      "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:maven/com.example/app@1.0.0"}]
    }
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-App", "relationshipType": "DESCRIBES"}]
}`)

var certinSpdx23NoVersion = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "certin-test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Person: Test Author"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-App",
      "name": "my-application",
      "description": "Application component",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "supplier": "Organization: Example Inc",
      "packageFileName": "app.jar",
      "checksums": [{"algorithm": "SHA256", "checksumValue": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],
      "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:maven/com.example/app@1.0.0"}]
    }
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-App", "relationshipType": "DESCRIBES"}]
}`)

var certinSpdx23NoDescription = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "certin-test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Person: Test Author"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-App",
      "name": "my-application",
      "versionInfo": "1.0.0",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "supplier": "Organization: Example Inc",
      "packageFileName": "app.jar",
      "checksums": [{"algorithm": "SHA256", "checksumValue": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],
      "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:maven/com.example/app@1.0.0"}]
    }
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-App", "relationshipType": "DESCRIBES"}]
}`)

var certinSpdx23NoSupplier = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "certin-test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Person: Test Author"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-App",
      "name": "my-application",
      "versionInfo": "1.0.0",
      "description": "Application component",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "packageFileName": "app.jar",
      "checksums": [{"algorithm": "SHA256", "checksumValue": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],
      "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:maven/com.example/app@1.0.0"}]
    }
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-App", "relationshipType": "DESCRIBES"}]
}`)

var certinSpdx23NoLicense = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "certin-test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Person: Test Author"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-App",
      "name": "my-application",
      "versionInfo": "1.0.0",
      "description": "Application component",
      "downloadLocation": "NOASSERTION",
      "supplier": "Organization: Example Inc",
      "packageFileName": "app.jar",
      "checksums": [{"algorithm": "SHA256", "checksumValue": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],
      "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:maven/com.example/app@1.0.0"}]
    }
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-App", "relationshipType": "DESCRIBES"}]
}`)

var certinSpdx23NoDeps = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "certin-test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Person: Test Author"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-App",
      "name": "my-application",
      "versionInfo": "1.0.0",
      "description": "Application component",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "supplier": "Organization: Example Inc",
      "packageFileName": "app.jar",
      "checksums": [{"algorithm": "SHA256", "checksumValue": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],
      "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:maven/com.example/app@1.0.0"}]
    }
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-App", "relationshipType": "DESCRIBES"}]
}`)

var certinSpdx23NoHash = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "certin-test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Person: Test Author"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-App",
      "name": "my-application",
      "versionInfo": "1.0.0",
      "description": "Application component",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "supplier": "Organization: Example Inc",
      "packageFileName": "app.jar",
      "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:maven/com.example/app@1.0.0"}]
    }
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-App", "relationshipType": "DESCRIBES"}]
}`)

var certinSpdx23NoAuthor = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "certin-test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": []},
  "packages": [
    {
      "SPDXID": "SPDXRef-App",
      "name": "my-application",
      "versionInfo": "1.0.0",
      "description": "Application component",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "supplier": "Organization: Example Inc",
      "packageFileName": "app.jar",
      "checksums": [{"algorithm": "SHA256", "checksumValue": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],
      "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:maven/com.example/app@1.0.0"}]
    }
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-App", "relationshipType": "DESCRIBES"}]
}`)

var certinSpdx23NoTimestamp = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "certin-test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"creators": ["Person: Test Author"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-App",
      "name": "my-application",
      "versionInfo": "1.0.0",
      "description": "Application component",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "supplier": "Organization: Example Inc",
      "packageFileName": "app.jar",
      "checksums": [{"algorithm": "SHA256", "checksumValue": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],
      "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:maven/com.example/app@1.0.0"}]
    }
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-App", "relationshipType": "DESCRIBES"}]
}`)

var certinSpdx23NoPURL = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "certin-test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Person: Test Author"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-App",
      "name": "my-application",
      "versionInfo": "1.0.0",
      "description": "Application component",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "supplier": "Organization: Example Inc",
      "packageFileName": "app.jar",
      "checksums": [{"algorithm": "SHA256", "checksumValue": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]
    }
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-App", "relationshipType": "DESCRIBES"}]
}`)

var certinSpdx23ToolAuthor = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "certin-test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: test-generator"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-App",
      "name": "my-application",
      "versionInfo": "1.0.0",
      "description": "Application component",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "supplier": "Organization: Example Inc",
      "packageFileName": "app.jar",
      "checksums": [{"algorithm": "SHA256", "checksumValue": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],
      "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:maven/com.example/app@1.0.0"}]
    }
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-App", "relationshipType": "DESCRIBES"}]
}`)

var certinSpdx23OrgAuthor = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "certin-test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Organization: Example Inc"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-App",
      "name": "my-application",
      "versionInfo": "1.0.0",
      "description": "Application component",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "supplier": "Organization: Example Inc",
      "packageFileName": "app.jar",
      "checksums": [{"algorithm": "SHA256", "checksumValue": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],
      "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:maven/com.example/app@1.0.0"}]
    }
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-App", "relationshipType": "DESCRIBES"}]
}`)

var certinSpdx23Orphan = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "certin-test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Person: Test Author"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-App",
      "name": "my-application",
      "versionInfo": "1.0.0",
      "description": "Application component",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "supplier": "Organization: Example Inc",
      "packageFileName": "app.jar",
      "checksums": [{"algorithm": "SHA256", "checksumValue": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],
      "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:maven/com.example/app@1.0.0"}]
    },
    {
      "SPDXID": "SPDXRef-Lib",
      "name": "my-library",
      "versionInfo": "2.0.0",
      "description": "Library component",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "Apache-2.0",
      "supplier": "Organization: Open Source Org",
      "packageFileName": "lib.jar",
      "checksums": [{"algorithm": "SHA256", "checksumValue": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],
      "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:maven/com.example/lib@2.0.0"}]
    },
    {
      "SPDXID": "SPDXRef-Orphan",
      "name": "orphan-library",
      "versionInfo": "3.0.0",
      "description": "Orphan library",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "BSD-3-Clause",
      "supplier": "Organization: Orphan Vendor",
      "packageFileName": "orphan.jar",
      "checksums": [{"algorithm": "SHA256", "checksumValue": "b5d4045c3f466fa91fe2cc6abe79232a1a57cdf104f7a26e716e0a1e2789df78"}],
      "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:maven/com.example/orphan@3.0.0"}]
    }
  ],
  "relationships": [
    {"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-App", "relationshipType": "DESCRIBES"},
    {"spdxElementId": "SPDXRef-App", "relatedSpdxElement": "SPDXRef-Lib", "relationshipType": "DEPENDS_ON"}
  ]
}`)

var certinSpdx23LogicalComp = []byte(`{
  "spdxVersion": "SPDX-2.3",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "certin-test",
  "documentNamespace": "https://example.org/test",
  "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Person: Test Author"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-App",
      "name": "my-application",
      "versionInfo": "1.0.0",
      "description": "Application component",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "supplier": "Organization: Example Inc",
      "checksums": [{"algorithm": "SHA256", "checksumValue": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],
      "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:maven/com.example/app@1.0.0"}]
    }
  ],
  "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-App", "relationshipType": "DESCRIBES"}]
}`)

// ============================================================================
// SPDX 3.0 Fixtures
// ============================================================================

var certinSpdx30Complete = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "certin-test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-App", "SPDXRef-Lib", "SPDXRef-File-App", "SPDXRef-File-Lib", "_:supplier-app", "_:supplier-lib"],
      "profileConformance": ["core", "software", "licensing"]
    },
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "specVersion": "3.0.1",
      "created": "2024-01-01T00:00:00Z",
      "createdBy": ["_:author"]
    },
    {
      "type": "Person",
      "@id": "_:author",
      "name": "Test Author"
    },
    {
      "type": "Organization",
      "@id": "_:supplier-app",
      "name": "Example Inc"
    },
    {
      "type": "Organization",
      "@id": "_:supplier-lib",
      "name": "Open Source Org"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-App",
      "name": "my-application",
      "packageVersion": "1.0.0",
      "description": "Application component",
      "primaryPurpose": "application",
      "downloadLocation": "https://example.org/app.jar",
      "packageUrl": "pkg:maven/com.example/app@1.0.0",
      "licenseConcluded": "MIT",
      "suppliedBy": "_:supplier-app",
      "verifiedUsing": [
        {
          "type": "Hash",
          "algorithm": "sha256",
          "hashValue": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        }
      ]
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-Lib",
      "name": "my-library",
      "packageVersion": "2.0.0",
      "description": "Library component",
      "primaryPurpose": "library",
      "downloadLocation": "NOASSERTION",
      "packageUrl": "pkg:maven/com.example/lib@2.0.0",
      "licenseConcluded": "Apache-2.0",
      "suppliedBy": "_:supplier-lib",
      "verifiedUsing": [
        {
          "type": "Hash",
          "algorithm": "sha256",
          "hashValue": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        }
      ]
    },
    {
      "type": "software_File",
      "spdxId": "SPDXRef-File-App",
      "name": "app.jar",
      "additionalPurpose": ["executable"]
    },
    {
      "type": "software_File",
      "spdxId": "SPDXRef-File-Lib",
      "name": "lib.jar",
      "additionalPurpose": ["archive"]
    },
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "relationship": [
        {
          "type": "Relationship",
          "relationshipType": "DESCRIBES",
          "from": "SPDXRef-DOCUMENT",
          "to": ["SPDXRef-App"]
        },
        {
          "type": "Relationship",
          "relationshipType": "DEPENDS_ON",
          "from": "SPDXRef-App",
          "to": ["SPDXRef-Lib"],
          "completeness": "complete"
        },
        {
          "type": "Relationship",
          "relationshipType": "hasDistributionArtifact",
          "from": "SPDXRef-App",
          "to": ["SPDXRef-File-App"]
        },
        {
          "type": "Relationship",
          "relationshipType": "hasDistributionArtifact",
          "from": "SPDXRef-Lib",
          "to": ["SPDXRef-File-Lib"]
        }
      ]
    }
  ]
}`)

var certinSpdx30NoName = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "certin-test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-App"],
      "profileConformance": ["core", "software", "licensing"]
    },
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "specVersion": "3.0.1",
      "created": "2024-01-01T00:00:00Z",
      "createdBy": ["_:author"]
    },
    {
      "type": "Person",
      "@id": "_:author",
      "name": "Test Author"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-App",
      "packageVersion": "1.0.0",
      "description": "Application component",
      "primaryPurpose": "application",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "suppliedBy": "_:supplier-app"
    },
    {
      "type": "Organization",
      "@id": "_:supplier-app",
      "name": "Example Inc"
    },
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "relationship": [
        {
          "type": "Relationship",
          "relationshipType": "DESCRIBES",
          "from": "SPDXRef-DOCUMENT",
          "to": ["SPDXRef-App"]
        }
      ]
    }
  ]
}`)

var certinSpdx30NoVersion = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "certin-test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-App"],
      "profileConformance": ["core", "software", "licensing"]
    },
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "specVersion": "3.0.1",
      "created": "2024-01-01T00:00:00Z",
      "createdBy": ["_:author"]
    },
    {
      "type": "Person",
      "@id": "_:author",
      "name": "Test Author"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-App",
      "name": "my-application",
      "description": "Application component",
      "primaryPurpose": "application",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "suppliedBy": "_:supplier-app"
    },
    {
      "type": "Organization",
      "@id": "_:supplier-app",
      "name": "Example Inc"
    },
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "relationship": [
        {
          "type": "Relationship",
          "relationshipType": "DESCRIBES",
          "from": "SPDXRef-DOCUMENT",
          "to": ["SPDXRef-App"]
        }
      ]
    }
  ]
}`)

var certinSpdx30NoDescription = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "certin-test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-App"],
      "profileConformance": ["core", "software", "licensing"]
    },
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "specVersion": "3.0.1",
      "created": "2024-01-01T00:00:00Z",
      "createdBy": ["_:author"]
    },
    {
      "type": "Person",
      "@id": "_:author",
      "name": "Test Author"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-App",
      "name": "my-application",
      "packageVersion": "1.0.0",
      "primaryPurpose": "application",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "suppliedBy": "_:supplier-app"
    },
    {
      "type": "Organization",
      "@id": "_:supplier-app",
      "name": "Example Inc"
    },
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "relationship": [
        {
          "type": "Relationship",
          "relationshipType": "DESCRIBES",
          "from": "SPDXRef-DOCUMENT",
          "to": ["SPDXRef-App"]
        }
      ]
    }
  ]
}`)

var certinSpdx30NoSupplier = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "certin-test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-App"],
      "profileConformance": ["core", "software", "licensing"]
    },
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "specVersion": "3.0.1",
      "created": "2024-01-01T00:00:00Z",
      "createdBy": ["_:author"]
    },
    {
      "type": "Person",
      "@id": "_:author",
      "name": "Test Author"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-App",
      "name": "my-application",
      "packageVersion": "1.0.0",
      "description": "Application component",
      "primaryPurpose": "application",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT"
    },
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "relationship": [
        {
          "type": "Relationship",
          "relationshipType": "DESCRIBES",
          "from": "SPDXRef-DOCUMENT",
          "to": ["SPDXRef-App"]
        }
      ]
    }
  ]
}`)

var certinSpdx30NoLicense = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "certin-test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-App"],
      "profileConformance": ["core", "software", "licensing"]
    },
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "specVersion": "3.0.1",
      "created": "2024-01-01T00:00:00Z",
      "createdBy": ["_:author"]
    },
    {
      "type": "Person",
      "@id": "_:author",
      "name": "Test Author"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-App",
      "name": "my-application",
      "packageVersion": "1.0.0",
      "description": "Application component",
      "primaryPurpose": "application",
      "downloadLocation": "NOASSERTION",
      "suppliedBy": "_:supplier-app"
    },
    {
      "type": "Organization",
      "@id": "_:supplier-app",
      "name": "Example Inc"
    },
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "relationship": [
        {
          "type": "Relationship",
          "relationshipType": "DESCRIBES",
          "from": "SPDXRef-DOCUMENT",
          "to": ["SPDXRef-App"]
        }
      ]
    }
  ]
}`)

var certinSpdx30NoDeps = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "certin-test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-App"],
      "profileConformance": ["core", "software", "licensing"]
    },
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "specVersion": "3.0.1",
      "created": "2024-01-01T00:00:00Z",
      "createdBy": ["_:author"]
    },
    {
      "type": "Person",
      "@id": "_:author",
      "name": "Test Author"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-App",
      "name": "my-application",
      "packageVersion": "1.0.0",
      "description": "Application component",
      "primaryPurpose": "application",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "suppliedBy": "_:supplier-app"
    },
    {
      "type": "Organization",
      "@id": "_:supplier-app",
      "name": "Example Inc"
    },
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "relationship": [
        {
          "type": "Relationship",
          "relationshipType": "DESCRIBES",
          "from": "SPDXRef-DOCUMENT",
          "to": ["SPDXRef-App"]
        }
      ]
    }
  ]
}`)

var certinSpdx30NoHash = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "certin-test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-App"],
      "profileConformance": ["core", "software", "licensing"]
    },
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "specVersion": "3.0.1",
      "created": "2024-01-01T00:00:00Z",
      "createdBy": ["_:author"]
    },
    {
      "type": "Person",
      "@id": "_:author",
      "name": "Test Author"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-App",
      "name": "my-application",
      "packageVersion": "1.0.0",
      "description": "Application component",
      "primaryPurpose": "application",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "suppliedBy": "_:supplier-app"
    },
    {
      "type": "Organization",
      "@id": "_:supplier-app",
      "name": "Example Inc"
    },
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "relationship": [
        {
          "type": "Relationship",
          "relationshipType": "DESCRIBES",
          "from": "SPDXRef-DOCUMENT",
          "to": ["SPDXRef-App"]
        }
      ]
    }
  ]
}`)

var certinSpdx30NoAuthor = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "certin-test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-App"],
      "profileConformance": ["core", "software", "licensing"]
    },
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "specVersion": "3.0.1",
      "created": "2024-01-01T00:00:00Z"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-App",
      "name": "my-application",
      "packageVersion": "1.0.0",
      "description": "Application component",
      "primaryPurpose": "application",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "suppliedBy": "_:supplier-app"
    },
    {
      "type": "Organization",
      "@id": "_:supplier-app",
      "name": "Example Inc"
    },
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "relationship": [
        {
          "type": "Relationship",
          "relationshipType": "DESCRIBES",
          "from": "SPDXRef-DOCUMENT",
          "to": ["SPDXRef-App"]
        }
      ]
    }
  ]
}`)

var certinSpdx30NoTimestamp = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "certin-test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-App"],
      "profileConformance": ["core", "software", "licensing"]
    },
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "specVersion": "3.0.1",
      "createdBy": ["_:author"]
    },
    {
      "type": "Person",
      "@id": "_:author",
      "name": "Test Author"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-App",
      "name": "my-application",
      "packageVersion": "1.0.0",
      "description": "Application component",
      "primaryPurpose": "application",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "suppliedBy": "_:supplier-app"
    },
    {
      "type": "Organization",
      "@id": "_:supplier-app",
      "name": "Example Inc"
    },
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "relationship": [
        {
          "type": "Relationship",
          "relationshipType": "DESCRIBES",
          "from": "SPDXRef-DOCUMENT",
          "to": ["SPDXRef-App"]
        }
      ]
    }
  ]
}`)

var certinSpdx30NoPURL = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "certin-test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-App"],
      "profileConformance": ["core", "software", "licensing"]
    },
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "specVersion": "3.0.1",
      "created": "2024-01-01T00:00:00Z",
      "createdBy": ["_:author"]
    },
    {
      "type": "Person",
      "@id": "_:author",
      "name": "Test Author"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-App",
      "name": "my-application",
      "packageVersion": "1.0.0",
      "description": "Application component",
      "primaryPurpose": "application",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "suppliedBy": "_:supplier-app"
    },
    {
      "type": "Organization",
      "@id": "_:supplier-app",
      "name": "Example Inc"
    },
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "relationship": [
        {
          "type": "Relationship",
          "relationshipType": "DESCRIBES",
          "from": "SPDXRef-DOCUMENT",
          "to": ["SPDXRef-App"]
        }
      ]
    }
  ]
}`)

var certinSpdx30ToolAuthor = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "certin-test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-App"],
      "profileConformance": ["core", "software", "licensing"]
    },
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "specVersion": "3.0.1",
      "created": "2024-01-01T00:00:00Z",
      "createdBy": ["_:tool"]
    },
    {
      "type": "Tool",
      "@id": "_:tool",
      "name": "test-generator"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-App",
      "name": "my-application",
      "packageVersion": "1.0.0",
      "description": "Application component",
      "primaryPurpose": "application",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "suppliedBy": "_:supplier-app"
    },
    {
      "type": "Organization",
      "@id": "_:supplier-app",
      "name": "Example Inc"
    },
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "relationship": [
        {
          "type": "Relationship",
          "relationshipType": "DESCRIBES",
          "from": "SPDXRef-DOCUMENT",
          "to": ["SPDXRef-App"]
        }
      ]
    }
  ]
}`)

var certinSpdx30OrgAuthor = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "certin-test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-App"],
      "profileConformance": ["core", "software", "licensing"]
    },
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "specVersion": "3.0.1",
      "created": "2024-01-01T00:00:00Z",
      "createdBy": ["_:org"]
    },
    {
      "type": "Organization",
      "@id": "_:org",
      "name": "Example Inc"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-App",
      "name": "my-application",
      "packageVersion": "1.0.0",
      "description": "Application component",
      "primaryPurpose": "application",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "suppliedBy": "_:supplier-app"
    },
    {
      "type": "Organization",
      "@id": "_:supplier-app",
      "name": "Example Inc"
    },
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "relationship": [
        {
          "type": "Relationship",
          "relationshipType": "DESCRIBES",
          "from": "SPDXRef-DOCUMENT",
          "to": ["SPDXRef-App"]
        }
      ]
    }
  ]
}`)

var certinSpdx30Orphan = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "certin-test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-App", "SPDXRef-Lib", "SPDXRef-Orphan", "_:supplier-app", "_:supplier-lib", "_:supplier-orphan"],
      "profileConformance": ["core", "software", "licensing"]
    },
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "specVersion": "3.0.1",
      "created": "2024-01-01T00:00:00Z",
      "createdBy": ["_:author"]
    },
    {
      "type": "Person",
      "@id": "_:author",
      "name": "Test Author"
    },
    {
      "type": "Organization",
      "@id": "_:supplier-app",
      "name": "Example Inc"
    },
    {
      "type": "Organization",
      "@id": "_:supplier-lib",
      "name": "Open Source Org"
    },
    {
      "type": "Organization",
      "@id": "_:supplier-orphan",
      "name": "Orphan Vendor"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-App",
      "name": "my-application",
      "packageVersion": "1.0.0",
      "description": "Application component",
      "primaryPurpose": "application",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "suppliedBy": "_:supplier-app",
      "verifiedUsing": [
        {"type": "Hash", "algorithm": "sha256", "hashValue": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
      ]
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-Lib",
      "name": "my-library",
      "packageVersion": "2.0.0",
      "description": "Library component",
      "primaryPurpose": "library",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "Apache-2.0",
      "suppliedBy": "_:supplier-lib",
      "verifiedUsing": [
        {"type": "Hash", "algorithm": "sha256", "hashValue": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
      ]
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-Orphan",
      "name": "orphan-library",
      "packageVersion": "3.0.0",
      "description": "Orphan library",
      "primaryPurpose": "library",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "BSD-3-Clause",
      "suppliedBy": "_:supplier-orphan",
      "verifiedUsing": [
        {"type": "Hash", "algorithm": "sha256", "hashValue": "b5d4045c3f466fa91fe2cc6abe79232a1a57cdf104f7a26e716e0a1e2789df78"}
      ]
    },
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "relationship": [
        {
          "type": "Relationship",
          "relationshipType": "DESCRIBES",
          "from": "SPDXRef-DOCUMENT",
          "to": ["SPDXRef-App"]
        },
        {
          "type": "Relationship",
          "relationshipType": "DEPENDS_ON",
          "from": "SPDXRef-App",
          "to": ["SPDXRef-Lib"],
          "completeness": "complete"
        }
      ]
    }
  ]
}`)

var certinSpdx30LogicalComp = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "certin-test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-App"],
      "profileConformance": ["core", "software", "licensing"]
    },
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "specVersion": "3.0.1",
      "created": "2024-01-01T00:00:00Z",
      "createdBy": ["_:author"]
    },
    {
      "type": "Person",
      "@id": "_:author",
      "name": "Test Author"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-App",
      "name": "my-application",
      "packageVersion": "1.0.0",
      "description": "Application component",
      "primaryPurpose": "application",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "suppliedBy": "_:supplier-app"
    },
    {
      "type": "Organization",
      "@id": "_:supplier-app",
      "name": "Example Inc"
    },
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "relationship": [
        {
          "type": "Relationship",
          "relationshipType": "DESCRIBES",
          "from": "SPDXRef-DOCUMENT",
          "to": ["SPDXRef-App"]
        }
      ]
    }
  ]
}`)

var certinSpdx30NoKnownUnknown = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "certin-test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-App", "SPDXRef-Lib"],
      "profileConformance": ["core", "software", "licensing"]
    },
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "specVersion": "3.0.1",
      "created": "2024-01-01T00:00:00Z",
      "createdBy": ["_:author"]
    },
    {
      "type": "Person",
      "@id": "_:author",
      "name": "Test Author"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-App",
      "name": "my-application",
      "packageVersion": "1.0.0",
      "description": "Application component",
      "primaryPurpose": "application",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "suppliedBy": "_:supplier-app"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-Lib",
      "name": "my-library",
      "packageVersion": "2.0.0",
      "description": "Library component",
      "primaryPurpose": "library",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "Apache-2.0",
      "suppliedBy": "_:supplier-lib"
    },
    {
      "type": "Organization",
      "@id": "_:supplier-app",
      "name": "Example Inc"
    },
    {
      "type": "Organization",
      "@id": "_:supplier-lib",
      "name": "Open Source Org"
    },
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "relationship": [
        {
          "type": "Relationship",
          "relationshipType": "DESCRIBES",
          "from": "SPDXRef-DOCUMENT",
          "to": ["SPDXRef-App"]
        },
        {
          "type": "Relationship",
          "relationshipType": "DEPENDS_ON",
          "from": "SPDXRef-App",
          "to": ["SPDXRef-Lib"]
        }
      ]
    }
  ]
}`)

var certinSpdx30EmptyAdditionalPurpose = []byte(`{
  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "name": "certin-test",
      "creationInfo": "_:creationinfo",
      "element": ["SPDXRef-App", "SPDXRef-File-App"],
      "profileConformance": ["core", "software", "licensing"]
    },
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "specVersion": "3.0.1",
      "created": "2024-01-01T00:00:00Z",
      "createdBy": ["_:author"]
    },
    {
      "type": "Person",
      "@id": "_:author",
      "name": "Test Author"
    },
    {
      "type": "software_Package",
      "spdxId": "SPDXRef-App",
      "name": "my-application",
      "packageVersion": "1.0.0",
      "description": "Application component",
      "primaryPurpose": "application",
      "downloadLocation": "NOASSERTION",
      "licenseConcluded": "MIT",
      "suppliedBy": "_:supplier-app"
    },
    {
      "type": "software_File",
      "spdxId": "SPDXRef-File-App",
      "name": "app.jar"
    },
    {
      "type": "Organization",
      "@id": "_:supplier-app",
      "name": "Example Inc"
    },
    {
      "type": "SpdxDocument",
      "spdxId": "SPDXRef-DOCUMENT",
      "relationship": [
        {
          "type": "Relationship",
          "relationshipType": "DESCRIBES",
          "from": "SPDXRef-DOCUMENT",
          "to": ["SPDXRef-App"]
        },
        {
          "type": "Relationship",
          "relationshipType": "hasDistributionArtifact",
          "from": "SPDXRef-App",
          "to": ["SPDXRef-File-App"]
        }
      ]
    }
  ]
}`)

// ============================================================================
// CDX Fixtures
// ============================================================================

var certinCdxComplete = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:certin-complete",
  "version": 1,
  "metadata": {
    "timestamp": "2024-01-01T00:00:00Z",
    "authors": [{"name": "Test Author"}],
    "component": {
      "type": "application",
      "bom-ref": "primary",
      "name": "my-application",
      "version": "1.0.0",
      "description": "Primary application component",
      "supplier": {"name": "Example Inc"},
      "purl": "pkg:maven/com.example/app@1.0.0",
      "hashes": [{"alg": "SHA-256", "content": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}],
      "licenses": [{"license": {"id": "MIT"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "app.jar"},
        {"name": "bsi:component:executable", "value": "executable"},
        {"name": "bsi:component:archive", "value": "no archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  },
  "components": [
    {
      "type": "library",
      "bom-ref": "dep",
      "name": "my-library",
      "version": "2.0.0",
      "description": "Library component",
      "supplier": {"name": "Open Source Org"},
      "purl": "pkg:maven/com.example/lib@2.0.0",
      "hashes": [{"alg": "SHA-256", "content": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"}],
      "licenses": [{"license": {"id": "Apache-2.0"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "lib.jar"},
        {"name": "bsi:component:executable", "value": "non-executable"},
        {"name": "bsi:component:archive", "value": "archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  ],
  "dependencies": [
    {"ref": "primary", "dependsOn": ["dep"]}
  ],
  "compositions": [
    {"assembly": ["primary", "dep"], "aggregate": "complete"}
  ]
}`)

var certinCdxNoName = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:certin-test",
  "version": 1,
  "metadata": {
    "timestamp": "2024-01-01T00:00:00Z",
    "authors": [{"name": "Test Author"}],
    "component": {
      "type": "application",
      "bom-ref": "primary",
      "version": "1.0.0",
      "description": "Primary application component",
      "supplier": {"name": "Example Inc"},
      "purl": "pkg:maven/com.example/app@1.0.0",
      "hashes": [{"alg": "SHA-256", "content": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}],
      "licenses": [{"license": {"id": "MIT"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "app.jar"},
        {"name": "bsi:component:executable", "value": "executable"},
        {"name": "bsi:component:archive", "value": "no archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  },
  "components": [
    {
      "type": "library",
      "bom-ref": "dep",
      "version": "2.0.0",
      "description": "Library component",
      "supplier": {"name": "Open Source Org"},
      "purl": "pkg:maven/com.example/lib@2.0.0",
      "hashes": [{"alg": "SHA-256", "content": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"}],
      "licenses": [{"license": {"id": "Apache-2.0"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "lib.jar"},
        {"name": "bsi:component:executable", "value": "non-executable"},
        {"name": "bsi:component:archive", "value": "archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  ],
  "dependencies": [
    {"ref": "primary", "dependsOn": ["dep"]}
  ],
  "compositions": [
    {"assembly": ["primary", "dep"], "aggregate": "complete"}
  ]
}`)

var certinCdxNoVersion = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:certin-test",
  "version": 1,
  "metadata": {
    "timestamp": "2024-01-01T00:00:00Z",
    "authors": [{"name": "Test Author"}],
    "component": {
      "type": "application",
      "bom-ref": "primary",
      "name": "my-application",
      "description": "Primary application component",
      "supplier": {"name": "Example Inc"},
      "purl": "pkg:maven/com.example/app@1.0.0",
      "hashes": [{"alg": "SHA-256", "content": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}],
      "licenses": [{"license": {"id": "MIT"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "app.jar"},
        {"name": "bsi:component:executable", "value": "executable"},
        {"name": "bsi:component:archive", "value": "no archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  },
  "components": [
    {
      "type": "library",
      "bom-ref": "dep",
      "name": "my-library",
      "description": "Library component",
      "supplier": {"name": "Open Source Org"},
      "purl": "pkg:maven/com.example/lib@2.0.0",
      "hashes": [{"alg": "SHA-256", "content": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"}],
      "licenses": [{"license": {"id": "Apache-2.0"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "lib.jar"},
        {"name": "bsi:component:executable", "value": "non-executable"},
        {"name": "bsi:component:archive", "value": "archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  ],
  "dependencies": [
    {"ref": "primary", "dependsOn": ["dep"]}
  ],
  "compositions": [
    {"assembly": ["primary", "dep"], "aggregate": "complete"}
  ]
}`)

var certinCdxNoDescription = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:certin-test",
  "version": 1,
  "metadata": {
    "timestamp": "2024-01-01T00:00:00Z",
    "authors": [{"name": "Test Author"}],
    "component": {
      "type": "application",
      "bom-ref": "primary",
      "name": "my-application",
      "version": "1.0.0",
      "supplier": {"name": "Example Inc"},
      "purl": "pkg:maven/com.example/app@1.0.0",
      "hashes": [{"alg": "SHA-256", "content": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}],
      "licenses": [{"license": {"id": "MIT"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "app.jar"},
        {"name": "bsi:component:executable", "value": "executable"},
        {"name": "bsi:component:archive", "value": "no archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  },
  "components": [
    {
      "type": "library",
      "bom-ref": "dep",
      "name": "my-library",
      "version": "2.0.0",
      "supplier": {"name": "Open Source Org"},
      "purl": "pkg:maven/com.example/lib@2.0.0",
      "hashes": [{"alg": "SHA-256", "content": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"}],
      "licenses": [{"license": {"id": "Apache-2.0"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "lib.jar"},
        {"name": "bsi:component:executable", "value": "non-executable"},
        {"name": "bsi:component:archive", "value": "archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  ],
  "dependencies": [
    {"ref": "primary", "dependsOn": ["dep"]}
  ],
  "compositions": [
    {"assembly": ["primary", "dep"], "aggregate": "complete"}
  ]
}`)

var certinCdxNoSupplier = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:certin-test",
  "version": 1,
  "metadata": {
    "timestamp": "2024-01-01T00:00:00Z",
    "authors": [{"name": "Test Author"}],
    "component": {
      "type": "application",
      "bom-ref": "primary",
      "name": "my-application",
      "version": "1.0.0",
      "description": "Primary application component",
      "purl": "pkg:maven/com.example/app@1.0.0",
      "hashes": [{"alg": "SHA-256", "content": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}],
      "licenses": [{"license": {"id": "MIT"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "app.jar"},
        {"name": "bsi:component:executable", "value": "executable"},
        {"name": "bsi:component:archive", "value": "no archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  },
  "components": [
    {
      "type": "library",
      "bom-ref": "dep",
      "name": "my-library",
      "version": "2.0.0",
      "description": "Library component",
      "purl": "pkg:maven/com.example/lib@2.0.0",
      "hashes": [{"alg": "SHA-256", "content": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"}],
      "licenses": [{"license": {"id": "Apache-2.0"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "lib.jar"},
        {"name": "bsi:component:executable", "value": "non-executable"},
        {"name": "bsi:component:archive", "value": "archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  ],
  "dependencies": [
    {"ref": "primary", "dependsOn": ["dep"]}
  ],
  "compositions": [
    {"assembly": ["primary", "dep"], "aggregate": "complete"}
  ]
}`)

var certinCdxNoLicense = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:certin-test",
  "version": 1,
  "metadata": {
    "timestamp": "2024-01-01T00:00:00Z",
    "authors": [{"name": "Test Author"}],
    "component": {
      "type": "application",
      "bom-ref": "primary",
      "name": "my-application",
      "version": "1.0.0",
      "description": "Primary application component",
      "supplier": {"name": "Example Inc"},
      "purl": "pkg:maven/com.example/app@1.0.0",
      "hashes": [{"alg": "SHA-256", "content": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}],
      "properties": [
        {"name": "bsi:component:filename", "value": "app.jar"},
        {"name": "bsi:component:executable", "value": "executable"},
        {"name": "bsi:component:archive", "value": "no archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  },
  "components": [
    {
      "type": "library",
      "bom-ref": "dep",
      "name": "my-library",
      "version": "2.0.0",
      "description": "Library component",
      "supplier": {"name": "Open Source Org"},
      "purl": "pkg:maven/com.example/lib@2.0.0",
      "hashes": [{"alg": "SHA-256", "content": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"}],
      "properties": [
        {"name": "bsi:component:filename", "value": "lib.jar"},
        {"name": "bsi:component:executable", "value": "non-executable"},
        {"name": "bsi:component:archive", "value": "archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  ],
  "dependencies": [
    {"ref": "primary", "dependsOn": ["dep"]}
  ],
  "compositions": [
    {"assembly": ["primary", "dep"], "aggregate": "complete"}
  ]
}`)

var certinCdxNoDeps = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:certin-test",
  "version": 1,
  "metadata": {
    "timestamp": "2024-01-01T00:00:00Z",
    "authors": [{"name": "Test Author"}],
    "component": {
      "type": "application",
      "bom-ref": "primary",
      "name": "my-application",
      "version": "1.0.0",
      "description": "Primary application component",
      "supplier": {"name": "Example Inc"},
      "purl": "pkg:maven/com.example/app@1.0.0",
      "hashes": [{"alg": "SHA-256", "content": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}],
      "licenses": [{"license": {"id": "MIT"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "app.jar"},
        {"name": "bsi:component:executable", "value": "executable"},
        {"name": "bsi:component:archive", "value": "no archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  },
  "components": [
    {
      "type": "library",
      "bom-ref": "dep",
      "name": "my-library",
      "version": "2.0.0",
      "description": "Library component",
      "supplier": {"name": "Open Source Org"},
      "purl": "pkg:maven/com.example/lib@2.0.0",
      "hashes": [{"alg": "SHA-256", "content": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"}],
      "licenses": [{"license": {"id": "Apache-2.0"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "lib.jar"},
        {"name": "bsi:component:executable", "value": "non-executable"},
        {"name": "bsi:component:archive", "value": "archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  ],
  "compositions": [
    {"assembly": ["primary", "dep"], "aggregate": "complete"}
  ]
}`)

var certinCdxNoHash = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:certin-test",
  "version": 1,
  "metadata": {
    "timestamp": "2024-01-01T00:00:00Z",
    "authors": [{"name": "Test Author"}],
    "component": {
      "type": "application",
      "bom-ref": "primary",
      "name": "my-application",
      "version": "1.0.0",
      "description": "Primary application component",
      "supplier": {"name": "Example Inc"},
      "purl": "pkg:maven/com.example/app@1.0.0",
      "licenses": [{"license": {"id": "MIT"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "app.jar"},
        {"name": "bsi:component:executable", "value": "executable"},
        {"name": "bsi:component:archive", "value": "no archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  },
  "components": [
    {
      "type": "library",
      "bom-ref": "dep",
      "name": "my-library",
      "version": "2.0.0",
      "description": "Library component",
      "supplier": {"name": "Open Source Org"},
      "purl": "pkg:maven/com.example/lib@2.0.0",
      "licenses": [{"license": {"id": "Apache-2.0"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "lib.jar"},
        {"name": "bsi:component:executable", "value": "non-executable"},
        {"name": "bsi:component:archive", "value": "archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  ],
  "dependencies": [
    {"ref": "primary", "dependsOn": ["dep"]}
  ],
  "compositions": [
    {"assembly": ["primary", "dep"], "aggregate": "complete"}
  ]
}`)

var certinCdxNoAuthor = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:certin-test",
  "version": 1,
  "metadata": {
    "timestamp": "2024-01-01T00:00:00Z",
    "component": {
      "type": "application",
      "bom-ref": "primary",
      "name": "my-application",
      "version": "1.0.0",
      "description": "Primary application component",
      "supplier": {"name": "Example Inc"},
      "purl": "pkg:maven/com.example/app@1.0.0",
      "hashes": [{"alg": "SHA-256", "content": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}],
      "licenses": [{"license": {"id": "MIT"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "app.jar"},
        {"name": "bsi:component:executable", "value": "executable"},
        {"name": "bsi:component:archive", "value": "no archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  },
  "components": [
    {
      "type": "library",
      "bom-ref": "dep",
      "name": "my-library",
      "version": "2.0.0",
      "description": "Library component",
      "supplier": {"name": "Open Source Org"},
      "purl": "pkg:maven/com.example/lib@2.0.0",
      "hashes": [{"alg": "SHA-256", "content": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"}],
      "licenses": [{"license": {"id": "Apache-2.0"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "lib.jar"},
        {"name": "bsi:component:executable", "value": "non-executable"},
        {"name": "bsi:component:archive", "value": "archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  ],
  "dependencies": [
    {"ref": "primary", "dependsOn": ["dep"]}
  ],
  "compositions": [
    {"assembly": ["primary", "dep"], "aggregate": "complete"}
  ]
}`)

var certinCdxNoTimestamp = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:certin-test",
  "version": 1,
  "metadata": {
    "authors": [{"name": "Test Author"}],
    "component": {
      "type": "application",
      "bom-ref": "primary",
      "name": "my-application",
      "version": "1.0.0",
      "description": "Primary application component",
      "supplier": {"name": "Example Inc"},
      "purl": "pkg:maven/com.example/app@1.0.0",
      "hashes": [{"alg": "SHA-256", "content": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}],
      "licenses": [{"license": {"id": "MIT"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "app.jar"},
        {"name": "bsi:component:executable", "value": "executable"},
        {"name": "bsi:component:archive", "value": "no archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  },
  "components": [
    {
      "type": "library",
      "bom-ref": "dep",
      "name": "my-library",
      "version": "2.0.0",
      "description": "Library component",
      "supplier": {"name": "Open Source Org"},
      "purl": "pkg:maven/com.example/lib@2.0.0",
      "hashes": [{"alg": "SHA-256", "content": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"}],
      "licenses": [{"license": {"id": "Apache-2.0"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "lib.jar"},
        {"name": "bsi:component:executable", "value": "non-executable"},
        {"name": "bsi:component:archive", "value": "archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  ],
  "dependencies": [
    {"ref": "primary", "dependsOn": ["dep"]}
  ],
  "compositions": [
    {"assembly": ["primary", "dep"], "aggregate": "complete"}
  ]
}`)

var certinCdxNoPURL = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:certin-test",
  "version": 1,
  "metadata": {
    "timestamp": "2024-01-01T00:00:00Z",
    "authors": [{"name": "Test Author"}],
    "component": {
      "type": "application",
      "bom-ref": "primary",
      "name": "my-application",
      "version": "1.0.0",
      "description": "Primary application component",
      "supplier": {"name": "Example Inc"},
      "hashes": [{"alg": "SHA-256", "content": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}],
      "licenses": [{"license": {"id": "MIT"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "app.jar"},
        {"name": "bsi:component:executable", "value": "executable"},
        {"name": "bsi:component:archive", "value": "no archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  },
  "components": [
    {
      "type": "library",
      "bom-ref": "dep",
      "name": "my-library",
      "version": "2.0.0",
      "description": "Library component",
      "supplier": {"name": "Open Source Org"},
      "hashes": [{"alg": "SHA-256", "content": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"}],
      "licenses": [{"license": {"id": "Apache-2.0"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "lib.jar"},
        {"name": "bsi:component:executable", "value": "non-executable"},
        {"name": "bsi:component:archive", "value": "archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  ],
  "dependencies": [
    {"ref": "primary", "dependsOn": ["dep"]}
  ],
  "compositions": [
    {"assembly": ["primary", "dep"], "aggregate": "complete"}
  ]
}`)

var certinCdxOrphan = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:certin-test",
  "version": 1,
  "metadata": {
    "timestamp": "2024-01-01T00:00:00Z",
    "authors": [{"name": "Test Author"}],
    "component": {
      "type": "application",
      "bom-ref": "primary",
      "name": "my-application",
      "version": "1.0.0",
      "description": "Primary application component",
      "supplier": {"name": "Example Inc"},
      "purl": "pkg:maven/com.example/app@1.0.0",
      "hashes": [{"alg": "SHA-256", "content": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}],
      "licenses": [{"license": {"id": "MIT"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "app.jar"},
        {"name": "bsi:component:executable", "value": "executable"},
        {"name": "bsi:component:archive", "value": "no archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  },
  "components": [
    {
      "type": "library",
      "bom-ref": "dep",
      "name": "my-library",
      "version": "2.0.0",
      "description": "Library component",
      "supplier": {"name": "Open Source Org"},
      "purl": "pkg:maven/com.example/lib@2.0.0",
      "hashes": [{"alg": "SHA-256", "content": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"}],
      "licenses": [{"license": {"id": "Apache-2.0"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "lib.jar"},
        {"name": "bsi:component:executable", "value": "non-executable"},
        {"name": "bsi:component:archive", "value": "archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    },
    {
      "type": "library",
      "bom-ref": "orphan",
      "name": "orphan-library",
      "version": "3.0.0",
      "description": "Orphan library",
      "supplier": {"name": "Orphan Vendor"},
      "purl": "pkg:maven/com.example/orphan@3.0.0",
      "hashes": [{"alg": "SHA-256", "content": "b5d4045c3f466fa91fe2cc6abe79232a1a57cdf104f7a26e716e0a1e2789df78"}],
      "licenses": [{"license": {"id": "BSD-3-Clause"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "orphan.jar"},
        {"name": "bsi:component:executable", "value": "false"},
        {"name": "bsi:component:archive", "value": "true"},
        {"name": "bsi:component:structured", "value": "true"}
      ]
    }
  ],
  "dependencies": [
    {"ref": "primary", "dependsOn": ["dep"]}
  ],
  "compositions": [
    {"assembly": ["primary", "dep", "orphan"], "aggregate": "complete"}
  ]
}`)

var certinCdxNoProps = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:certin-test",
  "version": 1,
  "metadata": {
    "timestamp": "2024-01-01T00:00:00Z",
    "authors": [{"name": "Test Author"}],
    "component": {
      "type": "application",
      "bom-ref": "primary",
      "name": "my-application",
      "version": "1.0.0",
      "description": "Primary application component",
      "supplier": {"name": "Example Inc"},
      "purl": "pkg:maven/com.example/app@1.0.0",
      "hashes": [{"alg": "SHA-256", "content": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}],
      "licenses": [{"license": {"id": "MIT"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "app.jar"}
      ]
    }
  },
  "components": [
    {
      "type": "library",
      "bom-ref": "dep",
      "name": "my-library",
      "version": "2.0.0",
      "description": "Library component",
      "supplier": {"name": "Open Source Org"},
      "purl": "pkg:maven/com.example/lib@2.0.0",
      "hashes": [{"alg": "SHA-256", "content": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"}],
      "licenses": [{"license": {"id": "Apache-2.0"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "lib.jar"}
      ]
    }
  ],
  "dependencies": [
    {"ref": "primary", "dependsOn": ["dep"]}
  ],
  "compositions": [
    {"assembly": ["primary", "dep"], "aggregate": "complete"}
  ]
}`)

var certinCdxLogicalComp = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:certin-test",
  "version": 1,
  "metadata": {
    "timestamp": "2024-01-01T00:00:00Z",
    "authors": [{"name": "Test Author"}],
    "component": {
      "type": "application",
      "bom-ref": "primary",
      "name": "my-application",
      "version": "1.0.0",
      "description": "Primary application component",
      "supplier": {"name": "Example Inc"},
      "purl": "pkg:maven/com.example/app@1.0.0",
      "hashes": [{"alg": "SHA-256", "content": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}],
      "licenses": [{"license": {"id": "MIT"}}]
    }
  },
  "components": [
    {
      "type": "library",
      "bom-ref": "dep",
      "name": "my-library",
      "version": "2.0.0",
      "description": "Library component",
      "supplier": {"name": "Open Source Org"},
      "purl": "pkg:maven/com.example/lib@2.0.0",
      "hashes": [{"alg": "SHA-256", "content": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"}],
      "licenses": [{"license": {"id": "Apache-2.0"}}]
    }
  ],
  "dependencies": [
    {"ref": "primary", "dependsOn": ["dep"]}
  ],
  "compositions": [
    {"assembly": ["primary", "dep"], "aggregate": "complete"}
  ]
}`)

var certinCdxNoKnownUnknown = []byte(`{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:certin-test",
  "version": 1,
  "metadata": {
    "timestamp": "2024-01-01T00:00:00Z",
    "authors": [{"name": "Test Author"}],
    "component": {
      "type": "application",
      "bom-ref": "primary",
      "name": "my-application",
      "version": "1.0.0",
      "description": "Primary application component",
      "supplier": {"name": "Example Inc"},
      "purl": "pkg:maven/com.example/app@1.0.0",
      "hashes": [{"alg": "SHA-256", "content": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}],
      "licenses": [{"license": {"id": "MIT"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "app.jar"},
        {"name": "bsi:component:executable", "value": "executable"},
        {"name": "bsi:component:archive", "value": "no archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  },
  "components": [
    {
      "type": "library",
      "bom-ref": "dep",
      "name": "my-library",
      "version": "2.0.0",
      "description": "Library component",
      "supplier": {"name": "Open Source Org"},
      "purl": "pkg:maven/com.example/lib@2.0.0",
      "hashes": [{"alg": "SHA-256", "content": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"}],
      "licenses": [{"license": {"id": "Apache-2.0"}}],
      "properties": [
        {"name": "bsi:component:filename", "value": "lib.jar"},
        {"name": "bsi:component:executable", "value": "non-executable"},
        {"name": "bsi:component:archive", "value": "archive"},
        {"name": "bsi:component:structured", "value": "structured"}
      ]
    }
  ],
  "dependencies": [
    {"ref": "primary", "dependsOn": ["dep"]}
  ]
}`)

// ============================================================================
// Test helper
// ============================================================================

func runCertInScoreTest(t *testing.T, name string, data []byte, fn func(sbom.Document) float64, expected float64) {
	t.Run(name, func(t *testing.T) {
		doc, err := sbom.NewSBOMDocumentFromBytes(context.Background(), data, sbom.Signature{})
		require.NoError(t, err)
		score := fn(doc)
		assert.InDelta(t, expected, score, 0.01, "score mismatch for %s", name)
	})
}

// ============================================================================
// 1. comp_name
// ============================================================================

func TestCertInCompName(t *testing.T) {
	runCertInScoreTest(t, "SPDX 2.3 present", certinSpdx23Complete, func(d sbom.Document) float64 { return CertInCompName(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 2.3 missing", certinSpdx23NoName, func(d sbom.Document) float64 { return CertInCompName(d).Score }, 0.0)
	runCertInScoreTest(t, "SPDX 3.0 present", certinSpdx30Complete, func(d sbom.Document) float64 { return CertInCompName(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 3.0 missing", certinSpdx30NoName, func(d sbom.Document) float64 { return CertInCompName(d).Score }, 0.0)
	runCertInScoreTest(t, "CDX present", certinCdxComplete, func(d sbom.Document) float64 { return CertInCompName(d).Score }, 10.0)
	runCertInScoreTest(t, "CDX missing", certinCdxNoName, func(d sbom.Document) float64 { return CertInCompName(d).Score }, 0.0)
}

// ============================================================================
// 2. comp_version
// ============================================================================

func TestCertInCompVersion(t *testing.T) {
	runCertInScoreTest(t, "SPDX 2.3 present", certinSpdx23Complete, func(d sbom.Document) float64 { return CertInCompVersion(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 2.3 missing", certinSpdx23NoVersion, func(d sbom.Document) float64 { return CertInCompVersion(d).Score }, 0.0)
	runCertInScoreTest(t, "SPDX 3.0 present", certinSpdx30Complete, func(d sbom.Document) float64 { return CertInCompVersion(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 3.0 missing", certinSpdx30NoVersion, func(d sbom.Document) float64 { return CertInCompVersion(d).Score }, 0.0)
	runCertInScoreTest(t, "CDX present", certinCdxComplete, func(d sbom.Document) float64 { return CertInCompVersion(d).Score }, 10.0)
	runCertInScoreTest(t, "CDX missing", certinCdxNoVersion, func(d sbom.Document) float64 { return CertInCompVersion(d).Score }, 0.0)
}

// ============================================================================
// 3. comp_description
// ============================================================================

func TestCertInCompDescription(t *testing.T) {
	runCertInScoreTest(t, "SPDX 2.3 present", certinSpdx23Complete, func(d sbom.Document) float64 { return CertInCompDescription(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 2.3 missing", certinSpdx23NoDescription, func(d sbom.Document) float64 { return CertInCompDescription(d).Score }, 0.0)
	runCertInScoreTest(t, "SPDX 3.0 present", certinSpdx30Complete, func(d sbom.Document) float64 { return CertInCompDescription(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 3.0 missing", certinSpdx30NoDescription, func(d sbom.Document) float64 { return CertInCompDescription(d).Score }, 0.0)
	runCertInScoreTest(t, "CDX present", certinCdxComplete, func(d sbom.Document) float64 { return CertInCompDescription(d).Score }, 10.0)
	runCertInScoreTest(t, "CDX missing", certinCdxNoDescription, func(d sbom.Document) float64 { return CertInCompDescription(d).Score }, 0.0)
}

// ============================================================================
// 4. comp_supplier
// ============================================================================

func TestCertInCompSupplier(t *testing.T) {
	runCertInScoreTest(t, "SPDX 2.3 present", certinSpdx23Complete, func(d sbom.Document) float64 { return CertInCompSupplier(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 2.3 missing", certinSpdx23NoSupplier, func(d sbom.Document) float64 { return CertInCompSupplier(d).Score }, 0.0)
	runCertInScoreTest(t, "SPDX 3.0 present", certinSpdx30Complete, func(d sbom.Document) float64 { return CertInCompSupplier(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 3.0 missing", certinSpdx30NoSupplier, func(d sbom.Document) float64 { return CertInCompSupplier(d).Score }, 0.0)
	runCertInScoreTest(t, "CDX present", certinCdxComplete, func(d sbom.Document) float64 { return CertInCompSupplier(d).Score }, 10.0)
	runCertInScoreTest(t, "CDX missing", certinCdxNoSupplier, func(d sbom.Document) float64 { return CertInCompSupplier(d).Score }, 0.0)
}

// ============================================================================
// 5. comp_license
// ============================================================================

func TestCertInCompLicense(t *testing.T) {
	runCertInScoreTest(t, "SPDX 2.3 present", certinSpdx23Complete, func(d sbom.Document) float64 { return CertInCompLicense(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 2.3 missing", certinSpdx23NoLicense, func(d sbom.Document) float64 { return CertInCompLicense(d).Score }, 0.0)
	runCertInScoreTest(t, "SPDX 3.0 present (parser limitation)", certinSpdx30Complete, func(d sbom.Document) float64 { return CertInCompLicense(d).Score }, 0.0)
	runCertInScoreTest(t, "SPDX 3.0 missing", certinSpdx30NoLicense, func(d sbom.Document) float64 { return CertInCompLicense(d).Score }, 0.0)
	runCertInScoreTest(t, "CDX present", certinCdxComplete, func(d sbom.Document) float64 { return CertInCompLicense(d).Score }, 10.0)
	runCertInScoreTest(t, "CDX missing", certinCdxNoLicense, func(d sbom.Document) float64 { return CertInCompLicense(d).Score }, 0.0)
}

// ============================================================================
// 6. comp_dependencies
// ============================================================================

func TestCertInCompDependencies(t *testing.T) {
	runCertInScoreTest(t, "SPDX 2.3 complete", certinSpdx23Complete, func(d sbom.Document) float64 { return CertInCompDependencies(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 2.3 no deps", certinSpdx23NoDeps, func(d sbom.Document) float64 { return CertInCompDependencies(d).Score }, 0.0)
	runCertInScoreTest(t, "SPDX 2.3 orphan", certinSpdx23Orphan, func(d sbom.Document) float64 { return CertInCompDependencies(d).Score }, 6.6666666667)
	runCertInScoreTest(t, "SPDX 3.0 complete (parser limitation)", certinSpdx30Complete, func(d sbom.Document) float64 { return CertInCompDependencies(d).Score }, 0.0)
	runCertInScoreTest(t, "SPDX 3.0 no deps", certinSpdx30NoDeps, func(d sbom.Document) float64 { return CertInCompDependencies(d).Score }, 0.0)
	runCertInScoreTest(t, "SPDX 3.0 orphan (parser limitation)", certinSpdx30Orphan, func(d sbom.Document) float64 { return CertInCompDependencies(d).Score }, 0.0)
	runCertInScoreTest(t, "CDX complete", certinCdxComplete, func(d sbom.Document) float64 { return CertInCompDependencies(d).Score }, 10.0)
	runCertInScoreTest(t, "CDX no deps", certinCdxNoDeps, func(d sbom.Document) float64 { return CertInCompDependencies(d).Score }, 0.0)
	runCertInScoreTest(t, "CDX orphan", certinCdxOrphan, func(d sbom.Document) float64 { return CertInCompDependencies(d).Score }, 6.6666666667)
}

// ============================================================================
// 7. comp_known_unknown
// ============================================================================

func TestCertInKnownUnknown(t *testing.T) {
	runCertInScoreTest(t, "SPDX 2.3 not supported", certinSpdx23Complete, func(d sbom.Document) float64 { return CertInKnownUnknown(d).Score }, 0.0)
	runCertInScoreTest(t, "SPDX 3.0 present (parser limitation)", certinSpdx30Complete, func(d sbom.Document) float64 { return CertInKnownUnknown(d).Score }, 0.0)
	runCertInScoreTest(t, "SPDX 3.0 missing", certinSpdx30NoKnownUnknown, func(d sbom.Document) float64 { return CertInKnownUnknown(d).Score }, 0.0)
	runCertInScoreTest(t, "CDX present", certinCdxComplete, func(d sbom.Document) float64 { return CertInKnownUnknown(d).Score }, 10.0)
	runCertInScoreTest(t, "CDX missing", certinCdxNoKnownUnknown, func(d sbom.Document) float64 { return CertInKnownUnknown(d).Score }, 0.0)
}

// ============================================================================
// 8. comp_hash
// ============================================================================

func TestCertInCompHash(t *testing.T) {
	runCertInScoreTest(t, "SPDX 2.3 present", certinSpdx23Complete, func(d sbom.Document) float64 { return CertInCompHash(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 2.3 missing", certinSpdx23NoHash, func(d sbom.Document) float64 { return CertInCompHash(d).Score }, 0.0)
	runCertInScoreTest(t, "SPDX 3.0 present", certinSpdx30Complete, func(d sbom.Document) float64 { return CertInCompHash(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 3.0 missing", certinSpdx30NoHash, func(d sbom.Document) float64 { return CertInCompHash(d).Score }, 0.0)
	runCertInScoreTest(t, "CDX present", certinCdxComplete, func(d sbom.Document) float64 { return CertInCompHash(d).Score }, 10.0)
	runCertInScoreTest(t, "CDX missing", certinCdxNoHash, func(d sbom.Document) float64 { return CertInCompHash(d).Score }, 0.0)
}

// ============================================================================
// 9. sbom_author
// ============================================================================

func TestCertInSBOMAuthor(t *testing.T) {
	runCertInScoreTest(t, "SPDX 2.3 Person", certinSpdx23Complete, func(d sbom.Document) float64 { return CertInSBOMAuthor(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 2.3 Tool (parser skips Tool creators)", certinSpdx23ToolAuthor, func(d sbom.Document) float64 { return CertInSBOMAuthor(d).Score }, 0.0)
	runCertInScoreTest(t, "SPDX 2.3 Org", certinSpdx23OrgAuthor, func(d sbom.Document) float64 { return CertInSBOMAuthor(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 2.3 missing", certinSpdx23NoAuthor, func(d sbom.Document) float64 { return CertInSBOMAuthor(d).Score }, 0.0)
	runCertInScoreTest(t, "SPDX 3.0 Person", certinSpdx30Complete, func(d sbom.Document) float64 { return CertInSBOMAuthor(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 3.0 Tool (parser skips Tool creators)", certinSpdx30ToolAuthor, func(d sbom.Document) float64 { return CertInSBOMAuthor(d).Score }, 0.0)
	runCertInScoreTest(t, "SPDX 3.0 Org", certinSpdx30OrgAuthor, func(d sbom.Document) float64 { return CertInSBOMAuthor(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 3.0 missing", certinSpdx30NoAuthor, func(d sbom.Document) float64 { return CertInSBOMAuthor(d).Score }, 0.0)
	runCertInScoreTest(t, "CDX present", certinCdxComplete, func(d sbom.Document) float64 { return CertInSBOMAuthor(d).Score }, 10.0)
	runCertInScoreTest(t, "CDX missing", certinCdxNoAuthor, func(d sbom.Document) float64 { return CertInSBOMAuthor(d).Score }, 0.0)
}

// ============================================================================
// 10. sbom_timestamp
// ============================================================================

func TestCertInSBOMTimestamp(t *testing.T) {
	runCertInScoreTest(t, "SPDX 2.3 present", certinSpdx23Complete, func(d sbom.Document) float64 { return CertInSBOMTimestamp(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 2.3 missing", certinSpdx23NoTimestamp, func(d sbom.Document) float64 { return CertInSBOMTimestamp(d).Score }, 0.0)
	runCertInScoreTest(t, "SPDX 3.0 present", certinSpdx30Complete, func(d sbom.Document) float64 { return CertInSBOMTimestamp(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 3.0 missing", certinSpdx30NoTimestamp, func(d sbom.Document) float64 { return CertInSBOMTimestamp(d).Score }, 0.0)
	runCertInScoreTest(t, "CDX present", certinCdxComplete, func(d sbom.Document) float64 { return CertInSBOMTimestamp(d).Score }, 10.0)
	runCertInScoreTest(t, "CDX missing", certinCdxNoTimestamp, func(d sbom.Document) float64 { return CertInSBOMTimestamp(d).Score }, 0.0)
}

// ============================================================================
// 11-13. comp_executable_prop / archive_prop / structured_prop
// ============================================================================

func TestCertInCompExecutableProp(t *testing.T) {
	// SPDX 2.3
	runCertInScoreTest(t, "SPDX 2.3 physical (no prop support)", certinSpdx23Complete, func(d sbom.Document) float64 { return CertInCompExecutableProp(d).Score }, 0.0)
	runCertInScoreTest(t, "SPDX 2.3 logical exempt", certinSpdx23LogicalComp, func(d sbom.Document) float64 { return CertInCompExecutableProp(d).Score }, 10.0)
	// SPDX 3.0
	runCertInScoreTest(t, "SPDX 3.0 declared positive", certinSpdx30Complete, func(d sbom.Document) float64 { return CertInCompExecutableProp(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 3.0 empty additionalPurpose", certinSpdx30EmptyAdditionalPurpose, func(d sbom.Document) float64 { return CertInCompExecutableProp(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 3.0 logical exempt", certinSpdx30LogicalComp, func(d sbom.Document) float64 { return CertInCompExecutableProp(d).Score }, 10.0)
	// CDX
	runCertInScoreTest(t, "CDX declared", certinCdxComplete, func(d sbom.Document) float64 { return CertInCompExecutableProp(d).Score }, 10.0)
	runCertInScoreTest(t, "CDX no props (not declared)", certinCdxNoProps, func(d sbom.Document) float64 { return CertInCompExecutableProp(d).Score }, 0.0)
	runCertInScoreTest(t, "CDX logical exempt", certinCdxLogicalComp, func(d sbom.Document) float64 { return CertInCompExecutableProp(d).Score }, 10.0)
}

func TestCertInCompArchiveProp(t *testing.T) {
	// SPDX 2.3
	runCertInScoreTest(t, "SPDX 2.3 physical (no prop support)", certinSpdx23Complete, func(d sbom.Document) float64 { return CertInCompArchiveProp(d).Score }, 0.0)
	runCertInScoreTest(t, "SPDX 2.3 logical exempt", certinSpdx23LogicalComp, func(d sbom.Document) float64 { return CertInCompArchiveProp(d).Score }, 10.0)
	// SPDX 3.0
	runCertInScoreTest(t, "SPDX 3.0 declared positive", certinSpdx30Complete, func(d sbom.Document) float64 { return CertInCompArchiveProp(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 3.0 empty additionalPurpose", certinSpdx30EmptyAdditionalPurpose, func(d sbom.Document) float64 { return CertInCompArchiveProp(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 3.0 logical exempt", certinSpdx30LogicalComp, func(d sbom.Document) float64 { return CertInCompArchiveProp(d).Score }, 10.0)
	// CDX
	runCertInScoreTest(t, "CDX declared", certinCdxComplete, func(d sbom.Document) float64 { return CertInCompArchiveProp(d).Score }, 10.0)
	runCertInScoreTest(t, "CDX no props (not declared)", certinCdxNoProps, func(d sbom.Document) float64 { return CertInCompArchiveProp(d).Score }, 0.0)
	runCertInScoreTest(t, "CDX logical exempt", certinCdxLogicalComp, func(d sbom.Document) float64 { return CertInCompArchiveProp(d).Score }, 10.0)
}

func TestCertInCompStructuredProp(t *testing.T) {
	// SPDX 2.3
	runCertInScoreTest(t, "SPDX 2.3 physical (no prop support)", certinSpdx23Complete, func(d sbom.Document) float64 { return CertInCompStructuredProp(d).Score }, 0.0)
	runCertInScoreTest(t, "SPDX 2.3 logical exempt", certinSpdx23LogicalComp, func(d sbom.Document) float64 { return CertInCompStructuredProp(d).Score }, 10.0)
	// SPDX 3.0
	runCertInScoreTest(t, "SPDX 3.0 declared positive", certinSpdx30Complete, func(d sbom.Document) float64 { return CertInCompStructuredProp(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 3.0 empty additionalPurpose", certinSpdx30EmptyAdditionalPurpose, func(d sbom.Document) float64 { return CertInCompStructuredProp(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 3.0 logical exempt", certinSpdx30LogicalComp, func(d sbom.Document) float64 { return CertInCompStructuredProp(d).Score }, 10.0)
	// CDX
	runCertInScoreTest(t, "CDX declared", certinCdxComplete, func(d sbom.Document) float64 { return CertInCompStructuredProp(d).Score }, 10.0)
	runCertInScoreTest(t, "CDX no props (not declared)", certinCdxNoProps, func(d sbom.Document) float64 { return CertInCompStructuredProp(d).Score }, 0.0)
	runCertInScoreTest(t, "CDX logical exempt", certinCdxLogicalComp, func(d sbom.Document) float64 { return CertInCompStructuredProp(d).Score }, 10.0)
}

// ============================================================================
// 14. comp_uniq_id
// ============================================================================

func TestCertInCompUniqueID(t *testing.T) {
	runCertInScoreTest(t, "SPDX 2.3 PURL present", certinSpdx23Complete, func(d sbom.Document) float64 { return CertInCompUniqueID(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 2.3 missing", certinSpdx23NoPURL, func(d sbom.Document) float64 { return CertInCompUniqueID(d).Score }, 0.0)
	runCertInScoreTest(t, "SPDX 3.0 PURL present", certinSpdx30Complete, func(d sbom.Document) float64 { return CertInCompUniqueID(d).Score }, 10.0)
	runCertInScoreTest(t, "SPDX 3.0 missing", certinSpdx30NoPURL, func(d sbom.Document) float64 { return CertInCompUniqueID(d).Score }, 0.0)
	runCertInScoreTest(t, "CDX present", certinCdxComplete, func(d sbom.Document) float64 { return CertInCompUniqueID(d).Score }, 10.0)
	runCertInScoreTest(t, "CDX missing", certinCdxNoPURL, func(d sbom.Document) float64 { return CertInCompUniqueID(d).Score }, 0.0)
}

// ============================================================================
// Ignored Fields Tests
// ============================================================================

func TestCertInIgnoredFields(t *testing.T) {
	doc, err := sbom.NewSBOMDocumentFromBytes(context.Background(), certinSpdx23Complete, sbom.Signature{})
	require.NoError(t, err)

	ignored := []struct {
		name string
		fn   func(sbom.Document) float64
	}{
		{"CompOrigin", func(d sbom.Document) float64 { return CertInCompOrigin(d).Score }},
		{"CompVulnerabilities", func(d sbom.Document) float64 { return CertInCompVulnerabilities(d).Score }},
		{"CompPatchStatus", func(d sbom.Document) float64 { return CertInCompPatchStatus(d).Score }},
		{"CompReleaseDate", func(d sbom.Document) float64 { return CertInCompReleaseDate(d).Score }},
		{"CompEOLDate", func(d sbom.Document) float64 { return CertInCompEOLDate(d).Score }},
		{"CompCriticality", func(d sbom.Document) float64 { return CertInCompCriticality(d).Score }},
		{"CompUsageRestrictions", func(d sbom.Document) float64 { return CertInCompUsageRestrictions(d).Score }},
		{"Frequency", func(d sbom.Document) float64 { return CertInFrequency(d).Score }},
		{"Depth", func(d sbom.Document) float64 { return CertInDepth(d).Score }},
		{"DistributionDelivery", func(d sbom.Document) float64 { return CertInDistributionDelivery(d).Score }},
		{"AccessControl", func(d sbom.Document) float64 { return CertInAccessControl(d).Score }},
		{"AccommodationMistakes", func(d sbom.Document) float64 { return CertInAccommodationMistakes(d).Score }},
	}

	for _, tt := range ignored {
		t.Run(tt.name, func(t *testing.T) {
			score := tt.fn(doc)
			assert.InDelta(t, 0.0, score, 0.01, "ignored field should score 0")
		})
	}
}
