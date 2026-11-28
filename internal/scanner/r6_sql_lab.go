package scanner

// R6SQLLabEvidence is metadata-only attestation of a fixed read-only SQLite
// differential on an explicitly authorized owned loopback fixture.
// A confirmed result does NOT imply arbitrary SQL query access, data extraction,
// or exploitability on another target.
type R6SQLLabEvidence struct {
	Status              string `json:"status"`
	Reason              string `json:"reason"`
	Requests            int    `json:"requests"`
	SourceAttested      bool   `json:"source_attested"`
	RepeatCount         int    `json:"repeat_count"`
	VulnerableBehavior  string `json:"vulnerable_behavior"`
	SecureBehavior      string `json:"secure_behavior"`
	InvalidInputBlocked bool   `json:"invalid_input_blocked"`
	VulnerableSHA256    string `json:"vulnerable_sha256,omitempty"`
	SecureSHA256        string `json:"secure_sha256,omitempty"`
	Scope              string `json:"scope"`
	Exploitability      string `json:"exploitability"`
}
