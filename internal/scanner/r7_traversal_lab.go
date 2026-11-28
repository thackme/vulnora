package scanner

// R7TraversalLabEvidence describes only a source-attested, fixed-input,
// read-only directory escape on an explicitly approved owned loopback fixture.
// It does not establish arbitrary file access on a different target.
type R7TraversalLabEvidence struct {
	Status                  string `json:"status"`
	Reason                  string `json:"reason"`
	Requests                int    `json:"requests"`
	SourceAttested          bool   `json:"source_attested"`
	RepeatCount             int    `json:"repeat_count"`
	InsideRootDistinct      bool   `json:"inside_root_distinct"`
	OutsideRootReadVerified bool   `json:"outside_root_read_verified"`
	SecureControlBlocked    bool   `json:"secure_control_blocked"`
	MissingControlBlocked   bool   `json:"missing_control_blocked"`
	VulnerableSHA256        string `json:"vulnerable_sha256,omitempty"`
	SecureSHA256            string `json:"secure_sha256,omitempty"`
	InsideCanarySHA256      string `json:"inside_canary_sha256,omitempty"`
	OutsideCanarySHA256     string `json:"outside_canary_sha256,omitempty"`
	Scope                   string `json:"scope"`
	Exploitability          string `json:"exploitability"`
}
