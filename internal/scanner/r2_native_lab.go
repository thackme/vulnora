package scanner

// R2NativeLabEvidence records a fresh, independently instrumented Docker
// experiment initiated by an explicitly authorized local scan. It is not a
// target finding: PHP versions and hashes for the separate test images do not
// prove the scanned deployment has the same binary, patch state or reachability.
type R2NativeLabEvidence struct {
	Status               string `json:"status"`
	Decision             string `json:"decision,omitempty"`
	AffectedPHP          string `json:"affected_php"`
	FixedPHP             string `json:"fixed_php"`
	ChecksPassed         int    `json:"checks_passed"`
	ChecksTotal          int    `json:"checks_total"`
	ArtifactsVerified    int    `json:"artifacts_verified"`
	ArtifactsTotal       int    `json:"artifacts_total"`
	ManifestSHA256       string `json:"manifest_sha256,omitempty"`
	EvidenceDirectory    string `json:"evidence_directory,omitempty"`
	ObservedEffect       string `json:"observed_effect,omitempty"`
	TargetExploitability string `json:"target_exploitability"`
	Reason               string `json:"reason"`
}
