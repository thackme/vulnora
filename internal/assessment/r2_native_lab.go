package assessment

import (
	"fmt"
)

// nativeR2LabSource is only set by an explicitly opted-in local Docker test.
// It is never interpreted as target-specific exploitability.
type nativeR2LabSource struct {
	Status               string `json:"status"`
	Decision             string `json:"decision"`
	AffectedPHP          string `json:"affected_php"`
	FixedPHP             string `json:"fixed_php"`
	ChecksPassed         int    `json:"checks_passed"`
	ChecksTotal          int    `json:"checks_total"`
	ArtifactsVerified    int    `json:"artifacts_verified"`
	ArtifactsTotal       int    `json:"artifacts_total"`
	ManifestSHA256       string `json:"manifest_sha256"`
	EvidenceDirectory    string `json:"evidence_directory"`
	ObservedEffect       string `json:"observed_effect"`
	TargetExploitability string `json:"target_exploitability"`
	Reason               string `json:"reason"`
}

type NativeR2LabReview struct {
	SourceFile         string `json:"source_file"`
	Status             string `json:"status"`
	ChecksPassed       int    `json:"checks_passed"`
	ChecksTotal        int    `json:"checks_total"`
	ArtifactsVerified  int    `json:"artifacts_verified"`
	ArtifactsTotal     int    `json:"artifacts_total"`
	ManifestSHA256     string `json:"manifest_sha256,omitempty"`
	EvidenceDirectory  string `json:"evidence_directory,omitempty"`
	ObservedEffect     string `json:"observed_effect"`
	Limitations        string `json:"limitations"`
}

func (r *UnifiedReport) addR2NativeLabReview(source *nativeR2LabSource, sourceFile string) {
	if source == nil {
		return
	}
	valid := source.Status == "verified_in_isolated_lab" &&
		source.Decision == "diagnostic_native_uaf_affected_fixed_comparison_passed" &&
		source.AffectedPHP == "8.3.36" && source.FixedPHP == "8.3.37" &&
		source.ChecksPassed == 14 && source.ChecksTotal == 14 &&
		source.ArtifactsVerified == 8 && source.ArtifactsTotal == 8 &&
		source.TargetExploitability == "not_established" &&
		len(source.ManifestSHA256) == 64
	status := "inconclusive"
	effect := "Native laboratory verification was not completed."
	if valid {
		status = "lab_diagnostic_verified"
		effect = source.ObservedEffect
	}
	const limitations = "Separate instrumented PHP-FPM Docker images, not the scanned target binary. The local UAF does not establish the scanned deployment's patch state, native exploitability or remote code execution."
	r.NativeR2LabReviews = append(r.NativeR2LabReviews, NativeR2LabReview{
		SourceFile: sourceFile,
		Status: status,
		ChecksPassed: source.ChecksPassed,
		ChecksTotal: source.ChecksTotal,
		ArtifactsVerified: source.ArtifactsVerified,
		ArtifactsTotal: source.ArtifactsTotal,
		ManifestSHA256: source.ManifestSHA256,
		EvidenceDirectory: source.EvidenceDirectory,
		ObservedEffect: effect,
		Limitations: limitations,
	})
	r.Observations = append(r.Observations, EvidenceEntry{
		Category: "R2 controlled native PHP-FPM laboratory diagnostic",
		Endpoint: "local PHP 8.3.36 / 8.3.37 instrumented Docker fixtures",
		Classification: status,
		EvidenceOrigin: "operator_authorized_vulnora_native_lab",
		SourceFile: sourceFile,
		SourceFiles: []string{sourceFile},
		EvidenceCount: 1,
		Evidence: fmt.Sprintf("%s; checks=%d/%d, artifacts SHA-256 verified=%d/%d, manifest SHA-256=%s", effect, source.ChecksPassed, source.ChecksTotal, source.ArtifactsVerified, source.ArtifactsTotal, source.ManifestSHA256),
		Exploitability: "not_established",
		Limitations: limitations,
		Remediation: "Apply verified upstream or vendor-patched PHP fixes; validate exact deployment reachability separately.",
	})
}
