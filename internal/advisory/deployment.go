package advisory

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

type DeploymentIdentity struct {
	Runtime      string
	PHPVersion   string
	BinaryPath   string
	BinarySHA256 string
	ImageID      string
}

type DeploymentAssessment struct {
	Assessment
	Runtime              string `json:"runtime"`
	BinaryIdentity       string `json:"binary_identity"`
	VendorPatchStatus    string `json:"vendor_patch_status"`
	Exploitability       string `json:"exploitability"`
	ProvenanceLimitation string `json:"provenance_limitation"`
}

var runtimeHashRE = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)

func ValidateDeploymentIdentity(d DeploymentIdentity) error {
	switch d.Runtime {
	case "cgi", "fpm", "apache", "cli":
	default:
		return fmt.Errorf("unsupported PHP runtime %q", d.Runtime)
	}

	if _, err := ParseVersion(d.PHPVersion); err != nil {
		return fmt.Errorf("invalid deployment PHP version: %w", err)
	}

	if !strings.HasPrefix(d.BinaryPath, "/") ||
		strings.ContainsAny(d.BinaryPath, "\r\n") {
		return errors.New("invalid runtime binary path")
	}

	if !runtimeHashRE.MatchString(d.BinarySHA256) {
		return errors.New("invalid runtime binary SHA-256")
	}

	if d.ImageID != "" {
		if !strings.HasPrefix(d.ImageID, "sha256:") ||
			!runtimeHashRE.MatchString(strings.TrimPrefix(d.ImageID, "sha256:")) {
			return errors.New("invalid Docker image ID")
		}
	}

	return nil
}

// EvaluateDeployment combines version applicability with runtime identity.
// A hash identifies a binary but does not authenticate vendor security fixes.
func EvaluateDeployment(
	db Database,
	identity DeploymentIdentity,
) ([]DeploymentAssessment, error) {
	if err := ValidateDeploymentIdentity(identity); err != nil {
		return nil, err
	}

	source := "deployment runtime: " + identity.Runtime

	versions := Evaluate(db, identity.PHPVersion, source)
	results := make([]DeploymentAssessment, 0, len(versions))

	for _, item := range versions {
		results = append(results, DeploymentAssessment{
			Assessment:           item,
			Runtime:              identity.Runtime,
			BinaryIdentity:       "sha256_recorded",
			VendorPatchStatus:    "unverified",
			Exploitability:       "not_established",
			ProvenanceLimitation: "Runtime binary SHA-256 and Docker image identity do not independently authenticate vendor security patches or establish exploitability.",
		})
	}

	return results, nil
}
