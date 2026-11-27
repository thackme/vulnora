package scanner

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/YOUR_USERNAME/php-assessment/internal/advisory"
)

type buildManifest struct {
	Schema      int      `json:"schema_version"`
	Requirement string   `json:"requirement"`
	Decision    string   `json:"decision"`
	CollectedAt string   `json:"collected_at_utc"`
	SourceType  string   `json:"source_type,omitempty"`
	Limitations []string `json:"limitations"`
	Deployments []struct {
		Container           string `json:"container"`
		Runtime             string `json:"runtime"`
		PHPVersion          string `json:"php_version"`
		PHPBinaryPath       string `json:"php_binary_path"`
		PHPBinarySHA256     string `json:"php_binary_sha256"`
		PackageVersion      string `json:"package_version"`
		ImageReference      string `json:"image_reference"`
		ImageID             string `json:"image_id"`
		VendorPatchVerified bool   `json:"vendor_patch_verified"`
		CVEExploitability   string `json:"cve_exploitability"`
	} `json:"deployments"`
}

type runtimeManifest struct {
	Schema      int      `json:"schema_version"`
	Requirement string   `json:"requirement"`
	Decision    string   `json:"decision"`
	CollectedAt string   `json:"collected_at_utc"`
	SourceType  string   `json:"source_type,omitempty"`
	Limitations []string `json:"limitations"`
	Deployments []struct {
		Container         string `json:"container"`
		Runtime           string `json:"runtime"`
		RuntimeBinary     string `json:"runtime_binary"`
		RuntimeBinarySHA  string `json:"runtime_binary_sha256"`
		VendorPatchStatus string `json:"vendor_patch_status"`
		Exploitability    string `json:"exploitability"`
	} `json:"deployments"`
}

func loadDeploymentJSON(path string, output any) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("deployment manifest path is required")
	}

	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	decoder := json.NewDecoder(f)
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(output); err != nil {
		return err
	}

	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON documents")
		}
		return err
	}
	return nil
}

// LoadDeploymentIdentity reconciles locally collected P139 and P140
// manifests. The returned identity is not an authenticated vendor
// security attestation and is not bound to any scan target.
func LoadDeploymentIdentity(
	buildPath, runtimePath, container string,
) (advisory.DeploymentIdentity, error) {
	var empty advisory.DeploymentIdentity

	if strings.TrimSpace(container) == "" {
		return empty, errors.New("deployment container selection is required")
	}

	var builds buildManifest
	var runtimes runtimeManifest

	if err := loadDeploymentJSON(buildPath, &builds); err != nil {
		return empty, fmt.Errorf("build manifest: %w", err)
	}
	if err := loadDeploymentJSON(runtimePath, &runtimes); err != nil {
		return empty, fmt.Errorf("runtime manifest: %w", err)
	}

	if builds.Schema != 1 || runtimes.Schema != 1 ||
		builds.Requirement != "R2" || runtimes.Requirement != "R2" ||
		builds.Decision != "review_required" ||
		runtimes.Decision != "review_required" {
		return empty, errors.New("invalid R2 manifest headers")
	}

	if len(builds.Deployments) == 0 ||
		len(builds.Deployments) != len(runtimes.Deployments) {
		return empty, errors.New("deployment manifest roster mismatch")
	}

	buildByName := make(map[string]int)
	runtimeByName := make(map[string]int)

	for i, entry := range builds.Deployments {
		if entry.Container == "" {
			return empty, errors.New("empty build deployment identity")
		}
		if _, exists := buildByName[entry.Container]; exists {
			return empty, errors.New("duplicate build deployment")
		}
		buildByName[entry.Container] = i

		if entry.VendorPatchVerified ||
			entry.CVEExploitability != "not_established" {
			return empty, errors.New("unsupported build security claim")
		}

		cli := advisory.DeploymentIdentity{
			Runtime:      entry.Runtime,
			PHPVersion:   entry.PHPVersion,
			BinaryPath:   entry.PHPBinaryPath,
			BinarySHA256: entry.PHPBinarySHA256,
			ImageID:      entry.ImageID,
		}
		if err := advisory.ValidateDeploymentIdentity(cli); err != nil {
			return empty, fmt.Errorf("invalid build identity %s: %w",
				entry.Container, err)
		}
	}

	for i, entry := range runtimes.Deployments {
		if entry.Container == "" {
			return empty, errors.New("empty runtime deployment identity")
		}
		if _, exists := runtimeByName[entry.Container]; exists {
			return empty, errors.New("duplicate runtime deployment")
		}
		runtimeByName[entry.Container] = i

		if entry.VendorPatchStatus != "unverified" ||
			entry.Exploitability != "not_established" {
			return empty, errors.New("unsupported runtime security claim")
		}

		buildIndex, ok := buildByName[entry.Container]
		if !ok {
			return empty, errors.New("runtime deployment missing from build manifest")
		}

		build := builds.Deployments[buildIndex]
		if build.Runtime != entry.Runtime {
			return empty, errors.New("deployment runtime mismatch")
		}

		identity := advisory.DeploymentIdentity{
			Runtime:      entry.Runtime,
			PHPVersion:   build.PHPVersion,
			BinaryPath:   entry.RuntimeBinary,
			BinarySHA256: entry.RuntimeBinarySHA,
			ImageID:      build.ImageID,
		}

		if err := advisory.ValidateDeploymentIdentity(identity); err != nil {
			return empty, fmt.Errorf("invalid runtime identity %s: %w",
				entry.Container, err)
		}
	}

	index, exists := runtimeByName[container]
	if !exists {
		return empty, errors.New("selected deployment not found")
	}

	selected := runtimes.Deployments[index]
	build := builds.Deployments[buildByName[container]]

	return advisory.DeploymentIdentity{
		Runtime:      selected.Runtime,
		PHPVersion:   build.PHPVersion,
		BinaryPath:   selected.RuntimeBinary,
		BinarySHA256: selected.RuntimeBinarySHA,
		ImageID:      build.ImageID,
	}, nil
}
