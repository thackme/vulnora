package scanner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV09948ManifestBinding(t *testing.T) {
	dir := t.TempDir()
	buildPath := filepath.Join(dir, "build.json")
	runtimePath := filepath.Join(dir, "runtime.json")

	hash := strings.Repeat("a", 64)
	image := "sha256:" + strings.Repeat("b", 64)

	build := map[string]any{
		"schema_version": 1,
		"requirement":    "R2",
		"decision":       "review_required",
		"deployments": []map[string]any{{
			"container":             "cgi-test",
			"runtime":               "cgi",
			"php_version":           "8.2.36",
			"php_binary_path":       "/usr/bin/php",
			"php_binary_sha256":     hash,
			"image_id":              image,
			"vendor_patch_verified": false,
			"cve_exploitability":    "not_established",
		}},
	}

	runtime := map[string]any{
		"schema_version": 1,
		"requirement":    "R2",
		"decision":       "review_required",
		"deployments": []map[string]any{{
			"container":             "cgi-test",
			"runtime":               "cgi",
			"runtime_binary":        "/usr/bin/php-cgi",
			"runtime_binary_sha256": hash,
			"vendor_patch_status":   "unverified",
			"exploitability":        "not_established",
		}},
	}

	write := func(path string, v any) {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}

	write(buildPath, build)
	write(runtimePath, runtime)

	identity, err := LoadDeploymentIdentity(
		buildPath, runtimePath, "cgi-test",
	)
	if err != nil {
		t.Fatal(err)
	}

	if identity.Runtime != "cgi" ||
		identity.PHPVersion != "8.2.36" ||
		identity.BinaryPath != "/usr/bin/php-cgi" ||
		identity.BinarySHA256 != hash ||
		identity.ImageID != image {
		t.Fatalf("incorrect identity: %+v", identity)
	}

	if _, err := LoadDeploymentIdentity(
		buildPath, runtimePath, "unrelated",
	); err == nil {
		t.Fatal("unrelated deployment accepted")
	}

	runtime["deployments"].([]map[string]any)[0]["runtime"] = "fpm"
	write(runtimePath, runtime)

	if _, err := LoadDeploymentIdentity(
		buildPath, runtimePath, "cgi-test",
	); err == nil {
		t.Fatal("conflicting runtime accepted")
	}

	runtime["deployments"].([]map[string]any)[0]["runtime"] = "cgi"
	runtime["deployments"].([]map[string]any)[0]["vendor_patch_status"] = "verified"
	write(runtimePath, runtime)

	if _, err := LoadDeploymentIdentity(
		buildPath, runtimePath, "cgi-test",
	); err == nil {
		t.Fatal("unsupported vendor patch claim accepted")
	}
}
