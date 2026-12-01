package scanner

import (
    "encoding/json"
    "os"
    "path/filepath"
    "strings"
    "testing"
)

// TestV09948PortableDeploymentManifestFixtures verifies the four deployment
// identities using intentionally synthetic, local manifests. Historical
// build/runtime provenance from the operator's private release directory is
// not part of a redistributable source checkout, so this test makes no claims
// about any actual PHP binary, vendor patch, or running deployment.
func TestV09948PortableDeploymentManifestFixtures(t *testing.T) {
    cases := []struct {
        container string
        runtime   string
        version   string
        binary    string
        hash      string
        image     string
    }{
        {"r2cgi-cgi-1", "cgi", "8.2.36", "/usr/bin/php-cgi", strings.Repeat("a", 64), "sha256:" + strings.Repeat("1", 64)},
        {"r2fpm-fpm-observable-1", "fpm", "8.3.37", "/usr/local/sbin/php-fpm", strings.Repeat("b", 64), "sha256:" + strings.Repeat("2", 64)},
        {"r2fpm-fpm-restricted-1", "fpm", "8.3.37", "/usr/local/sbin/php-fpm", strings.Repeat("b", 64), "sha256:" + strings.Repeat("2", 64)},
        {"wordpress-wordpress-1", "apache", "8.3.37", "/usr/lib/apache2/modules/libphp.so", strings.Repeat("c", 64), "sha256:" + strings.Repeat("3", 64)},
    }

    buildDeployments := make([]map[string]any, 0, len(cases))
    runtimeDeployments := make([]map[string]any, 0, len(cases))
    for _, tc := range cases {
        buildDeployments = append(buildDeployments, map[string]any{
            "container": tc.container,
            "runtime": tc.runtime,
            "php_version": tc.version,
            "php_binary_path": tc.binary,
            "php_binary_sha256": tc.hash,
            "image_id": tc.image,
            "vendor_patch_verified": false,
            "cve_exploitability": "not_established",
        })
        runtimeDeployments = append(runtimeDeployments, map[string]any{
            "container": tc.container,
            "runtime": tc.runtime,
            "runtime_binary": tc.binary,
            "runtime_binary_sha256": tc.hash,
            "vendor_patch_status": "unverified",
            "exploitability": "not_established",
        })
    }

    dir := t.TempDir()
    buildPath := filepath.Join(dir, "build.json")
    runtimePath := filepath.Join(dir, "runtime.json")
    write := func(path string, data any) {
        t.Helper()
        encoded, err := json.Marshal(data)
        if err != nil {
            t.Fatal(err)
        }
        if err := os.WriteFile(path, encoded, 0600); err != nil {
            t.Fatal(err)
        }
    }
    write(buildPath, map[string]any{
        "schema_version": 1,
        "requirement": "R2",
        "decision": "review_required",
        "deployments": buildDeployments,
    })
    write(runtimePath, map[string]any{
        "schema_version": 1,
        "requirement": "R2",
        "decision": "review_required",
        "deployments": runtimeDeployments,
    })

    hashes := make(map[string]string)
    for _, tc := range cases {
        t.Run(tc.container, func(t *testing.T) {
            identity, err := LoadDeploymentIdentity(buildPath, runtimePath, tc.container)
            if err != nil {
                t.Fatal(err)
            }
            if identity.Runtime != tc.runtime ||
                identity.PHPVersion != tc.version ||
                identity.BinaryPath != tc.binary ||
                identity.BinarySHA256 != tc.hash ||
                identity.ImageID != tc.image {
                t.Fatalf("incorrect synthetic deployment identity: %+v", identity)
            }
            hashes[tc.container] = identity.BinarySHA256
        })
    }
    if hashes["r2fpm-fpm-observable-1"] != hashes["r2fpm-fpm-restricted-1"] {
        t.Fatal("synthetic identical FPM variants have different binary hashes")
    }
    if _, err := LoadDeploymentIdentity(buildPath, runtimePath, "unknown-container"); err == nil {
        t.Fatal("unlisted deployment was accepted")
    }
}
