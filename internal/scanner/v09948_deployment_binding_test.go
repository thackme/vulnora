package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/advisory"
)

func TestV09948DeploymentTargetBinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Powered-By", "PHP/8.2.36")
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html>authorized fixture</html>"))
		},
	))
	defer srv.Close()

	identity := advisory.DeploymentIdentity{
		Runtime:      "cgi",
		PHPVersion:   "8.2.36",
		BinaryPath:   "/usr/bin/php-cgi",
		BinarySHA256: strings.Repeat("a", 64),
	}

	makeConfig := func() Config {
		return Config{
			Target:            srv.URL + "/",
			Scope:             "path",
			MaxPages:          1,
			MaxRequests:       3,
			RulesDir:          t.TempDir(),
			WorkflowsDir:      filepath.Join("..", "..", "workflows"),
			AdvisoriesFile:    filepath.Join("..", "..", "intelligence", "php-advisories.json"),
			DisableAutoProbes: true,
		}
	}

	t.Run("matching_target", func(t *testing.T) {
		cfg := makeConfig()
		cfg.DeploymentIdentity = &identity
		cfg.DeploymentTarget = cfg.Target

		report, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}

		checked := 0
		for _, result := range report.DeploymentAssessments {
			if result.ID != "CVE-2026-109618" &&
				result.ID != "CVE-2026-109619" {
				continue
			}

			checked++

			if result.VersionStatus != "upstream_fixed_range" ||
				result.VendorPatchStatus != "unverified" ||
				result.Exploitability != "not_established" {
				t.Fatalf("unsafe deployment classification: %+v", result)
			}
		}

		if checked != 2 {
			t.Fatalf("expected two deployment CVE assessments, got %d", checked)
		}
	})

	t.Run("unrelated_target_rejected", func(t *testing.T) {
		cfg := makeConfig()
		cfg.DeploymentIdentity = &identity
		cfg.DeploymentTarget = "http://unrelated.example/"

		if _, err := Run(context.Background(), cfg); err == nil {
			t.Fatal("unrelated deployment identity accepted")
		}
	})

	t.Run("version_conflict_rejected", func(t *testing.T) {
		cfg := makeConfig()
		conflict := identity
		conflict.PHPVersion = "8.2.34"
		cfg.DeploymentIdentity = &conflict
		cfg.DeploymentTarget = cfg.Target

		if _, err := Run(context.Background(), cfg); err == nil {
			t.Fatal("conflicting deployment version accepted")
		}
	})

	t.Run("default_scanning_unchanged", func(t *testing.T) {
		cfg := makeConfig()

		report, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}

		if len(report.DeploymentAssessments) != 0 {
			t.Fatal("unexpected deployment assessment without explicit binding")
		}

		if len(report.AdvisoryAssessments) == 0 {
			t.Fatal("existing advisory assessments disappeared")
		}
	})

	t.Run("missing_catalog_rejected", func(t *testing.T) {
		cfg := makeConfig()
		cfg.AdvisoriesFile = ""
		cfg.DeploymentIdentity = &identity
		cfg.DeploymentTarget = cfg.Target

		if _, err := Run(context.Background(), cfg); err == nil {
			t.Fatal("deployment assessment accepted without catalog")
		}
	})
}
