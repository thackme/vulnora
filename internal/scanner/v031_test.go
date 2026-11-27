package scanner

import (
	"context"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestV031ControlledUploadPositiveNegativeAndPassive(t *testing.T) {
	for _, vulnerable := range []bool{true, false} {
		t.Run(fmt.Sprintf("vulnerable=%t", vulnerable), func(t *testing.T) {
			var saved string
			posts := 0
			folder := "upload-secure"
			workflowID := "approved-upload-public-retrieval-secure"
			if vulnerable {
				folder = "upload-vulnerable"
				workflowID = "approved-upload-public-retrieval"
			}
			mux := http.NewServeMux()
			mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprint(w, `<html>fixture</html>`)
			})
			mux.HandleFunc("/"+folder+"/received/vulnora-proof.txt", func(w http.ResponseWriter, r *http.Request) {
				if saved == "" {
					http.NotFound(w, r)
					return
				}
				fmt.Fprint(w, saved)
			})
			mux.HandleFunc("/"+folder+"/upload.php", func(w http.ResponseWriter, r *http.Request) {
				posts++
				if r.Method != "POST" {
					http.Error(w, "not post", 405)
					return
				}
				if err := r.ParseMultipartForm(2048); err != nil {
					http.Error(w, "bad multipart", 400)
					return
				}
				file, header, err := r.FormFile("file")
				if err != nil || header.Filename != "vulnora-proof.txt" {
					http.Error(w, "bad file", 400)
					return
				}
				defer file.Close()
				data := make([]byte, 128)
				n, _ := file.Read(data)
				if string(data[:n]) != "VULNORA_UPLOAD_PROOF_SAFE_2026" {
					http.Error(w, "bad proof", 400)
					return
				}
				if !vulnerable {
					http.Error(w, "public upload rejected", 415)
					return
				}
				saved = string(data[:n])
				fmt.Fprint(w, "VULNORA_UPLOAD_ACCEPTED")
			})
			server := httptest.NewServer(mux)
			defer server.Close()
			basedir := t.TempDir()
			srcPath := filepath.Join("..", "..", "examples", "php-upload", "approved-upload.yaml")
			if !vulnerable {
				srcPath = filepath.Join("..", "..", "examples", "php-upload-secure", "approved-upload.yaml")
			}
			b, err := os.ReadFile(srcPath)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(basedir, "upload.yaml"), b, 0600); err != nil {
				t.Fatal(err)
			}
			cfg := Config{Target: server.URL + "/", Scope: "path", RulesDir: t.TempDir(), WorkflowsDir: basedir, Active: true, DisableAutoProbes: true, MaxPages: 3}
			report, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if report.Stats.Errors != 0 || posts != 1 || report.Stats.WorkflowRequests != 3 || report.Stats.ActiveRequests != 1 {
				t.Fatalf("bad run stats=%+v posts=%d errors=%v", report.Stats, posts, report.Errors)
			}
			found := false
			for _, f := range report.Findings {
				if f.RuleID == workflowID {
					found = true
					if f.Status != "confirmed" {
						t.Fatalf("incorrect proof: %+v", f)
					}
				}
			}
			if found != vulnerable {
				t.Fatalf("unexpected confirmation: vulnerable %t found %t", vulnerable, found)
			}
			if vulnerable {
				sourceFound := false
				for _, a := range report.AssessmentResults {
					if a.SourceID == workflowID && len(a.VerificationSources) == 1 && a.VerificationSources[0] == workflowID {
						sourceFound = true
					}
				}
				if !sourceFound {
					t.Fatalf("missing normalized verification sources: %+v", report.AssessmentResults)
				}
			}
			posts = 0
			saved = ""
			cfg.Active = false
			report, err = Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if posts != 0 || report.Stats.ActiveRequests != 0 {
				t.Fatalf("passive upload occurred: posts %d stats %+v", posts, report.Stats)
			}
		})
	}
}

func TestV031LocalUploadExceptionStrictlyBounded(t *testing.T) {
	req := contract.Request{Method: "POST", Header: "Content-Type", HeaderValue: "multipart/form-data; boundary=VULNORA_BOUNDARY_SAFE_2026", Body: `--VULNORA_BOUNDARY_SAFE_2026\r\nContent-Disposition: form-data; name="file"; filename="vulnora-proof.txt"\r\nVULNORA_UPLOAD_PROOF_SAFE_2026`}
	def := workflow.Definition{ID: "approved-upload-public-retrieval"}
	for _, raw := range []string{"http://example.com/upload-vulnerable/upload.php", "http://192.168.2.10/upload-vulnerable/upload.php", "http://127.0.0.1.evil.invalid/upload-vulnerable/upload.php", "http://127.0.0.1/upload-vulnerable/delete.php", "http://127.0.0.1/upload-vulnerable/upload.php?unexpected=1"} {
		u, _ := url.Parse(raw)
		if approvedLocalUploadFixture(def, u, req) {
			t.Fatalf("unsafe upload authorized: %s", raw)
		}
	}
	good, _ := url.Parse("http://127.0.0.1/upload-vulnerable/upload.php")
	if !approvedLocalUploadFixture(def, good, req) {
		t.Fatal("valid local fixture was blocked")
	}
	def.ID = "untrusted-upload-workflow"
	if approvedLocalUploadFixture(def, good, req) {
		t.Fatal("untrusted workflow should not get upload exception")
	}
}

func TestV031ConsolidatedAssessmentRetainsSources(t *testing.T) {
	result := consolidateFindings([]Finding{
		{VulnerabilityID: "php.file_path_control", RuleID: "fi-canary", URL: "http://example.test/fi/", Parameter: "page", Status: "confirmed"},
		{VulnerabilityID: "php.file_path_control", RuleID: "controlled-parent-directory-read", URL: "http://example.test/fi/", Parameter: "page", Status: "confirmed"},
	})
	normalized := normalizeAssessmentResults(Report{Findings: result})
	if len(normalized) != 1 || len(normalized[0].VerificationSources) != 2 {
		t.Fatalf("provenance lost: %+v", normalized)
	}
}
