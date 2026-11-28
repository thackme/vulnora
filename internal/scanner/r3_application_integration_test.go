package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Exercises the generic workflow twice without deleting prior uploaded files.
func TestR3ApplicationTwoConsecutiveScans(t *testing.T) {
	uploaded := map[string]string{}
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/" && r.Method == "GET":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<a href="/app/">Upload</a>`)
		case r.URL.Path == "/app/" && r.Method == "GET":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<form method="POST" action="/app/submit.php" enctype="multipart/form-data"><input type="file" name="document"></form>`)
		case r.URL.Path == "/app/submit.php" && r.Method == "POST":
			posts++
			if err := r.ParseMultipartForm(4096); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			part := r.MultipartForm.File["document"]
			if len(part) != 1 {
				t.Error("wrong file field")
				w.WriteHeader(400)
				return
			}
			f, err := part[0].Open()
			if err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			data, _ := io.ReadAll(f)
			f.Close()
			name := part[0].Filename
			if _, exists := uploaded[name]; exists {
				t.Error("repeated filename")
				w.WriteHeader(409)
				return
			}
			if !strings.HasSuffix(name, ".txt") || !strings.HasPrefix(string(data), "VULNORA_R3_") {
				t.Error("invalid harmless control")
				w.WriteHeader(415)
				return
			}
			uploaded[name] = string(data)
			fmt.Fprint(w, "APP_UPLOAD_OK")
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/app/received/"):
			file := strings.TrimPrefix(r.URL.Path, "/app/received/")
			if data, exists := uploaded[file]; exists {
				fmt.Fprint(w, data)
				return
			}
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	approval := map[string]any{"mode": "application", "allow_write_test": true, "action_url": server.URL + "/app/submit.php", "parameter": "document", "accept_marker": "APP_UPLOAD_OK", "retrieval_url_template": server.URL + "/app/received/{filename}"}
	raw, _ := json.Marshal(approval)
	config := filepath.Join(t.TempDir(), "approval.json")
	if err := os.WriteFile(config, raw, 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		report, err := Run(context.Background(), Config{Target: server.URL + "/", Scope: "path", Active: true, AuthorizeLab: true, MaxPages: 5, MaxRequests: 30, MaxActiveRequests: 20, RulesDir: t.TempDir(), WorkflowsDir: p289CatalogSubset(t, "r3-application-upload.json"), R3ControlFile: config, DisableAutoProbes: true})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, item := range report.ParameterAssessments {
			if item.Workflow == "r3-application-upload" {
				found = true
				if item.Outcome != "upload_retrieval_observed" {
					t.Fatalf("scan %d: %+v skips=%+v", i, item, report.SkippedWorkflows)
				}
			}
		}
		if !found {
			t.Fatalf("scan %d missing generic outcome; skipped=%+v", i, report.SkippedWorkflows)
		}
		for _, finding := range report.Findings {
			if finding.VulnerabilityID == "php.executable_upload" {
				t.Fatal("inert real-app proof wrongly became PHP execution")
			}
		}
	}
	if posts != 2 || len(uploaded) != 2 {
		t.Fatalf("repeated scans: posts=%d files=%d", posts, len(uploaded))
	}
}

func TestR3ApplicationNoApprovalNoPOST(t *testing.T) {
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			posts++
			w.WriteHeader(500)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<form method="POST" action="/upload.php" enctype="multipart/form-data"><input type="file" name="file"></form>`)
	}))
	defer server.Close()
	report, err := Run(context.Background(), Config{Target: server.URL + "/", Scope: "path", Active: true, AuthorizeLab: true, MaxPages: 1, MaxRequests: 12, MaxActiveRequests: 10, RulesDir: t.TempDir(), WorkflowsDir: p289CatalogSubset(t, "r3-application-upload.json"), DisableAutoProbes: true})
	if err != nil {
		t.Fatal(err)
	}
	if posts != 0 || report.Stats.WorkflowsSkipped == 0 || len(report.Forms) == 0 {
		t.Fatalf("unapproved POST sent, form undiscovered or no skip: posts=%d forms=%d stats=%+v", posts, len(report.Forms), report.Stats)
	}
}
