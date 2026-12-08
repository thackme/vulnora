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

func TestP366R3GenericUploadPolicyControls(t *testing.T) {
	for _, tc := range []struct {
		name  string
		allow bool
		want  string
	}{{"positive-policy", true, "policy_controls_observed"}, {"negative-unrestricted-policy", false, "inconclusive"}} {
		t.Run(tc.name, func(t *testing.T) {
			posts := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "GET" {
					w.Header().Set("Content-Type", "text/html")
					fmt.Fprint(w, `<form method="POST" enctype="multipart/form-data" action="/lab/upload.php"><input type="file" name="file"></form>`)
					return
				}
				posts++
				if r.URL.Path != "/lab/upload.php" {
					t.Errorf("wrong upload path %s", r.URL.Path)
					return
				}
				if err := r.ParseMultipartForm(4096); err != nil {
					t.Error(err)
					return
				}
				files := r.MultipartForm.File["file"]
				if len(files) != 1 {
					t.Errorf("expected one file")
					return
				}
				name := files[0].Filename
				if name == "vulnora-r3-allowed.txt" {
					fmt.Fprint(w, "R3_TEXT_UPLOAD_ACCEPTED")
					return
				}
				if name == "vulnora-r3-disallowed.invalid" {
					if tc.allow {
						w.WriteHeader(415)
						fmt.Fprint(w, "R3_UNSUPPORTED_EXTENSION_REJECTED")
					} else {
						fmt.Fprint(w, "incorrectly accepted")
					}
					return
				}
				t.Errorf("unexpected filename %s", name)
			}))
			defer srv.Close()
			approval := map[string]string{"action_url": srv.URL + "/lab/upload.php", "parameter": "file", "accept_marker": "R3_TEXT_UPLOAD_ACCEPTED", "reject_marker": "R3_UNSUPPORTED_EXTENSION_REJECTED"}
			raw, _ := json.Marshal(approval)
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, append([]byte{0xef, 0xbb, 0xbf}, raw...), 0600); err != nil {
				t.Fatal(err)
			}
			report, err := Run(context.Background(), Config{Target: srv.URL + "/lab/upload.php", Scope: "path", Active: true, AuthorizeLab: true, MaxPages: 1, MaxRequests: 12, MaxActiveRequests: 20, RulesDir: t.TempDir(), WorkflowsDir: p289CatalogSubset(t, "r3-generic-upload-policy-bounded.json"), R3ControlFile: path, DisableAutoProbes: true})
			if err != nil {
				t.Fatal(err)
			}
			if posts != 2 || report.Stats.ActiveRequests != 2 || report.Stats.Errors != 0 {
				t.Fatalf("unexpected requests: posts=%d stats=%+v", posts, report.Stats)
			}
			found := false
			for _, a := range report.ParameterAssessments {
				if a.Workflow == "r3-generic-upload-policy-bounded" {
					found = true
					if a.Outcome != tc.want {
						t.Fatalf("want %s got %+v", tc.want, a)
					}
				}
			}
			if !found {
				t.Fatalf("R3 missing: %+v", report.SkippedWorkflows)
			}
			if len(nonSurfaceFindings(report.Findings)) != 0 {
				t.Fatal("upload policy observation may not claim vulnerability")
			}
		})
	}
}

func TestP366R3RejectUnapprovedUpload(t *testing.T) {
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			posts++
		}
		fmt.Fprint(w, `<form method="POST" enctype="multipart/form-data" action="/lab/not-approved.php"><input type="file" name="file"></form>`)
	}))
	defer srv.Close()
	approval := map[string]string{"action_url": srv.URL + "/lab/upload.php", "parameter": "file", "accept_marker": "R3_TEXT_UPLOAD_ACCEPTED", "reject_marker": "R3_UNSUPPORTED_EXTENSION_REJECTED"}
	raw, _ := json.Marshal(approval)
	path := filepath.Join(t.TempDir(), "config.json")
	os.WriteFile(path, raw, 0600)
	for _, active := range []bool{false, true} {
		rep, err := Run(context.Background(), Config{Target: srv.URL + "/lab/not-approved.php", Scope: "path", Active: active, AuthorizeLab: active, MaxPages: 1, MaxRequests: 12, RulesDir: t.TempDir(), WorkflowsDir: p289CatalogSubset(t, "r3-generic-upload-policy-bounded.json"), R3ControlFile: path, DisableAutoProbes: true})
		if err != nil {
			t.Fatal(err)
		}
		if posts != 0 || rep.Stats.ActiveRequests != 0 {
			t.Fatalf("unapproved upload sent %d: %+v", posts, rep.Stats)
		}
		saw := false
		for _, s := range rep.SkippedWorkflows {
			if s.ID == "r3-generic-upload-policy-bounded" && (strings.Contains(s.Reason, "loopback") || strings.Contains(s.Reason, "no matching") || strings.Contains(s.Reason, "outside")) {
				saw = true
			}
		}
		if !saw {
			t.Fatalf("missing R3 skip: %+v", rep.SkippedWorkflows)
		}
	}
}

// Retrieval is opt-in and never inferred from an upload success response.
func TestP368R3ApprovedInertRetrieval(t *testing.T) {
	for _, tc := range []struct {
		name     string
		stored   bool
		expected string
	}{
		{"stored-inert-file", true, "retrieval_observed"},
		{"not-stored", false, "retrieval_not_observed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			posts, gets := 0, 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/lab/retrieve.php" {
					gets++
					if tc.stored && posts > 0 {
						fmt.Fprint(w, "VULNORA_R3_INERT_ALLOWED")
					} else {
						http.NotFound(w, r)
					}
					return
				}
				if r.Method == "GET" {
					w.Header().Set("Content-Type", "text/html")
					fmt.Fprint(w, `<form method="POST" enctype="multipart/form-data" action="/lab/upload.php"><input type="file" name="file"></form>`)
					return
				}
				posts++
				if err := r.ParseMultipartForm(4096); err != nil {
					t.Error(err)
					return
				}
				files := r.MultipartForm.File["file"]
				if len(files) != 1 {
					t.Errorf("unexpected files: %+v", r.MultipartForm.File)
					return
				}
				switch files[0].Filename {
				case "vulnora-r3-allowed.txt":
					fmt.Fprint(w, "R3_TEXT_UPLOAD_ACCEPTED")
				case "vulnora-r3-disallowed.invalid":
					w.WriteHeader(415)
					fmt.Fprint(w, "R3_UNSUPPORTED_EXTENSION_REJECTED")
				default:
					t.Errorf("unapproved file: %s", files[0].Filename)
				}
			}))
			defer srv.Close()
			approved := map[string]string{"action_url": srv.URL + "/lab/upload.php", "parameter": "file", "accept_marker": "R3_TEXT_UPLOAD_ACCEPTED", "reject_marker": "R3_UNSUPPORTED_EXTENSION_REJECTED", "retrieval_url": srv.URL + "/lab/retrieve.php", "retrieval_marker": "VULNORA_R3_INERT_ALLOWED"}
			raw, _ := json.Marshal(approved)
			path := filepath.Join(t.TempDir(), "approval.json")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			rep, err := Run(context.Background(), Config{Target: srv.URL + "/lab/", Scope: "path", Active: true, AuthorizeLab: true, MaxPages: 2, MaxRequests: 14, MaxActiveRequests: 20, RulesDir: t.TempDir(), WorkflowsDir: p289CatalogSubset(t, "r3-generic-upload-policy-bounded.json"), R3ControlFile: path, DisableAutoProbes: true})
			if err != nil {
				t.Fatal(err)
			}
			if posts != 2 || gets != 2 || rep.Stats.ActiveRequests != 4 {
				t.Fatalf("requests posts=%d gets=%d stats=%+v skips=%+v forms=%+v", posts, gets, rep.Stats, rep.SkippedWorkflows, rep.Forms)
			}
			found := false
			for _, a := range rep.ParameterAssessments {
				if a.Workflow == "r3-generic-upload-policy-bounded" {
					found = true
					if a.Outcome != tc.expected {
						t.Fatalf("wanted %s got %+v", tc.expected, a)
					}
				}
			}
			if !found {
				t.Fatalf("missing R3 evidence: %+v", rep.SkippedWorkflows)
			}
			for _, o := range rep.WorkflowOutcomes {
				if o.ID == "r3-generic-upload-policy-bounded" && o.Outcome != tc.expected {
					t.Fatalf("aggregate outcome %s differs from parameter %s: %+v", o.Outcome, tc.expected, o)
				}
			}
			if len(nonSurfaceFindings(rep.Findings)) != 0 {
				t.Fatal("inert retrieval must not become executable upload finding")
			}
		})
	}
}

func TestP368R3RejectUnapprovedRetrievalWithoutPOST(t *testing.T) {
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			posts++
		}
		fmt.Fprint(w, `<form method="POST" enctype="multipart/form-data" action="/lab/upload.php"><input type="file" name="file"></form>`)
	}))
	defer srv.Close()
	for _, retrievalURL := range []string{"http://other.invalid/lab/retrieve.php", srv.URL + "/different/retrieve.php", srv.URL + "/lab/retrieve.php?mode=cleanup"} {
		approval := map[string]string{"action_url": srv.URL + "/lab/upload.php", "parameter": "file", "accept_marker": "R3_TEXT_UPLOAD_ACCEPTED", "reject_marker": "R3_UNSUPPORTED_EXTENSION_REJECTED", "retrieval_url": retrievalURL, "retrieval_marker": "VULNORA_R3_INERT_ALLOWED"}
		raw, _ := json.Marshal(approval)
		config := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(config, raw, 0600); err != nil {
			t.Fatal(err)
		}
		rep, err := Run(context.Background(), Config{Target: srv.URL + "/lab/", Scope: "path", Active: true, AuthorizeLab: true, MaxPages: 2, MaxRequests: 12, MaxActiveRequests: 20, RulesDir: t.TempDir(), WorkflowsDir: p289CatalogSubset(t, "r3-generic-upload-policy-bounded.json"), R3ControlFile: config, DisableAutoProbes: true})
		if err != nil {
			t.Fatal(err)
		}
		if posts != 0 || rep.Stats.ActiveRequests != 0 {
			t.Fatalf("unapproved retrieval triggered POST: %v %+v", retrievalURL, rep.Stats)
		}
	}
}

func TestP368R3RejectStaleRetrievalMarkerBeforeUpload(t *testing.T) {
	posts, retrievals := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/lab/retrieve.php" {
			retrievals++
			fmt.Fprint(w, "VULNORA_R3_INERT_ALLOWED") // stale data, before upload
			return
		}
		if r.Method == "POST" {
			posts++
			fmt.Fprint(w, "R3_TEXT_UPLOAD_ACCEPTED")
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<form method="POST" enctype="multipart/form-data" action="/lab/upload.php"><input type="file" name="file"></form>`)
	}))
	defer srv.Close()
	approved := map[string]string{"action_url": srv.URL + "/lab/upload.php", "parameter": "file", "accept_marker": "R3_TEXT_UPLOAD_ACCEPTED", "reject_marker": "R3_UNSUPPORTED_EXTENSION_REJECTED", "retrieval_url": srv.URL + "/lab/retrieve.php", "retrieval_marker": "VULNORA_R3_INERT_ALLOWED"}
	raw, _ := json.Marshal(approved)
	path := filepath.Join(t.TempDir(), "approval.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	rep, err := Run(context.Background(), Config{Target: srv.URL + "/lab/", Scope: "path", Active: true, AuthorizeLab: true, MaxPages: 2, MaxRequests: 14, MaxActiveRequests: 20, RulesDir: t.TempDir(), WorkflowsDir: p289CatalogSubset(t, "r3-generic-upload-policy-bounded.json"), R3ControlFile: path, DisableAutoProbes: true})
	if err != nil {
		t.Fatal(err)
	}
	if posts != 0 || retrievals != 1 || rep.Stats.ActiveRequests != 1 {
		t.Fatalf("stale marker must not trigger POST or positive control: posts=%d gets=%d stats=%+v", posts, retrievals, rep.Stats)
	}
	if len(rep.ParameterAssessments) != 1 || rep.ParameterAssessments[0].Outcome != "inconclusive" {
		t.Fatalf("stale retrieval must be inconclusive: %+v", rep.ParameterAssessments)
	}
	if len(rep.WorkflowOutcomes) != 1 || rep.WorkflowOutcomes[0].Outcome != "inconclusive" {
		t.Fatalf("stale retrieval aggregate must be inconclusive: %+v", rep.WorkflowOutcomes)
	}
}

// Optional .php extension policy check remains inert, loopback-only, and
// does not imply a server-side execution or vulnerability finding.
func TestP368R3PHPExtensionDenialOptIn(t *testing.T) {
	for _, withRetrieval := range []bool{false, true} {
		t.Run(fmt.Sprint("retrieval=", withRetrieval), func(t *testing.T) {
			var posts []string
			gets := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/lab/retrieve.php" {
					gets++
					if len(posts) > 0 {
						fmt.Fprint(w, "VULNORA_R3_INERT_ALLOWED")
					} else {
						http.NotFound(w, r)
					}
					return
				}
				if r.Method == "GET" {
					w.Header().Set("Content-Type", "text/html")
					fmt.Fprint(w, `<form method="POST" enctype="multipart/form-data" action="/lab/upload.php"><input name="file" type="file"></form>`)
					return
				}
				if err := r.ParseMultipartForm(4096); err != nil {
					t.Error(err)
					return
				}
				f := r.MultipartForm.File["file"]
				if len(f) != 1 {
					t.Errorf("incorrect uploads %+v", r.MultipartForm.File)
					return
				}
				name := f[0].Filename
				in, _ := f[0].Open()
				b, _ := io.ReadAll(in)
				in.Close()
				posts = append(posts, name)
				switch name {
				case "vulnora-r3-allowed.txt":
					if string(b) != "VULNORA_R3_INERT_ALLOWED\n" {
						t.Error("wrong allowed payload")
					}
					fmt.Fprint(w, "R3_TEXT_UPLOAD_ACCEPTED")
				case "vulnora-r3-disallowed.invalid":
					w.WriteHeader(415)
					fmt.Fprint(w, "R3_UNSUPPORTED_EXTENSION_REJECTED")
				case "vulnora-r3-denied.php":
					if string(b) != "VULNORA_R3_INERT_PHP_EXTENSION_TEST\n" {
						t.Error("PHP extension test must be non-executable plain text")
					}
					w.WriteHeader(415)
					fmt.Fprint(w, "R3_UNSUPPORTED_EXTENSION_REJECTED")
				default:
					t.Errorf("unapproved filename %q", name)
				}
			}))
			defer srv.Close()
			approval := map[string]any{"action_url": srv.URL + "/lab/upload.php", "parameter": "file", "accept_marker": "R3_TEXT_UPLOAD_ACCEPTED", "reject_marker": "R3_UNSUPPORTED_EXTENSION_REJECTED", "php_extension_control": true}
			if withRetrieval {
				approval["retrieval_url"] = srv.URL + "/lab/retrieve.php"
				approval["retrieval_marker"] = "VULNORA_R3_INERT_ALLOWED"
			}
			raw, _ := json.Marshal(approval)
			file := filepath.Join(t.TempDir(), "approved.json")
			if err := os.WriteFile(file, raw, 0600); err != nil {
				t.Fatal(err)
			}
			rep, err := Run(context.Background(), Config{Target: srv.URL + "/lab/", Scope: "path", Active: true, AuthorizeLab: true, MaxPages: 2, MaxRequests: 14, MaxActiveRequests: 8, RulesDir: t.TempDir(), WorkflowsDir: p289CatalogSubset(t, "r3-generic-upload-policy-bounded.json"), R3ControlFile: file, DisableAutoProbes: true})
			if err != nil {
				t.Fatal(err)
			}
			expected := "php_extension_denied"
			requestCount := 3
			if withRetrieval {
				expected = "retrieval_and_php_extension_denied"
				requestCount = 5
			}
			if len(posts) != 3 || rep.Stats.ActiveRequests != requestCount || len(rep.Errors) != 0 || len(nonSurfaceFindings(rep.Findings)) != 0 {
				t.Fatalf("wrong requests or findings: posts=%v stats=%+v err=%v findings=%v skips=%+v forms=%+v", posts, rep.Stats, rep.Errors, rep.Findings, rep.SkippedWorkflows, rep.Forms)
			}
			if withRetrieval && gets != 2 {
				t.Fatalf("retrieval GETs: %d", gets)
			}
			found := false
			for _, a := range rep.ParameterAssessments {
				if a.Workflow == "r3-generic-upload-policy-bounded" {
					found = true
					if a.Outcome != expected {
						t.Fatalf("got %s want %s", a.Outcome, expected)
					}
				}
			}
			if !found {
				t.Fatalf("missing parameter assessment: %+v", rep.SkippedWorkflows)
			}
			for _, o := range rep.WorkflowOutcomes {
				if o.ID == "r3-generic-upload-policy-bounded" && o.Outcome != expected {
					t.Fatalf("aggregate mismatch %s", o.Outcome)
				}
			}
		})
	}
}
