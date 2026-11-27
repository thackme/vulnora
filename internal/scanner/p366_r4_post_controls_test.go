package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestP366R4GenericApprovedPOSTControls(t *testing.T) {
	for _, tt := range []struct {
		name         string
		objectMarker bool
		want         string
	}{
		{"wakeup-positive", true, "observed"}, {"wakeup-negative", false, "not_observed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			posts := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				if r.Method == "GET" {
					fmt.Fprint(w, `<form method="post" action="/safe/reader.php"><input name="serialized" type="text"></form>`)
					return
				}
				posts++
				if r.URL.Path != "/safe/reader.php" {
					t.Errorf("wrong action %s", r.URL.Path)
					return
				}
				if e := r.ParseForm(); e != nil {
					t.Error(e)
					return
				}
				switch r.Form.Get("serialized") {
				case `O:16:"VulnoraLabCanary":0:{}`:
					if tt.objectMarker {
						fmt.Fprint(w, "R4_OBJECT_WAKEUP_PROOF")
					}
				case `s:4:"safe";`:
					fmt.Fprint(w, "R4_SCALAR_SAFE_PROOF")
				case "VULNORA_MALFORMED_CONTROL":
					w.WriteHeader(422)
				default:
					t.Errorf("unexpected payload")
					w.WriteHeader(400)
				}
			}))
			defer srv.Close()
			approved := map[string]string{"action_url": srv.URL + "/safe/reader.php", "parameter": "serialized", "object_marker": "R4_OBJECT_WAKEUP_PROOF", "scalar_marker": "R4_SCALAR_SAFE_PROOF"}
			raw, _ := json.Marshal(approved)
			config := filepath.Join(t.TempDir(), "r4.json")
			if e := os.WriteFile(config, append([]byte{0xef, 0xbb, 0xbf}, raw...), 0600); e != nil {
				t.Fatal(e)
			}
			rep, e := Run(context.Background(), Config{Target: srv.URL + "/safe/", Scope: "path", Active: true, AuthorizeLab: true, MaxPages: 1, MaxRequests: 12, MaxActiveRequests: 20, RulesDir: t.TempDir(), WorkflowsDir: p289CatalogSubset(t, "r4-php-serialized-post-bounded.json"), R4ControlFile: config, DisableAutoProbes: true})
			if e != nil {
				t.Fatal(e)
			}
			if posts != 3 {
				t.Fatalf("expected exactly 3 inert POST controls, got %d", posts)
			}
			if rep.Stats.ActiveRequests != 3 || rep.Stats.Errors != 0 {
				t.Fatalf("unsafe request accounting: %+v", rep.Stats)
			}
			found := false
			for _, a := range rep.ParameterAssessments {
				if a.Workflow == "r4-php-serialized-post-bounded" {
					found = true
					if a.Outcome != tt.want {
						t.Fatalf("want %s got %+v", tt.want, a)
					}
				}
			}
			if !found {
				t.Fatalf("missing R4 bounded assessment: %+v", rep.SkippedWorkflows)
			}
		})
	}
}
func TestP366R4RequiresExplicitExactApproval(t *testing.T) {
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			posts++
		}
		fmt.Fprint(w, `<form method="post" action="/other/reader.php"><input name="serialized" type="text"></form>`)
	}))
	defer srv.Close()
	approval := map[string]string{"action_url": srv.URL + "/safe/reader.php", "parameter": "serialized", "object_marker": "R4_OBJECT_WAKEUP_PROOF", "scalar_marker": "R4_SCALAR_SAFE_PROOF"}
	raw, _ := json.Marshal(approval)
	path := filepath.Join(t.TempDir(), "approval.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	for _, active := range []bool{false, true} {
		rep, err := Run(context.Background(), Config{Target: srv.URL + "/safe/", Scope: "path", Active: active, AuthorizeLab: active, MaxPages: 1, MaxRequests: 10, RulesDir: t.TempDir(), WorkflowsDir: p289CatalogSubset(t, "r4-php-serialized-post-bounded.json"), R4ControlFile: path, DisableAutoProbes: true})
		if err != nil {
			t.Fatal(err)
		}
		if posts != 0 || rep.Stats.ActiveRequests != 0 {
			t.Fatalf("unapproved POST: %+v", rep.Stats)
		}
		if len(rep.SkippedWorkflows) == 0 {
			t.Fatal("missing explicit skip")
		}
	}
}
