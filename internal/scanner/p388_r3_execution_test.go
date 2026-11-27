package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestP388FixedExecutionControl(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		stale, source, reject bool
		expected              string
	}{
		{name: "executed", expected: "fixed_script_execution_observed"},
		{name: "stale-existing-file", stale: true, expected: "inconclusive"},
		{name: "source-not-execution", source: true, expected: "inconclusive"},
		{name: "upload-rejected", reject: true, expected: "inconclusive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uploaded := false
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.URL.Path == "/upload-vulnerable/received/vulnora-r3-exec.php" {
					if !uploaded && !tc.stale {
						http.NotFound(w, r)
						return
					}
					if tc.source {
						fmt.Fprint(w, "<?php echo 'VULNORA_R3_FIXED_PHP_EXECUTED';")
						return
					}
					fmt.Fprint(w, "VULNORA_R3_FIXED_PHP_EXECUTED")
					return
				}
				if r.URL.Path == "/upload-vulnerable/upload.php" && r.Method == "POST" {
					if tc.reject {
						w.WriteHeader(415)
						return
					}
					if err := r.ParseMultipartForm(4096); err != nil {
						t.Error(err)
						return
					}
					file := r.MultipartForm.File["file"][0]
					if file.Filename != "vulnora-r3-exec.php" {
						t.Errorf("unexpected file %q", file.Filename)
					}
					uploaded = true
					fmt.Fprint(w, "VULNORA_UPLOAD_ACCEPTED")
					return
				}
				t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			}))
			defer server.Close()
			gets, posts := 0, 0
			p := verifyR3FixedExecution(context.Background(), server.Client(), server.URL+"/upload-vulnerable/upload.php", server.URL+"/upload-vulnerable/received/vulnora-r3-exec.php", "VULNORA_R3_FIXED_PHP_EXECUTED", 0, func() { gets++ }, func() { posts++ })
			if p.Outcome != tc.expected {
				t.Fatalf("got %+v, wanted %s", p, tc.expected)
			}
			if tc.stale && (calls != 1 || posts != 0) {
				t.Fatalf("stale fixture should not upload: calls=%d posts=%d", calls, posts)
			}
			if !tc.stale && calls > 3 {
				t.Fatalf("control exceeded 3 requests: %d", calls)
			}
			if !tc.stale && !tc.reject && gets != 2 {
				t.Fatalf("get count %d", gets)
			}
		})
	}
}
func TestP388ExecutionRejectsNonFixtureWithoutNetwork(t *testing.T) {
	count := 0
	wrong := []string{"http://example.com/upload-vulnerable/received/vulnora-r3-exec.php", "http://127.0.0.1:99/admin.php", "http://127.0.0.1:99/upload-vulnerable/received/vulnora-r3-exec.php?cmd=id"}
	for _, u := range wrong {
		p := verifyR3FixedExecution(context.Background(), http.DefaultClient, "http://127.0.0.1:99/upload-vulnerable/upload.php", u, "VULNORA_R3_FIXED_PHP_EXECUTED", 0, func() { count++ }, func() { count++ })
		if p.Outcome != "not_assessed" || !strings.Contains(p.Reason, "loopback") {
			t.Fatalf("unexpected %+v", p)
		}
	}
	if count != 0 {
		t.Fatalf("unapproved network requests %d", count)
	}
}
