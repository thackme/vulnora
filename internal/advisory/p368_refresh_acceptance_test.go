package advisory

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// P368 P09: failure must not mutate stored trusted data or refresh freshness.
func TestP368MalformedAndIncompleteRefreshPreservesLastGoodCatalog(t *testing.T) {
	seed, err := Load("../../intelligence/php-advisories.json")
	if err != nil {
		t.Fatal(err)
	}
	seed.LastSuccessfulRefresh = ""
	seed.Discovered = nil
	root := t.TempDir()
	path := filepath.Join(root, "catalog.json")
	// Clone the existing curated database through the ordinary JSON encoding.
	if err := writeP368Seed(path, seed); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	responses := []struct {
		name   string
		body   string
		status int
	}{
		{"HTTP error", "unavailable", http.StatusServiceUnavailable},
		{"malformed JSON", "{", 200},
		{"truncated result page", `{"totalResults":2,"startIndex":0,"resultsPerPage":2,"vulnerabilities":[]}`, 200},
		{"unexpected page", `{"totalResults":0,"startIndex":1,"resultsPerPage":2,"vulnerabilities":[]}`, 200},
	}
	for _, tc := range responses {
		t.Run(tc.name, func(t *testing.T) {
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			_, changed, err := refresh(context.Background(), path, path, true, now, server.Client(), server.URL)
			if err == nil || changed {
				t.Fatalf("invalid NVD response was accepted: changed=%v err=%v", changed, err)
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(before) != string(after) {
				t.Fatal("failed refresh changed trusted catalog")
			}
			loaded, err := Load(path)
			if err != nil {
				t.Fatal(err)
			}
			if loaded.LastSuccessfulRefresh != "" || len(loaded.Advisories) != len(seed.Advisories) {
				t.Fatal("failed refresh changed provenance")
			}
		})
	}
}

func writeP368Seed(path string, db Database) error {
	b, err := json.Marshal(db)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0600)
}
