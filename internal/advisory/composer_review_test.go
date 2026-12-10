package advisory

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestReviewComposerLockVersionBoundaries(t *testing.T) {
	for _, tc := range []struct{ version, want string }{
		{"4.8.18", "outside_documented_affected_range"},
		{"4.8.19", "upstream_affected_range"},
		{"4.8.27", "upstream_affected_range"},
		{"4.8.28", "outside_documented_affected_range"},
		{"5.0.0", "upstream_affected_range"},
		{"5.6.2", "upstream_affected_range"},
		{"v5.6.3", "outside_documented_affected_range"},
		{"9.6.0", "outside_documented_affected_range"},
		{"dev-main", "unknown"},
		{"5.6.3-beta", "unknown"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "composer.lock")
			b, err := json.Marshal(map[string]any{
				"packages": []any{},
				"packages-dev": []map[string]string{{"name":"phpunit/phpunit","version":tc.version}},
			})
			if err != nil { t.Fatal(err) }
			if err := os.WriteFile(path,b,0600); err != nil { t.Fatal(err) }
			rows, err := ReviewComposerLock(path)
			if err != nil { t.Fatal(err) }
			if len(rows)!=1 || rows[0].VersionStatus!=tc.want || rows[0].InventorySection!="packages-dev" || rows[0].Exploitability!="not_established" || rows[0].PublishedCVSS.Score!=9.8 {
				t.Fatalf("unexpected review: %+v",rows)
			}
		})
	}
}

func TestReviewComposerLockMissingAndMalformed(t *testing.T) {
	path := filepath.Join(t.TempDir(),"composer.lock")
	for _, tc := range []struct{ body string; invalid bool }{
		{`{"packages":[{"name":"other/package","version":"5.6.2"}],"packages-dev":[]}`,false},
		{`{}`,true},
		{`not json`,true},
	} {
		if err := os.WriteFile(path,[]byte(tc.body),0600); err != nil { t.Fatal(err) }
		rows, err := ReviewComposerLock(path)
		if (err!=nil)!=tc.invalid || len(rows)!=0 { t.Fatalf("rows=%+v err=%v",rows,err) }
	}
}
