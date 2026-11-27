package workflow

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestP280FalseHTTPStatusWorkflowValidation(t *testing.T) {
	base := `id: p280-sql-status
kind: observation
for_each: get_parameter
candidate_parameters: id
name: SQL status observation
severity: medium
steps:
  - use: http.get
    path: "@candidate"
    save_as: baseline
  - use: verify.sql_boolean_get
    input: baseline
    parameter: "@parameter"
    false_http_status: 404
    save_as: observed
result:
  confirmed_when: observed
  status: observed
`
	for _, tc := range []struct {
		name, text string
		valid      bool
	}{
		{"valid-404", base, true},
		{"reject-500", strings.Replace(base, "false_http_status: 404", "false_http_status: 500", 1), false},
		{"reject-region-combination", strings.Replace(base, "    false_http_status: 404", "    false_http_status: 404\n    region_tag: pre", 1), false},
		{"reject-malformed-status", strings.Replace(base, "false_http_status: 404", "false_http_status: nope", 1), false},
		{"reject-unknown-key", strings.Replace(base, "false_http_status: 404", "arbitrary_status: 404", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "status.yaml"), []byte(tc.text), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(dir, DefaultRegistry())
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%t, err=%v", tc.valid, err)
			}
		})
	}
}
