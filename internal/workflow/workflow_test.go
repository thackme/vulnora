package workflow

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadAndExecute(t *testing.T) {
	dir := t.TempDir()
	yaml := `id: php-check
name: PHP Header
severity: info
steps:
  - use: http.get
    path: /
    save_as: resp
  - use: response.header_contains
    input: resp
    header: X-Powered-By
    value: PHP
    save_as: matched
result:
  confirmed_when: matched
  status: potential
`
	if err := os.WriteFile(filepath.Join(dir, "check.yaml"), []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
	defs, err := Load(dir, DefaultRegistry())
	if err != nil {
		t.Fatal(err)
	}
	if len(defs) != 1 {
		t.Fatalf("wanted 1 definition got %d", len(defs))
	}
	f, err := Execute(context.Background(), defs[0], DefaultRegistry(), func(_ context.Context, path string) (Response, error) {
		return Response{URL: "http://localhost/", Status: 200, Headers: http.Header{"X-Powered-By": []string{"PHP/8.5"}}}, nil
	})
	if err != nil || f == nil || f.Status != "potential" {
		t.Fatalf("expected matched workflow, finding=%+v err=%v", f, err)
	}
}
func TestRejectUnsupportedOperation(t *testing.T) {
	d := Definition{ID: "bad", Name: "Bad", Steps: []Step{{Use: "os.exec", SaveAs: "output"}}, Result: Result{ConfirmedWhen: "output", Status: "confirmed"}}
	if d.Validate(DefaultRegistry()) == nil {
		t.Fatal("unknown operation allowed")
	}
}
func TestRejectUnsafePath(t *testing.T) {
	d := Definition{ID: "bad", Name: "Bad", Steps: []Step{{Use: "http.get", SaveAs: "response", Path: "//outside"}}, Result: Result{ConfirmedWhen: "response", Status: "potential"}}
	if d.Validate(DefaultRegistry()) == nil {
		t.Fatal("unsafe path accepted")
	}
}
