package authworkflow

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStrictConfigAndAuthorization(t *testing.T) {
	c := Config{ID: "approved-dvwa-sql-semantic-observation", Kind: "observation", Target: "http://192.168.189.128/dvwa/", Authentication: Auth{LoginURL: "http://192.168.189.128/dvwa/login.php", VerifyURL: "http://192.168.189.128/dvwa/index.php", UsernameEnv: "VULNORA_USERNAME", PasswordEnv: "VULNORA_PASSWORD"}, Security: Security{Level: "low", VerifyURL: "http://192.168.189.128/dvwa/security.php"}, SQL: SQL{Endpoint: "http://192.168.189.128/dvwa/vulnerabilities/sqli/", Parameter: "id", ReferenceID: "1", MissingID: "99999", SemanticRules: "unused", Strategies: "unused"}, VerificationOperation: "verify.sql_semantic_controls"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), c, false, true, 15, time.Second); err == nil || !strings.Contains(err.Error(), "-authorize-lab") {
		t.Fatalf("expected rejection before network: %v", err)
	}
	if _, err := Run(context.Background(), c, true, false, 15, time.Second); err == nil || !strings.Contains(err.Error(), "-active") {
		t.Fatalf("expected active authorization: %v", err)
	}
	c.Kind = "vulnerability"
	if err := c.Validate(); err == nil {
		t.Fatal("must reject vulnerability claim")
	}
	c.Kind = "observation"
	c.VerificationOperation = "http.request"
	if err := c.Validate(); err == nil {
		t.Fatal("must reject unreviewed operation")
	}
}
func TestConfigBOMAndUnknownFields(t *testing.T) {
	root := filepath.Join("..", "..", "examples", "authenticated-dvwa", "sql-low-observation.json")
	c, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if c.SQL.Strategies == "" || c.SQL.SemanticRules == "" {
		t.Fatal("rule paths were not resolved")
	}
	b, err := os.ReadFile(root)
	if err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(t.TempDir(), "workflow.json")
	if err = os.WriteFile(tmp, append([]byte{0xef, 0xbb, 0xbf}, b...), 0600); err != nil {
		t.Fatal(err)
	}
	// Relocated config intentionally cannot resolve relative rule paths.
	if _, err = Load(tmp); err == nil || !strings.Contains(err.Error(), "semantic rules") {
		t.Fatalf("expected missing dependency: %v", err)
	}
	corrupted := strings.Replace(string(b), `"kind": "observation"`, `"kind": "vulnerability"`, 1)
	if err = os.WriteFile(tmp, []byte(corrupted), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Load(tmp); err == nil || !strings.Contains(err.Error(), "observation") {
		t.Fatalf("expected kind rejection: %v", err)
	}
}
