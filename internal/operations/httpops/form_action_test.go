package httpops

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/http"
	"testing"
)

func TestFormActionUniqueRelativeAndMultipleForms(t *testing.T) {
	page := contract.Response{URL: "http://127.0.0.1:8080/verification/portable-post/", Status: 200, Headers: http.Header{"Content-Type": {"text/html"}}, Body: `<form method="post" action="./other.php"><input name="x" value="1"></form><form method="POST" action="./submit.php"><input name="csrf" type="hidden" value="secret"><input name="note" value="safe"></form>`}
	vals := map[string]any{"page": page}
	out, err := FormAction(contract.Step{Input: "page", Value: "./submit.php"}, vals, nil, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if out.(string) != "http://127.0.0.1:8080/verification/portable-post/submit.php" {
		t.Fatalf("unexpected action %v", out)
	}
	fields, err := FormExtract(contract.Step{Input: "page", Value: "./submit.php"}, vals, nil, context.Background())
	if err != nil || fields == nil {
		t.Fatalf("form extraction failed: %v", err)
	}
	page.Body += `<form method="POST" action="./submit.php"><input name="note" value="a"></form>`
	vals["page"] = page
	if _, err = FormAction(contract.Step{Input: "page", Value: "./submit.php"}, vals, nil, context.Background()); err == nil {
		t.Fatal("ambiguous form accepted")
	}
}

func TestFormActionRejectsExternalUnsupportedAndUnsafe(t *testing.T) {
	tests := []struct{ name, body, approved string }{
		{"external", `<form method="POST" action="https://evil.invalid/capture"></form>`, "https://evil.invalid/capture"},
		{"query", `<form method="POST" action="./submit.php?x=1"></form>`, "./submit.php?x=1"},
		{"multipart", `<form method="POST" action="./submit.php" enctype="multipart/form-data"></form>`, "./submit.php"},
		{"missing", `<form method="GET" action="./submit.php"></form>`, "./submit.php"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			page := contract.Response{URL: "http://127.0.0.1:8080/verification/portable-post/", Status: 200, Headers: http.Header{"Content-Type": {"text/html"}}, Body: tt.body}
			if _, err := FormAction(contract.Step{Input: "page", Value: tt.approved}, map[string]any{"page": page}, nil, context.Background()); err == nil {
				t.Fatal("unsafe action accepted")
			}
		})
	}
}
