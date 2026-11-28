package scanner

import (
	"net/http"
	"strings"
	"testing"
)

func TestPHPErrorDetectorSuppressesDocumentationExamples(t *testing.T) {
	m := phpErrorDisclosure{}
	for _, tc := range []struct{ url, body string }{
		{"http://example.test/docs/README.md", "Warning: require(foo.php) failed in /var/www/app.php on line 12"},
		{"http://example.test/docs/readme.txt", "Fatal error: Uncaught Exception in /var/www/app.php on line 12"},
		{"http://example.test/instructions.php", strings.Repeat("<nav>Documentation menu</nav>", 90) + "<pre>Warning: include(foo.php): failed to open stream</pre>"},
	} {
		if f := m.Check(Response{URL: tc.url, StatusCode: http.StatusOK, Body: tc.body}); len(f) != 0 {
			t.Errorf("documentation example reported as runtime error: %+v", f)
		}
	}
	if f := m.Check(Response{URL: "http://example.test/error.php", StatusCode: http.StatusOK, Body: "Warning: include(foo.php): failed to open stream"}); len(f) != 1 || f[0].Status != "potential" {
		t.Fatalf("realistic standalone warning lost: %+v", f)
	}
	if f := m.Check(Response{URL: "http://example.test/error.php", StatusCode: http.StatusOK, Body: "Fatal error: Uncaught Exception in /var/www/html/app.php on line 32"}); len(f) != 1 || f[0].Status != "confirmed" {
		t.Fatalf("confirmed internal path diagnostic lost: %+v", f)
	}
}
