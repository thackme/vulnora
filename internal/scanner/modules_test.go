package scanner

import (
	"net/http"
	"testing"
)

func TestPHPErrorModule(t *testing.T) {
	m := phpErrorDisclosure{}
	got := m.Check(Response{URL: "http://example.test/page.php", StatusCode: 200, Header: http.Header{}, Body: "Warning: include(foo.php): failed to open stream"})
	if len(got) != 1 || got[0].Status != "potential" {
		t.Fatalf("unexpected finding: %#v", got)
	}
	clean := m.Check(Response{URL: "http://example.test/page.php", StatusCode: 200, Body: "Normal PHP application"})
	if len(clean) != 0 {
		t.Fatal("false positive on safe body")
	}
}
