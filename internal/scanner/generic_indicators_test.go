package scanner

import (
	"net/http"
	"strings"
	"testing"
)

func htmlResp(url, body string) Response {
	return Response{
		URL:        url,
		StatusCode: 200,
		Header:     http.Header{"Content-Type": {"text/html; charset=utf-8"}},
		Body:       body,
	}
}

func findingByRule(fs []Finding, rule string) *Finding {
	for i := range fs {
		if fs[i].RuleID == rule {
			return &fs[i]
		}
	}
	return nil
}

func TestFileInclusionIndicator(t *testing.T) {
	m := fileInclusionIndicator{}
	pos := m.Check(htmlResp("http://lab/page.php?file=x",
		`<b>Warning</b>: include(x): Failed opening 'x' for inclusion (include_path='.') in /var/www/page.php on line 4`))
	if f := findingByRule(pos, "file-inclusion-indicator"); f == nil {
		t.Fatal("expected inclusion finding")
	} else if f.Status != "potential" || f.Area != "R1 File inclusion" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	// Evidence must not echo the request input or body.
	if f := findingByRule(pos, "file-inclusion-indicator"); strings.Contains(f.Evidence, "page.php?file=x") {
		t.Fatal("evidence leaked the raw URL/input")
	}
	// A benign page with no inclusion signature yields nothing.
	if out := m.Check(htmlResp("http://lab/", "<html><body>hello</body></html>")); len(out) != 0 {
		t.Fatalf("false positive on benign page: %+v", out)
	}
	// Documentation pages are suppressed even if they quote the warning.
	if out := m.Check(htmlResp("http://lab/README.md", "failed to open stream include(")); len(out) != 0 {
		t.Fatal("doc page should be suppressed")
	}
}

func TestPathTraversalIndicator(t *testing.T) {
	m := pathTraversalIndicator{}
	// Error signature -> potential.
	pot := m.Check(htmlResp("http://lab/read.php?f=x",
		`<b>Warning</b>: file_get_contents(x): failed to open stream: No such file or directory in /srv/read.php`))
	if f := findingByRule(pot, "path-traversal-indicator"); f == nil || f.Status != "potential" {
		t.Fatalf("expected potential traversal finding, got %+v", pot)
	}
	// Leaked passwd signature -> confirmed, but contents are not copied.
	conf := m.Check(htmlResp("http://lab/read.php?f=x",
		"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:"))
	f := findingByRule(conf, "path-traversal-indicator")
	if f == nil || f.Status != "confirmed" || f.Severity != "high" {
		t.Fatalf("expected confirmed traversal finding, got %+v", conf)
	}
	if strings.Contains(f.Evidence, "root:x:0:0") {
		t.Fatal("evidence leaked file contents")
	}
	if out := m.Check(htmlResp("http://lab/", "ordinary page")); len(out) != 0 {
		t.Fatalf("false positive: %+v", out)
	}
}

func TestCommandExecIndicator(t *testing.T) {
	m := commandExecIndicator{}
	pot := m.Check(htmlResp("http://lab/ping.php?host=x", "sh: 1: foo: command not found"))
	if f := findingByRule(pot, "command-exec-indicator"); f == nil || f.Status != "potential" {
		t.Fatalf("expected potential command finding, got %+v", pot)
	}
	conf := m.Check(htmlResp("http://lab/ping.php?host=x", "uid=33(www-data) gid=33(www-data) groups=33(www-data)"))
	if f := findingByRule(conf, "command-exec-indicator"); f == nil || f.Status != "confirmed" {
		t.Fatalf("expected confirmed command finding, got %+v", conf)
	}
	if out := m.Check(htmlResp("http://lab/", "no shell here")); len(out) != 0 {
		t.Fatalf("false positive: %+v", out)
	}
}

func TestDeserializationIndicator(t *testing.T) {
	m := deserializationIndicator{}
	// Serialized object in a cookie -> high severity.
	resp := Response{
		URL:        "http://lab/",
		StatusCode: 200,
		Header:     http.Header{"Set-Cookie": {`state=O%3A4%3A%22User%22%3A1%3A%7Bs%3A2%3A%22id%22%3Bi%3A1%3B%7D; path=/`}},
		Body:       "",
	}
	if f := findingByRule(m.Check(resp), "deserialization-indicator"); f == nil || f.Severity != "high" {
		t.Fatalf("expected high-severity cookie deserialization finding, got %+v", m.Check(resp))
	}
	// unserialize error in body.
	errBody := m.Check(htmlResp("http://lab/x.php", "Notice: unserialize(): Error at offset 0 of 5 bytes"))
	if f := findingByRule(errBody, "deserialization-indicator"); f == nil {
		t.Fatal("expected body deserialization error finding")
	}
	if out := m.Check(htmlResp("http://lab/", "plain content")); len(out) != 0 {
		t.Fatalf("false positive: %+v", out)
	}
}

func TestFileUploadSurface(t *testing.T) {
	m := fileUploadSurface{}
	out := m.Check(htmlResp("http://lab/upload.php",
		`<form enctype="multipart/form-data" method="post"><input type="file" name="f"></form>`))
	f := findingByRule(out, "file-upload-surface")
	if f == nil || f.Status != "observed" || f.Area != "R3 File upload" {
		t.Fatalf("expected upload surface finding, got %+v", out)
	}
	if !strings.Contains(f.Evidence, "No client-side accept filter") {
		t.Fatalf("expected note about missing accept filter: %q", f.Evidence)
	}
	if out := m.Check(htmlResp("http://lab/", "<form><input type=text></form>")); len(out) != 0 {
		t.Fatalf("false positive on non-upload form: %+v", out)
	}
}

func TestGenericModulesRegistered(t *testing.T) {
	want := map[string]bool{
		"file-inclusion-indicator":  false,
		"path-traversal-indicator":  false,
		"command-exec-indicator":    false,
		"deserialization-indicator": false,
		"file-upload-surface":       false,
	}
	for _, m := range BuiltinModules() {
		if _, ok := want[m.ID()]; ok {
			want[m.ID()] = true
		}
	}
	for id, found := range want {
		if !found {
			t.Errorf("module %q not registered in BuiltinModules", id)
		}
	}
}

// nonSurfaceFindings drops the passive file-upload-surface observation so
// tests that assert a verifier produced no vulnerability finding stay valid
// now that an upload surface is always noted during the crawl.
func nonSurfaceFindings(fs []Finding) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.RuleID == "file-upload-surface" {
			continue
		}
		out = append(out, f)
	}
	return out
}
