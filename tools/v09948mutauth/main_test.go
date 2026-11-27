package main

import (
	"bytes"
	"context"
	"fmt"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestScope(t *testing.T) {
	if _, e := validateOrigin("http://192.168.28.130", "192.168.28.130"); e != nil {
		t.Fatal(e)
	}
	for _, v := range []string{"http://evil.example", "http://192.168.28.131", "http://192.168.28.130/dvwa/", "https://192.168.28.130", "http://192.168.28.130:9001"} {
		if _, e := validateOrigin(v, "192.168.28.130"); e == nil {
			t.Errorf("accepted origin %s", v)
		}
	}
	for _, v := range []string{"/dvwa/index.php?page=login.php", "/mutillidae/../index.php?page=login.php", "/mutillidae/index.php?page=../../secret.php", "/mutillidae/index.php?page=upload-file.php&next=http://evil.example", "/mutillidae/index.php?page=phpinfo.php%26evil=1", "/mutillidae/admin.php"} {
		if _, e := scopedPath(v); e == nil {
			t.Errorf("accepted path %s", v)
		}
	}
	if _, e := resolveAction("http://192.168.28.130", uploadPath, "index.php?page=login.php&redirectPage=upload-file.php"); e != nil {
		t.Fatal(e)
	}
	if _, e := resolveAction("http://192.168.28.130", uploadPath, "http://evil.example/"); e == nil {
		t.Fatal("cross-origin action accepted")
	}
}
func TestParseForms(t *testing.T) {
	html := `<form action="index.php?page=login.php" method="POST"><input type="hidden" name="csrf" value="abc"><input name="username" type="text"><input type="password" name="password"><button name="submit" value="Login">Login</button></form>`
	f, ok := loginForm(parseForms(html))
	if !ok {
		t.Fatal("login form missing")
	}
	v, e := loginValues(f, "example", "secret")
	if e != nil || v.Get("username") != "example" || v.Get("password") != "secret" || v.Get("csrf") != "abc" {
		t.Fatalf("values invalid: %v", e)
	}
	html = `<form method='post' action='index.php?page=upload-file.php' enctype='multipart/form-data'><input name='file' type='file'/></form>`
	up, ok := uploadForm(parseForms(html))
	if !ok || up.FileField != "file" {
		t.Fatal("upload form missing")
	}
}
func TestFlowAuthenticatedInertUpload(t *testing.T) {
	requests := 0
	uploads := 0
	named := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		switch r.URL.Query().Get("page") {
		case "phpinfo.php":
			fmt.Fprint(w, "phpinfo() PHP Version Loaded Configuration File Configuration File (php.ini) Path PHP Credits")
		case "login.php":
			if r.Method == "GET" {
				fmt.Fprint(w, `<form method="post" action="index.php?page=login.php"><input type="text" name="username"><input name="password" type="password"><input type="hidden" name="token" value="abc"></form>`)
				return
			}
			_ = r.ParseForm()
			if r.PostForm.Get("username") != "test" || r.PostForm.Get("password") != "secret" || r.PostForm.Get("token") != "abc" {
				w.WriteHeader(403)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "ok", Path: "/"})
			w.Header().Set("Location", "index.php?page=upload-file.php")
			w.WriteHeader(302)
		case "upload-file.php":
			_, e := r.Cookie("session")
			if e != nil {
				w.Header().Set("Location", "index.php?page=login.php&redirectPage=upload-file.php")
				w.WriteHeader(302)
				return
			}
			if r.Method == "GET" {
				fmt.Fprint(w, `<form method="POST" enctype="multipart/form-data" action="index.php?page=upload-file.php"><input type="hidden" name="csrf" value="abc"><input name="filename" type="file"><input type="submit" name="upload-file-php-submit-button" value="Upload File"></form>`)
				return
			}
			if e := r.ParseMultipartForm(1024); e != nil {
				w.WriteHeader(400)
				return
			}
			f, h, e := r.FormFile("filename")
			if e != nil {
				w.WriteHeader(400)
				return
			}
			defer f.Close()
			b, _ := io.ReadAll(f)
			if len(b) < 50 || r.FormValue("csrf") != "abc" || r.FormValue("upload-file-php-submit-button") != "Upload File" {
				w.WriteHeader(400)
				return
			}
			if _, err := png.DecodeConfig(bytes.NewReader(b)); err != nil {
				w.WriteHeader(400)
				return
			}
			if h.Header.Get("Content-Type") != "image/png" {
				w.WriteHeader(400)
				return
			}
			uploads++
			named[h.Filename] = true
			if strings.HasSuffix(h.Filename, ".png") {
				fmt.Fprint(w, "File moved to C:\\xampp\\tmp\\"+h.Filename)
			} else {
				fmt.Fprint(w, "Validation performed. File extension invalidext not allowed.")
			}
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	r := newRunner(srv.URL, 5*time.Second)
	got := r.perform(context.Background(), "test", "secret", true)
	if got.Requests != 7 || requests != 7 || uploads != 2 {
		t.Fatalf("requests=%d/%d uploads=%d checks=%+v", got.Requests, requests, uploads, got.Checks)
	}
	if !named["vulnora-evidence-v09948.png"] || !named["vulnora-evidence-v09948.invalidext"] {
		t.Fatal(named)
	}
	if got.Decision != "review_required" {
		t.Fatal(got.Decision)
	}
	for _, c := range got.Checks {
		if strings.Contains(c.Detail, "secret") || strings.Contains(c.Detail, "abc") {
			t.Fatalf("secret included in report: %s", c.Detail)
		}
	}
}
func TestNoCredentialsNoUpload(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") == "upload-file.php" {
			w.Header().Set("Location", "index.php?page=login.php&redirectPage=upload-file.php")
			w.WriteHeader(302)
			return
		}
		fmt.Fprint(w, "phpinfo() PHP Version Loaded Configuration File")
	}))
	defer srv.Close()
	r := newRunner(srv.URL, 3*time.Second)
	got := r.perform(context.Background(), "", "", true)
	if got.Requests != 2 {
		t.Fatal(got.Requests)
	}
	for _, c := range got.Checks {
		if c.Name == "benign_text_upload" {
			t.Fatal("upload without credentials")
		}
	}
}

func TestUploadClassification(t *testing.T) {
	cases := []struct {
		code             int
		body, file, want string
	}{
		{200, `File moved to C:\xampp\tmp\vulnora-evidence-v09948.png`, `vulnora-evidence-v09948.png`, `accepted_observed`},
		{200, `Validation performed. File extension invalidext not allowed.`, `vulnora-evidence-v09948.invalidext`, `rejected_observed`},
		{200, `Form display only`, `vulnora-evidence-v09948.png`, `review_required`},
		{200, `File moved to some-other-file.png`, `vulnora-evidence-v09948.png`, `review_required`},
		{302, `File moved to vulnora-evidence-v09948.png`, `vulnora-evidence-v09948.png`, `review_required`},
	}
	for _, c := range cases {
		got, _ := classifyUploadResponse(c.code, []byte(c.body), c.file)
		if got != c.want {
			t.Errorf("%q => %s want %s", c.body, got, c.want)
		}
	}
}

func TestUploadDiagnosticReasons(t *testing.T) {
	tests := []struct{ body, wantStatus, wantCode string }{
		{`Validation performed. File extension png not allowed.`, "rejected_observed", "extension_disallowed"},
		{`Validation performed. File type application/octet-stream not allowed.`, "rejected_observed", "mime_type_disallowed"},
		{`File size 32 KB exceeds allowed file size 20 KB.`, "rejected_observed", "size_limit_exceeded"},
		{`Error detected during file upload (Code 4). See error output for detail.`, "rejected_observed", "php_upload_error"},
		{`Error Detected. Unable to move PHP temp file C:/xampp/tmp to permanent location C:/anyplace`, "rejected_observed", "move_failed"},
		{`A menu entry says 'not allowed'`, "review_required", ""},
		{`Validation performed. File extension png not allowed. File type application/octet-stream not allowed.`, "rejected_observed", "extension_disallowed"},
	}
	for _, tc := range tests {
		status, detail := classifyUploadResponse(200, []byte(tc.body), "vulnora-evidence-v09948.png")
		if status != tc.wantStatus || (tc.wantCode != "" && !strings.Contains(detail, tc.wantCode)) {
			t.Errorf("input %q: got %s %q, want %s %s", tc.body, status, detail, tc.wantStatus, tc.wantCode)
		}
		if strings.Contains(detail, "C:/xampp") || strings.Contains(detail, "application/octet-stream") {
			t.Fatalf("sensitive response values copied: %q", detail)
		}
	}
}

func TestSecurityLevelParsingAndRedirectScope(t *testing.T) {
	samples := []struct {
		body  string
		level int
		ok    bool
	}{
		{`<div>Security Level: <b>0 (Hosed)</b></div>`, 0, true},
		{`<span>Security Level:</span><span>5 (Secure)</span>`, 5, true},
		{`<p>No security banner here</p>`, 0, false},
	}
	for _, tc := range samples {
		got, ok := securityLevel([]byte(tc.body))
		if got != tc.level || ok != tc.ok {
			t.Errorf("%q => %d %v", tc.body, got, ok)
		}
	}
	for _, location := range []string{"index.php?popUpNotificationCode=SL5&page=upload-file.php", "/mutillidae/index.php?popUpNotificationCode=SL1&page=upload-file.php"} {
		if !validSecurityToggleRedirect("http://192.168.28.130", location) {
			t.Errorf("rejected valid location %q", location)
		}
	}
	for _, location := range []string{"http://evil.test/mutillidae/index.php?popUpNotificationCode=SL5&page=upload-file.php", "index.php?popUpNotificationCode=SL5&page=../../secret.php", "index.php?popUpNotificationCode=SL5&page=upload-file.php&x=1"} {
		if validSecurityToggleRedirect("http://192.168.28.130", location) {
			t.Errorf("accepted unsafe location %q", location)
		}
	}
	if _, err := scopedPath(toggleSecurityPath); err != nil {
		t.Fatal(err)
	}
	if _, err := scopedPath("/mutillidae/index.php?do=toggle-security&page=phpinfo.php"); err == nil {
		t.Fatal("unsafe toggle accepted")
	}
}

func TestValidatedUploadLevelToggle(t *testing.T) {
	state := 0
	mutating := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Query().Get("do") == "toggle-security" {
			mutating++
			switch state {
			case 0:
				state = 1
			case 1:
				state = 5
			default:
				state = 0
			}
			w.Header().Set("Location", fmt.Sprintf("index.php?popUpNotificationCode=SL%d&page=upload-file.php", state))
			w.WriteHeader(302)
			return
		}
		fmt.Fprintf(w, "<header>Security Level: <b>%d (Test)</b></header>", state)
	}))
	defer srv.Close()
	r := newRunner(srv.URL, 3*time.Second)
	initial, err := r.request(context.Background(), "GET", uploadPath, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !r.ensureValidatedUploadLevel(context.Background(), initial) {
		t.Fatalf("failed to set verified level: %+v", r.report.Checks)
	}
	if state != 5 || mutating != 2 || r.report.Requests != 5 {
		t.Fatalf("state=%d toggles=%d requests=%d", state, mutating, r.report.Requests)
	}
}

func TestValidatedUploadLevelFailClosed(t *testing.T) {
	attempted := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Query().Get("do") == "toggle-security" {
			attempted++
			w.Header().Set("Location", "http://evil.test/")
			w.WriteHeader(302)
			return
		}
		fmt.Fprint(w, "<h1>Security Level: 0</h1>")
	}))
	defer srv.Close()
	r := newRunner(srv.URL, 3*time.Second)
	initial, _ := r.request(context.Background(), "GET", uploadPath, "", nil)
	if r.ensureValidatedUploadLevel(context.Background(), initial) {
		t.Fatal("unsafe redirect accepted")
	}
	if attempted != 1 {
		t.Fatal(attempted)
	}
}
