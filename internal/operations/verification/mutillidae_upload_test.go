package verification

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

func TestMutillidaeUploadBoundedInertControls(t *testing.T) {
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != mutUploadPage {
			t.Errorf("unexpected path %s", r.URL.RequestURI())
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Cookie") != "PHPSESSID=localtest; security=high" {
			t.Errorf("cookie missing")
			w.WriteHeader(403)
			return
		}
		if r.Method == "GET" {
			fmt.Fprint(w, `<p>Security Level: 5</p><form method="POST" enctype="multipart/form-data" action="index.php?page=upload-file.php"><input type="hidden" name="token" value="abc"><input type="file" name="filename"><input type="submit" name="upload-file-php-submit-button" value="Upload"></form>`)
			return
		}
		posts++
		if err := r.ParseMultipartForm(4096); err != nil {
			t.Errorf("multipart: %v", err)
			return
		}
		file, h, err := r.FormFile("filename")
		if err != nil {
			t.Errorf("missing file: %v", err)
			return
		}
		defer file.Close()
		if r.FormValue("token") != "abc" {
			t.Error("hidden form token missing")
		}
		switch {
		case strings.HasSuffix(h.Filename, ".png"):
			fmt.Fprintf(w, "File moved to /temporary/%s", h.Filename)
		case strings.HasSuffix(h.Filename, ".invalidext"):
			fmt.Fprint(w, "File extension .invalidext not allowed")
		default:
			t.Errorf("unapproved extension: %s", h.Filename)
		}
	}))
	defer srv.Close()
	var diagnostic contract.MutillidaeUploadDiagnostic
	ctx := contract.WithMutillidaeUploadSettings(context.Background(), contract.MutillidaeUploadSettings{Target: srv.URL + "/mutillidae/", Cookie: "PHPSESSID=localtest; security=high", Timeout: 5 * time.Second, Authorized: true, Active: true})
	ctx = contract.WithMutillidaeUploadSink(ctx, func(d contract.MutillidaeUploadDiagnostic) { diagnostic = d })
	v, err := MutillidaeUploadBounded(contract.Step{Value: "validated"}, nil, nil, ctx)
	if err != nil || v != true || diagnostic.Requests != 3 || diagnostic.Positive != "accepted_observed" || diagnostic.Negative != "rejected_observed" || posts != 2 {
		t.Fatalf("v=%v err=%v diag=%+v posts=%d", v, err, diagnostic, posts)
	}
}
func TestMutillidaeUploadBoundedUnknownLevelDoesNotSubmit(t *testing.T) {
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			posts++
		}
		fmt.Fprint(w, `<p>Security Level: 0</p><form method="POST" enctype="multipart/form-data"><input type="file" name="filename"><input type="submit" name="upload-file-php-submit-button"></form>`)
	}))
	defer srv.Close()
	var d contract.MutillidaeUploadDiagnostic
	ctx := contract.WithMutillidaeUploadSettings(context.Background(), contract.MutillidaeUploadSettings{Target: srv.URL + "/mutillidae/", Cookie: "PHPSESSID=x", Authorized: true, Active: true, Timeout: time.Second})
	ctx = contract.WithMutillidaeUploadSink(ctx, func(v contract.MutillidaeUploadDiagnostic) { d = v })
	v, err := MutillidaeUploadBounded(contract.Step{Value: "validated"}, nil, nil, ctx)
	if err != nil || v != nil || d.Requests != 1 || posts != 0 {
		t.Fatalf("v=%v err=%v diag=%+v posts=%d", v, err, d, posts)
	}
}

// Test the exact form action emitted by Mutillidae 2.12.8 on Windows XAMPP.
func TestMutApprovedFormDotRelativeAction(t *testing.T) {
	form := []byte(`<form enctype="multipart/form-data" action="./index.php?page=upload-file.php" method="POST" onsubmit="return true;"><input type="file" id="idFilename" name="filename" style="display: none;"><input type="submit" name="upload-file-php-submit-button" value="Upload"></form>`)
	fields, ok := mutApprovedForm(form)
	if !ok || len(fields) != 2 {
		t.Fatalf("real deployed action rejected: ok=%v fields=%+v", ok, fields)
	}
	for _, action := range []string{"http://untrusted.invalid/upload", "../index.php?page=upload-file.php", "./index.php?page=another.php"} {
		malicious := strings.ReplaceAll(string(form), `./index.php?page=upload-file.php`, action)
		if _, ok := mutApprovedForm([]byte(malicious)); ok {
			t.Errorf("unexpectedly accepted action %q", action)
		}
	}
}
