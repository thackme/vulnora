package r3application

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestApprovalRestrictions(t *testing.T) {
	a := Approval{Mode: Mode, AllowWriteTest: true, ActionURL: "https://example.org/app/upload.php", Parameter: "document"}
	if err := a.Validate("https://example.org/app/"); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		modify func(*Approval)
	}{
		{"off-origin", func(a *Approval) { a.ActionURL = "https://other.test/app/upload.php" }},
		{"out-of-scope", func(a *Approval) { a.ActionURL = "https://example.org/admin/upload.php" }},
		{"write-not-approved", func(a *Approval) { a.AllowWriteTest = false }},
		{"wrong-mode", func(a *Approval) { a.Mode = "fixture" }},
		{"file-field-invalid", func(a *Approval) { a.Parameter = "../evil" }},
		{"retrieval-off-origin", func(a *Approval) { a.RetrievalURLTemplate = "https://other.test/{filename}" }},
		{"retrieval-missing-variable", func(a *Approval) { a.RetrievalURLTemplate = "https://example.org/app/fixed.txt" }},
		{"credentials", func(a *Approval) { a.ActionURL = "https://user:password@example.org/app/upload.php" }},
		{"query-fragment", func(a *Approval) { a.ActionURL = "https://example.org/app/upload.php#f" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := a
			tc.modify(&b)
			if err := b.Validate("https://example.org/app/"); err == nil {
				t.Fatal("unsafe approval accepted")
			}
		})
	}
	raw, _ := json.Marshal(a)
	parsed, err := Parse(raw)
	if err != nil || parsed.ActionURL != a.ActionURL {
		t.Fatalf("parse: %v %+v", err, parsed)
	}
	if _, err = Parse([]byte(`{"mode":"application","action_url":"https://example.org","unexpected":true}`)); err == nil {
		t.Fatal("unknown config accepted")
	}
}

func TestUniqueHarmlessUploadsAcrossRepeatedScans(t *testing.T) {
	stored := map[string]string{}
	fileNames := []string{}
	phpTextNames := []string{}
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.Path == "/app/upload.php" {
			if err := r.ParseMultipartForm(8192); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			files := r.MultipartForm.File["document"]
			if len(files) != 1 {
				t.Errorf("expected exact document field")
				w.WriteHeader(400)
				return
			}
			f, er := files[0].Open()
			if er != nil {
				t.Error(er)
				w.WriteHeader(400)
				return
			}
			data, _ := io.ReadAll(f)
			f.Close()
			name := files[0].Filename
			if strings.Contains(string(data), "<?php") {
				t.Error("real-app mode must never upload PHP code")
			}
			if _, exists := stored[name]; exists {
				t.Error("filename repeated")
			}
			stored[name] = string(data)
			if strings.HasSuffix(name, ".txt") {
				fileNames = append(fileNames, name)
			} else if strings.HasSuffix(name, ".php") {
				phpTextNames = append(phpTextNames, name)
			}
			fmt.Fprint(w, "UPLOAD_ACCEPTED")
			return
		}
		if r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/app/uploads/") {
			name := strings.TrimPrefix(r.URL.Path, "/app/uploads/")
			if data, ok := stored[name]; ok {
				fmt.Fprint(w, data)
				return
			}
			http.NotFound(w, r)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	a := Approval{Mode: Mode, AllowWriteTest: true, ActionURL: server.URL + "/app/upload.php", Parameter: "document", AcceptMarker: "UPLOAD_ACCEPTED", RetrievalURLTemplate: server.URL + "/app/uploads/{filename}", PHPExtensionControl: true, Fields: map[string]string{"description": "authorized-test"}}
	if err := a.Validate(server.URL + "/app/"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		r := Execute(context.Background(), server.Client(), a, "", func(method string) { requests++ })
		if r.Outcome != "upload_retrieval_observed" || !r.RetrievalObserved || !r.PHPExtensionAccepted || r.Requests != 3 {
			t.Fatalf("iteration=%d result=%+v", i, r)
		}
	}
	if requests != 6 || len(fileNames) != 2 || len(phpTextNames) != 2 || fileNames[0] == fileNames[1] {
		t.Fatalf("repeat results: %d %+v %+v", requests, fileNames, phpTextNames)
	}
	if len(stored) != 4 {
		t.Fatalf("unexpected uploaded files %d", len(stored))
	}
}

func TestUploadResponseAloneDoesNotProveStorage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "Upload processed") }))
	defer server.Close()
	a := Approval{Mode: Mode, AllowWriteTest: true, ActionURL: server.URL + "/upload", Parameter: "file"}
	if err := a.Validate(server.URL + "/"); err != nil {
		t.Fatal(err)
	}
	r := Execute(context.Background(), server.Client(), a, "", nil)
	if r.Outcome != "upload_response_observed" || r.RetrievalObserved || r.UploadAcceptance || r.Requests != 1 {
		t.Fatalf("unjustified acceptance: %+v", r)
	}
}

func TestRetrievalReflectedMarkerIsNotEnough(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			fmt.Fprint(w, "<html>unrelated response</html>")
		} else {
			fmt.Fprint(w, "UPLOAD_ACCEPTED")
		}
	}))
	defer server.Close()
	a := Approval{Mode: Mode, AllowWriteTest: true, ActionURL: server.URL + "/upload", Parameter: "file", AcceptMarker: "UPLOAD_ACCEPTED", RetrievalURLTemplate: server.URL + "/uploads/{filename}"}
	if err := a.Validate(server.URL + "/"); err != nil {
		t.Fatal(err)
	}
	r := Execute(context.Background(), server.Client(), a, "", nil)
	if r.RetrievalObserved || r.Outcome != "upload_acceptance_observed" {
		t.Fatalf("unjustified retrieval: %+v", r)
	}
}

func TestNoRedirectFollowed(t *testing.T) {
	offTarget := false
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { offTarget = true }))
	defer dst.Close()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, dst.URL, http.StatusFound) }))
	defer target.Close()
	a := Approval{Mode: Mode, AllowWriteTest: true, ActionURL: target.URL + "/upload", Parameter: "file"}
	r := Execute(context.Background(), target.Client(), a, "", nil)
	if offTarget || r.Outcome != "upload_rejected_or_unavailable" {
		t.Fatalf("redirect followed: %+v", r)
	}
}

func TestCannotUseForeignRetrievalTemplate(t *testing.T) {
	a := Approval{Mode: Mode, AllowWriteTest: true, ActionURL: "http://127.0.0.1:8080/upload.php", Parameter: "file", RetrievalURLTemplate: "http://localhost:8080/uploads/{filename}"}
	if err := a.Validate("http://127.0.0.1:8080/"); err == nil {
		t.Fatal("cross-host retrieval accepted")
	}
	u, _ := url.Parse(a.ActionURL)
	if u.Hostname() == "" {
		t.Fatal("unexpected empty host")
	}
}
