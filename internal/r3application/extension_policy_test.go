package r3application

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
)

func TestR3ApprovedExtensionPolicyTwoScans(t *testing.T) {
	names := map[string]bool{}
	uploads := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.RequestURI() != "/mutillidae/index.php?page=upload-file.php" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Cookie") != "PHPSESSID=approved" {
			w.WriteHeader(401)
			return
		}
		if err := r.ParseMultipartForm(4096); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		if r.FormValue("submit") != "Upload" {
			t.Error("missing submit")
			w.WriteHeader(400)
			return
		}
		file, h, err := r.FormFile("filename")
		if err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		defer file.Close()
		data, _ := io.ReadAll(file)
		if _, err := png.Decode(bytes.NewReader(data)); err != nil {
			t.Errorf("non-image payload %q: %v", h.Filename, err)
			w.WriteHeader(415)
			return
		}
		if bytes.Contains(data, []byte("<?php")) || bytes.Contains(data, []byte("<script")) {
			t.Error("unexpected executable content")
		}
		if names[h.Filename] {
			t.Error("reused filename")
		}
		names[h.Filename] = true
		uploads++
		switch {
		case strings.HasSuffix(h.Filename, ".invalidext"):
			fmt.Fprint(w, "File extension not allowed")
		default:
			fmt.Fprintf(w, "File moved to /uploads/%s", h.Filename)
		}
	}))
	defer srv.Close()
	a := Approval{Mode: Mode, AllowWriteTest: true, ActionURL: srv.URL + "/mutillidae/index.php?page=upload-file.php", Parameter: "filename", UploadProfile: "inert_png", AcceptMarker: "File moved to", RequireFilenameEcho: true, Fields: map[string]string{"submit": "Upload"}, ExtensionControls: []ExtensionControl{
		{Extension: "txt", Profile: "inert_png", Expected: "observe", RejectMarker: "not allowed"},
		{Extension: "pdf", Profile: "inert_png", Expected: "observe", RejectMarker: "not allowed"},
		{Extension: "invalidext", Profile: "inert_png", Expected: "reject", RejectMarker: "not allowed"},
		{Extension: "php", Profile: "inert_png", Expected: "reject", RejectMarker: "not allowed"},
	}}
	if err := a.Validate(srv.URL + "/mutillidae/"); err != nil {
		t.Fatal(err)
	}
	if a.PlannedRequests() != 5 {
		t.Fatalf("budget=%d", a.PlannedRequests())
	}
	for i := 0; i < 2; i++ {
		count := 0
		got := Execute(context.Background(), srv.Client(), a, "PHPSESSID=approved", func(string) { count++ })
		if got.Requests != 5 || count != 5 || got.Outcome != "upload_acceptance_observed" || len(got.ExtensionResults) != 4 {
			t.Fatalf("run %d: %+v", i, got)
		}
		want := []string{"no_policy_conclusion", "no_policy_conclusion", "expected_rejection_observed", "unexpected_acceptance_review"}
		for j, r := range got.ExtensionResults {
			if r.Comparison != want[j] {
				t.Errorf("scan %d control %d: %+v", i, j, r)
			}
		}
	}
	if uploads != 10 || len(names) != 10 {
		t.Fatalf("uploads=%d unique=%d", uploads, len(names))
	}
}

func TestR3ExtensionPolicyRequiresExplicitApproval(t *testing.T) {
	a := Approval{Mode: Mode, AllowWriteTest: true, ActionURL: "https://example.org/app/upload", Parameter: "file", AcceptMarker: "Stored", RequireFilenameEcho: true, ExtensionControls: []ExtensionControl{{Extension: "php", Profile: "inert_png", Expected: "reject"}}}
	if err := a.Validate("https://example.org/app/"); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		change func(*Approval)
	}{
		{"missing-write-consent", func(b *Approval) { b.AllowWriteTest = false }},
		{"no-echo", func(b *Approval) { b.RequireFilenameEcho = false }},
		{"no-marker", func(b *Approval) { b.AcceptMarker = "" }},
		{"invalid-extension", func(b *Approval) { b.ExtensionControls[0].Extension = "../../php" }},
		{"unapproved-script-profile", func(b *Approval) { b.ExtensionControls[0].Profile = "php_script" }},
		{"unsupported-expectation", func(b *Approval) { b.ExtensionControls[0].Expected = "vulnerable" }},
		{"duplicate-extension", func(b *Approval) { b.ExtensionControls = append(b.ExtensionControls, b.ExtensionControls[0]) }},
		{"too-many-controls", func(b *Approval) {
			for len(b.ExtensionControls) < 5 {
				b.ExtensionControls = append(b.ExtensionControls, ExtensionControl{Extension: "txt", Profile: "inert_text", Expected: "observe"})
			}
		}},
		{"legacy-duplicate-php", func(b *Approval) { b.PHPExtensionControl = true }},
		{"reject-same-as-accept", func(b *Approval) { b.ExtensionControls[0].RejectMarker = "Stored" }},
		{"off-target", func(b *Approval) { b.ActionURL = "https://evil.example/app/upload" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := a
			b.ExtensionControls = append([]ExtensionControl(nil), a.ExtensionControls...)
			tc.change(&b)
			if err := b.Validate("https://example.org/app/"); err == nil {
				t.Fatal("invalid approval accepted")
			}
		})
	}
}

func TestR3ExtensionResponseCannotProveAcceptanceWithoutEcho(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "Stored at /uploads/older-file.php") }))
	defer srv.Close()
	a := Approval{Mode: Mode, AllowWriteTest: true, ActionURL: srv.URL + "/upload", Parameter: "file", AcceptMarker: "Stored", RequireFilenameEcho: true, ExtensionControls: []ExtensionControl{{Extension: "php", Profile: "inert_text", Expected: "reject", RejectMarker: "not allowed"}}}
	if err := a.Validate(srv.URL + "/"); err != nil {
		t.Fatal(err)
	}
	got := Execute(context.Background(), srv.Client(), a, "", nil)
	if len(got.ExtensionResults) != 1 || got.ExtensionResults[0].Outcome != "extension_response_inconclusive" || got.ExtensionResults[0].Comparison == "unexpected_acceptance_review" {
		t.Fatalf("false positive: %+v", got.ExtensionResults)
	}
}

func TestR3ExtensionPolicyRejectsConflictingSignalsAndLoginFailures(t *testing.T) {
	for _, tc := range []struct {
		response string
		status   int
		name     string
	}{
		{"File moved to /uploads/{filename}; file extension not allowed", 200, "contradictory response"},
		{"File extension not allowed", 401, "unauthenticated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := r.ParseMultipartForm(4096); err != nil {
					t.Error(err)
					return
				}
				f := r.MultipartForm.File["file"]
				if len(f) != 1 {
					t.Error("missing file")
					return
				}
				if strings.HasSuffix(f[0].Filename, ".png") {
					fmt.Fprintf(w, "File moved to /uploads/%s", f[0].Filename)
					return
				}
				w.WriteHeader(tc.status)
				fmt.Fprint(w, strings.ReplaceAll(tc.response, "{filename}", f[0].Filename))
			}))
			defer srv.Close()
			a := Approval{Mode: Mode, AllowWriteTest: true, ActionURL: srv.URL + "/upload", Parameter: "file", UploadProfile: "inert_png", AcceptMarker: "File moved to", RequireFilenameEcho: true, ExtensionControls: []ExtensionControl{{Extension: "php", Profile: "inert_png", Expected: "reject", RejectMarker: "not allowed"}}}
			if err := a.Validate(srv.URL + "/"); err != nil {
				t.Fatal(err)
			}
			got := Execute(context.Background(), srv.Client(), a, "", nil)
			if len(got.ExtensionResults) != 1 || got.ExtensionResults[0].Outcome != "extension_response_inconclusive" {
				t.Fatalf("unexpected %+v", got)
			}
		})
	}
}
