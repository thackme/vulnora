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

func TestPNGControlIsValidAndUnique(t *testing.T) {
	a, err := inertPNG("VULNORA_R3_AABBCCDD")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(a))
	if err != nil || cfg.Width != 1 || cfg.Height != 1 {
		t.Fatalf("invalid PNG %v %+v", err, cfg)
	}
	if !bytes.Contains(a, []byte("VULNORA_R3_AABBCCDD")) {
		t.Fatal("missing nonce marker")
	}
	if _, err := png.Decode(bytes.NewReader(a)); err != nil {
		t.Fatal(err)
	}
}

func TestRealAppPNGTwoAuthenticatedRuns(t *testing.T) {
	seen := map[string]bool{}
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.RequestURI() != "/myapp/index.php?page=upload-file.php" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Cookie") != "PHPSESSID=authorized-test" {
			w.WriteHeader(401)
			return
		}
		if err := r.ParseMultipartForm(4096); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		if r.FormValue("submit") != "Upload" {
			t.Error("missing approved submit control")
			w.WriteHeader(400)
			return
		}
		f, h, err := r.FormFile("filename")
		if err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		defer f.Close()
		payload, _ := io.ReadAll(f)
		partType := r.MultipartForm.File["filename"][0].Header.Get("Content-Type")
		if !strings.HasSuffix(h.Filename, ".png") || partType != "image/png" {
			t.Errorf("bad filename or content type %q %q", h.Filename, partType)
			w.WriteHeader(415)
			return
		}
		if _, err = png.Decode(bytes.NewReader(payload)); err != nil {
			t.Error(err)
			w.WriteHeader(415)
			return
		}
		if seen[h.Filename] {
			t.Error("filename collision")
			w.WriteHeader(409)
			return
		}
		seen[h.Filename] = true
		posts++
		fmt.Fprintf(w, "File moved to /temporary/%s", h.Filename)
	}))
	defer srv.Close()
	a := Approval{Mode: Mode, AllowWriteTest: true, ActionURL: srv.URL + "/myapp/index.php?page=upload-file.php", Parameter: "filename", UploadProfile: "inert_png", AcceptMarker: "File moved to", RequireFilenameEcho: true, Fields: map[string]string{"submit": "Upload"}}
	if err := a.Validate(srv.URL + "/myapp/index.php?page=upload-file.php"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		r := Execute(context.Background(), srv.Client(), a, "PHPSESSID=authorized-test", nil)
		if r.Outcome != "upload_acceptance_observed" || !r.UploadAcceptance || r.RetrievalObserved || r.Requests != 1 {
			t.Fatalf("run %d unexpected %+v", i, r)
		}
	}
	if posts != 2 || len(seen) != 2 {
		t.Fatalf("posts=%d files=%d", posts, len(seen))
	}
}

func TestPNGResponseMarkerWithoutFilenameIsNotAcceptance(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "File moved to temporary directory") }))
	defer srv.Close()
	a := Approval{Mode: Mode, AllowWriteTest: true, ActionURL: srv.URL + "/upload", Parameter: "filename", UploadProfile: "inert_png", RequireFilenameEcho: true, AcceptMarker: "File moved to"}
	r := Execute(context.Background(), srv.Client(), a, "", nil)
	if r.UploadAcceptance || r.Outcome != "upload_response_observed" {
		t.Fatalf("false acceptance %+v", r)
	}
}

func TestRejectUnapprovedUploadProfile(t *testing.T) {
	a := Approval{Mode: Mode, AllowWriteTest: true, ActionURL: "https://example.org/upload", Parameter: "file", UploadProfile: "executable_php"}
	if err := a.Validate("https://example.org/"); err == nil {
		t.Fatal("unsafe upload profile accepted")
	}
	a.UploadProfile = "inert_png"
	a.RequireFilenameEcho = true
	a.AcceptMarker = ""
	if err := a.Validate("https://example.org/"); err == nil {
		t.Fatal("filename echo without acceptance marker permitted")
	}
}

func TestRealApplicationHTMLResponseLargerThanFourK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(8192); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		part := r.MultipartForm.File["filename"]
		if len(part) != 1 {
			t.Error("missing file")
			w.WriteHeader(400)
			return
		}
		fmt.Fprint(w, strings.Repeat("<span>menu item</span>", 3000))
		fmt.Fprintf(w, "File moved to /temporary/%s", part[0].Filename)
	}))
	defer srv.Close()
	a := Approval{Mode: Mode, AllowWriteTest: true, ActionURL: srv.URL + "/upload", Parameter: "filename", UploadProfile: "inert_png", RequireFilenameEcho: true, AcceptMarker: "File moved to"}
	r := Execute(context.Background(), srv.Client(), a, "", nil)
	if r.Outcome != "upload_acceptance_observed" || !r.UploadAcceptance || r.Requests != 1 {
		t.Fatalf("HTML response unexpectedly failed %+v", r)
	}
}
