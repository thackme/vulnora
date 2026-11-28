package r3application

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestR3ResponseAttributionIgnoresStaticHelpText(t *testing.T) {
	baseline := `<div class="notice">File moved to <b>/uploads/baseline.png</b></div><aside>Some file types are not allowed.</aside>`
	filename := "vulnora-r3-fresh.php.png"
	cases := []struct {
		name, response     string
		accepted, rejected bool
	}{
		{"accepted despite static rejection wording", `<div>File moved to <b>/uploads/` + filename + `</b></div><aside>Some file types are not allowed.</aside>`, true, false},
		{"dynamic rejection in addition to help", `<div>File extension .php not allowed</div><aside>Some file types are not allowed.</aside>`, false, true},
		{"truly conflicting dynamic decisions", `<div>File moved to /uploads/` + filename + `</div><p>File type not allowed</p><aside>Some file types are not allowed.</aside>`, true, true},
		{"unrelated far-away filename echo", `<div>File moved to</div><p>` + strings.Repeat("word ", 100) + `</p><input name="file" value="` + filename + `">`, false, false},
		{"acceptance in hidden script not evidence", `<script>document.write("File moved to /uploads/` + filename + `")</script><div>Upload request received</div>`, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			accepted, rejected := classifyUploadResponse(tc.response, baseline, "File moved to", filename, "not allowed", true)
			if accepted != tc.accepted || rejected != tc.rejected {
				t.Fatalf("got accepted=%v rejected=%v, want accepted=%v rejected=%v", accepted, rejected, tc.accepted, tc.rejected)
			}
		})
	}
}

func TestR3BypassAttributionWithRealHTTPAndExactRetrieval(t *testing.T) {
	requests := 0
	fileContent := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/app/received/") {
			filename := strings.TrimPrefix(r.URL.Path, "/app/received/")
			if data, ok := fileContent[filename]; ok {
				_, _ = w.Write(data)
				return
			}
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/app/upload.php" {
			http.NotFound(w, r)
			return
		}
		if err := r.ParseMultipartForm(16384); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		f, h, err := r.FormFile("file")
		if err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		defer f.Close()
		data, _ := io.ReadAll(f)
		// "not allowed" is static site help on all positive responses.
		fmt.Fprint(w, `<aside>Extensions that are not allowed will be rejected.</aside>`)
		switch {
		case strings.HasSuffix(h.Filename, ".php.png"):
			fileContent[h.Filename] = data
			fmt.Fprintf(w, `<div>File moved to <b>/app/received/%s</b></div>`, h.Filename)
		case strings.HasSuffix(h.Filename, ".png"):
			// Signature mismatch must be independently rejected.
			if !bytes.HasPrefix(data, []byte{137, 80, 78, 71}) {
				fmt.Fprint(w, `<p>File type not allowed</p>`)
				return
			}
			fileContent[h.Filename] = data
			fmt.Fprintf(w, `<div>File moved to <b>/app/received/%s</b></div>`, h.Filename)
		default:
			fmt.Fprint(w, `<div>File extension not allowed</div>`)
		}
	}))
	defer srv.Close()
	approval := Approval{
		Mode: Mode, AllowWriteTest: true, ActionURL: srv.URL + "/app/upload.php", Parameter: "file", UploadProfile: "inert_png",
		AcceptMarker: "File moved to", RequireFilenameEcho: true, RetrievalURLTemplate: srv.URL + "/app/received/{filename}",
		BypassControls: []BypassControl{
			{Technique: "double_extension", Expected: "observe", RejectMarker: "not allowed"},
			{Technique: "signature_mismatch", Expected: "observe", RejectMarker: "not allowed"},
		},
	}
	if err := approval.Validate(srv.URL + "/app/"); err != nil {
		t.Fatal(err)
	}
	if approval.PlannedRequests() != 6 {
		t.Fatalf("wrong worst case budget %d", approval.PlannedRequests())
	}
	got := Execute(context.Background(), srv.Client(), approval, "", nil)
	if !got.UploadAcceptance || !got.RetrievalObserved || len(got.ExtensionResults) != 2 {
		t.Fatalf("unexpected baseline or results: %+v", got)
	}
	if requests != got.Requests || got.Requests > approval.PlannedRequests() {
		t.Fatalf("request accounting: server=%d report=%d max=%d", requests, got.Requests, approval.PlannedRequests())
	}
	if double := got.ExtensionResults[0]; double.Outcome != "bypass_acceptance_observed" || !double.RetrievalVerified || double.Comparison != "no_policy_conclusion" || double.GeneratedFilename == "" {
		t.Errorf("double extension %+v", double)
	}
	if mismatch := got.ExtensionResults[1]; mismatch.Outcome != "bypass_rejection_observed" || mismatch.RetrievalVerified || mismatch.Comparison != "no_policy_conclusion" {
		t.Errorf("signature mismatch %+v", mismatch)
	}
}

func TestR3ConflictingMarkersDoNotBecomePotentialFindings(t *testing.T) {
	accepted, rejected := classifyUploadResponse(`<p>File moved to /up/fresh.php</p><p>File extension not allowed</p>`, `<p>File moved to /up/base.png</p>`, `File moved to`, `fresh.php`, `not allowed`, true)
	if !accepted || !rejected {
		t.Fatalf("must preserve true ambiguity, accepted=%v rejected=%v", accepted, rejected)
	}
}
