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

func TestMutillidaeTemporaryDirectoryPolicy(t *testing.T) {
	valid := []string{`C:\xampp\tmp`, `C:\Windows\TEMP`, `C:\Users\LabUser\AppData\Local\Temp`, `/tmp`, `/var/tmp`}
	for _, dir := range valid {
		if !mutApprovedTempDirectory(dir) {
			t.Errorf("rejected known temporary directory shape: %q", dir)
		}
	}
	invalid := []string{"", `C:\xampp\htdocs\mutillidae\uploads`, `C:\xampp\tmp\..\htdocs`, `C:tmp`, `\\server\share\tmp`, `/var/www/html`, `/tmp/../var/www`, `C:\Windows\Temp\subdir`, `C:\Users\..\AppData\Local\Temp`, "C:\\xampp\\tmp\r\nInjected"}
	for _, dir := range invalid {
		if mutApprovedTempDirectory(dir) {
			t.Errorf("accepted unsupported or dangerous directory: %q", dir)
		}
	}
}

func TestMutillidaeLevelZeroForwardsOnlyApprovedTempDirectory(t *testing.T) {
	countPOST := 0
	const directory = `C:\xampp\tmp`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != mutUploadPage {
			t.Errorf("wrong request target: %q", r.URL.RequestURI())
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodGet:
			fmt.Fprint(w, `<p>Security Level: 0</p><form method="POST" enctype="multipart/form-data" action="./index.php?page=upload-file.php"><input type="hidden" name="UPLOAD_DIRECTORY" value="C:\xampp\tmp"><input type="hidden" name="MAX_FILE_SIZE" value="2000000"><input type="file" name="filename"><input type="submit" name="upload-file-php-submit-button" value="Upload File"></form>`)
		case http.MethodPost:
			countPOST++
			if err := r.ParseMultipartForm(4096); err != nil {
				t.Errorf("failed to decode multipart: %v", err)
				return
			}
			if actual := r.FormValue("UPLOAD_DIRECTORY"); actual != directory {
				t.Errorf("missing approved directory: %q", actual)
				return
			}
			if actual := r.FormValue("MAX_FILE_SIZE"); actual != "2000000" {
				t.Errorf("missing MAX_FILE_SIZE: %q", actual)
				return
			}
			if r.FormValue("upload-file-php-submit-button") != "Upload File" {
				t.Error("missing submit control")
				return
			}
			f, header, err := r.FormFile("filename")
			if err != nil {
				t.Errorf("missing file part: %v", err)
				return
			}
			defer f.Close()
			if !strings.HasPrefix(header.Filename, "vulnora-") || !(strings.HasSuffix(header.Filename, ".png") || strings.HasSuffix(header.Filename, ".invalidext")) {
				t.Errorf("unexpected inert filename %q", header.Filename)
				return
			}
			fmt.Fprintf(w, "File moved to %s\\%s", directory, header.Filename)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()
	var diag contract.MutillidaeUploadDiagnostic
	ctx := contract.WithMutillidaeUploadSettings(context.Background(), contract.MutillidaeUploadSettings{
		Target: srv.URL + "/mutillidae/", Cookie: "PHPSESSID=isolated-test", Timeout: 5 * time.Second,
		Authorized: true, Active: true,
	})
	ctx = contract.WithMutillidaeUploadSink(ctx, func(got contract.MutillidaeUploadDiagnostic) { diag = got })
	result, err := MutillidaeUploadBounded(contract.Step{Value: "validated"}, nil, nil, ctx)
	if err != nil || result != true || diag.Requests != 3 || countPOST != 2 || diag.Positive != "accepted_observed" || diag.Negative != "accepted_observed" || diag.SecurityLevel != "0" {
		t.Fatalf("unexpected level-0 policy result: value=%v err=%v diagnostic=%+v post=%d", result, err, diag, countPOST)
	}
}

func TestMutillidaeLevelZeroRejectsUnsafeTempDirectoryWithoutUploads(t *testing.T) {
	for _, dest := range []string{`C:\xampp\htdocs\mutillidae\uploads`, `C:\xampp\tmp\..\htdocs`, `/var/www/html`, ""} {
		t.Run(dest, func(t *testing.T) {
			posts := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					posts++
					t.Error("must not send upload to unapproved directory")
					return
				}
				fmt.Fprintf(w, `<p>Security Level: 0</p><form method="POST" enctype="multipart/form-data"><input type="hidden" name="UPLOAD_DIRECTORY" value="%s"><input type="file" name="filename"><input type="submit" name="upload-file-php-submit-button"></form>`, dest)
			}))
			defer srv.Close()
			var diag contract.MutillidaeUploadDiagnostic
			ctx := contract.WithMutillidaeUploadSettings(context.Background(), contract.MutillidaeUploadSettings{
				Target: srv.URL + "/mutillidae/", Cookie: "PHPSESSID=isolated-test", Timeout: time.Second,
				Authorized: true, Active: true,
			})
			ctx = contract.WithMutillidaeUploadSink(ctx, func(got contract.MutillidaeUploadDiagnostic) { diag = got })
			result, err := MutillidaeUploadBounded(contract.Step{Value: "validated"}, nil, nil, ctx)
			if err != nil || result != nil || diag.Requests != 1 || posts != 0 || !strings.Contains(diag.Reason, "no files sent") {
				t.Fatalf("unsafe directory not rejected: result=%v err=%v diag=%+v posts=%d", result, err, diag, posts)
			}
		})
	}
}
