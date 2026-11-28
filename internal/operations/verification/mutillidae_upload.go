package verification

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

const mutUploadPage = "/mutillidae/index.php?page=upload-file.php"

var mutSecurity = regexp.MustCompile(`(?i)security\s+level\s*:\s*([0-5])\b`)
var mutTags = regexp.MustCompile(`(?s)<[^>]*>`)
var mutForm = regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form\s*>`)
var mutTag = regexp.MustCompile(`(?is)<(?:form|input|button)\b[^>]*>`)
var mutAttrs = regexp.MustCompile(`(?i)([a-zA-Z][\w-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)

func mutAttr(tag string) map[string]string {
	m := map[string]string{}
	for _, v := range mutAttrs.FindAllStringSubmatch(tag, -1) {
		val := v[2]
		if val == "" {
			val = v[3]
		}
		if val == "" {
			val = v[4]
		}
		m[strings.ToLower(v[1])] = html.UnescapeString(val)
	}
	return m
}

type mutField struct{ name, typ, value string }

func mutApprovedForm(body []byte) ([]mutField, bool) {
	for _, f := range mutForm.FindAllString(string(body), -1) {
		tags := mutTag.FindAllString(f, -1)
		if len(tags) == 0 {
			continue
		}
		attrs := mutAttr(tags[0])
		if strings.ToUpper(attrs["method"]) != "POST" || !strings.Contains(strings.ToLower(attrs["enctype"]), "multipart/form-data") {
			continue
		}
		// Only the exact, known Mutillidae action may receive an upload.
		action := attrs["action"]
		if action != "" && action != mutUploadPage && action != "index.php?page=upload-file.php" && action != "./index.php?page=upload-file.php" && action != "?page=upload-file.php" {
			continue
		}
		fields := []mutField{}
		file, submit := false, false
		for _, tag := range tags[1:] {
			a := mutAttr(tag)
			field := mutField{a["name"], strings.ToLower(a["type"]), a["value"]}
			if field.name == "" {
				continue
			}
			fields = append(fields, field)
			if field.typ == "file" && field.name == "filename" {
				file = true
			}
			if field.typ == "submit" && field.name == "upload-file-php-submit-button" {
				submit = true
			}
		}
		if file && submit {
			return fields, true
		}
	}
	return nil, false
}

var mutRejectedFile = regexp.MustCompile(`(?i)file\s+extension\s+\S{1,100}\s+not\s+allowed|file\s+type\s+.{1,140}?\s+not\s+allowed`)

// Strip formatting before matching server messages: a <b> wrapper around the
// filename or file extension must not hide the response classification.
// No response content or filename is exported to a report.
func mutUploadNormalized(body []byte) string {
	plain := html.UnescapeString(mutTags.ReplaceAllString(string(body), " "))
	return strings.ToLower(strings.Join(strings.Fields(plain), " "))
}

// Only the fixed control's unique filename AND server move marker establish
// acceptance. HTTP 200 by itself (often a redisplayed form) proves nothing.
// mutApprovedTempDirectory accepts only conventional PHP temporary folders.
// Explicitly reject traversal, UNC paths, webroots and drive-relative paths;
// never infer a destination from the uploaded filename or response body.
var mutWindowsTempDirectory = regexp.MustCompile(`(?i)^[a-z]:/(?:xampp/tmp|windows/temp|windows/tmp|temp|tmp|users/[^/]+/appdata/local/temp)$`)

func mutApprovedTempDirectory(value string) bool {
	if len(value) == 0 || len(value) > 260 || strings.TrimSpace(value) != value {
		return false
	}
	if strings.ContainsAny(value, "\r\n\x00") {
		return false
	}
	clean := strings.ReplaceAll(value, "\\", "/")
	clean = strings.TrimSuffix(clean, "/")
	if strings.Contains(clean, "//") {
		return false
	}
	for _, segment := range strings.Split(clean, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return clean == "/tmp" || clean == "/var/tmp" || mutWindowsTempDirectory.MatchString(clean)
}

func mutClassify(code int, body []byte, name string) string {
	if code != 200 {
		return "unknown"
	}
	s := mutUploadNormalized(body)
	if strings.Contains(s, "file moved to") && strings.Contains(s, strings.ToLower(name)) {
		return "accepted_observed"
	}
	if mutRejectedFile.MatchString(s) {
		return "rejected_observed"
	}
	return "unknown"
}

// Safe, bounded observations for differentiating an upload failure from a
// parser mismatch. Never include response bodies, paths, cookies or filenames.
func mutUploadSignalSummary(code int, body []byte, name string) string {
	s := mutUploadNormalized(body)
	return fmt.Sprintf("http=%d move=%t filename=%t reject=%t form=%t",
		code, strings.Contains(s, "file moved to"),
		strings.Contains(s, strings.ToLower(name)),
		mutRejectedFile.MatchString(s),
		strings.Contains(strings.ToLower(string(body)), "<form"))
}

// MutillidaeUploadBounded is deliberately restricted to an authorized private
// Mutillidae lab at a validated security level. Two tiny inert controls are
// submitted; no cleanup or code execution is attempted. Test files may remain
// in the application's temp directory and require lab-owner cleanup.
func MutillidaeUploadBounded(step contract.Step, _ map[string]any, _ contract.Fetch, ctx context.Context) (any, error) {
	if step.Value != "validated" || step.Input != "" || step.Path != "" || step.Body != "" || step.Parameter != "" || step.Method != "" {
		return nil, errors.New("invalid bounded Mutillidae upload workflow definition")
	}
	settings, ok := contract.MutillidaeUploadSettingsFrom(ctx)
	if !ok || !settings.Authorized || !settings.Active || settings.Cookie == "" {
		return nil, errors.New("approved authenticated Mutillidae upload context required")
	}
	d := contract.MutillidaeUploadDiagnostic{Reason: "upload control prerequisites not satisfied"}
	defer func() { contract.PublishMutillidaeUploadDiagnostic(ctx, d) }()
	u, err := url.Parse(settings.Target)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Path != "/mutillidae/" {
		return nil, errors.New("exact Mutillidae lab root required")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.To4() == nil || (!ip.IsPrivate() && !ip.IsLoopback()) {
		return nil, errors.New("private IPv4 Mutillidae target required")
	}
	if strings.ContainsAny(settings.Cookie, "\r\n") {
		return nil, errors.New("invalid cookie")
	}
	timeout := settings.Timeout
	if timeout < time.Second || timeout > 60*time.Second {
		timeout = 15 * time.Second
	}
	client := &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	target := u.Scheme + "://" + u.Host + mutUploadPage
	request := func(method, contentType string, body io.Reader) (int, []byte, error) {
		if d.Requests >= 3 {
			return 0, nil, errors.New("three-request R3 cap reached")
		}
		req, e := http.NewRequestWithContext(ctx, method, target, body)
		if e != nil {
			return 0, nil, e
		}
		req.Header.Set("Cookie", settings.Cookie)
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		d.Requests++
		res, e := client.Do(req)
		if e != nil {
			return 0, nil, e
		}
		defer res.Body.Close()
		raw, e := io.ReadAll(io.LimitReader(res.Body, 1024*1024+1))
		if e != nil || len(raw) > 1024*1024 {
			return 0, nil, errors.New("R3 response exceeded limit")
		}
		return res.StatusCode, raw, nil
	}
	code, page, err := request("GET", "", nil)
	if err != nil {
		return nil, errors.New("R3 upload preflight unavailable")
	}
	if code != 200 {
		d.Reason = "authenticated upload form inaccessible"
		return nil, nil
	}
	clean := html.UnescapeString(mutTags.ReplaceAllString(string(page), " "))
	clean = strings.Join(strings.Fields(clean), " ")
	level := mutSecurity.FindStringSubmatch(clean)
	if len(level) != 2 || (level[1] != "0" && level[1] != "5" && level[1] != "2") {
		d.Reason = "validated server-reported security level 0, 2 or 5 not established; no files sent"
		return nil, nil
	}
	d.SecurityLevel = level[1]
	fields, ok := mutApprovedForm(page)
	if !ok {
		d.Reason = "known multipart upload form and submit control not verified; no files sent"
		return nil, nil
	}
	// At security level 0, Mutillidae reads the client-supplied
	// UPLOAD_DIRECTORY field. Omitting it makes the handler attempt an
	// invalid destination. Only copy an already discovered, approved
	// server-rendered temporary directory; never choose a webroot or
	// permit arbitrary upload destinations.
	if d.SecurityLevel == "0" {
		approvedDirectory := false
		for _, field := range fields {
			if field.name == "UPLOAD_DIRECTORY" && field.typ == "hidden" && mutApprovedTempDirectory(field.value) {
				approvedDirectory = true
				break
			}
		}
		if !approvedDirectory {
			d.Reason = "level-0 server-rendered temporary upload destination absent or unapproved; no files sent"
			return nil, nil
		}
	}
	png, e := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGNgYGAAAAAEAAH2FzhVAAAAAElFTkSuQmCC")
	if e != nil {
		return nil, e
	}
	var salt [8]byte
	if _, e = rand.Read(salt[:]); e != nil {
		return nil, errors.New("failed to generate unique inert filenames")
	}
	stamp := hex.EncodeToString(salt[:])
	tests := []struct{ name, ext string }{{"positive", "png"}, {"negative", "invalidext"}}
	for _, test := range tests {
		filename := fmt.Sprintf("vulnora-%s.%s", stamp, test.ext)
		var b bytes.Buffer
		w := multipart.NewWriter(&b)
		for _, field := range fields {
			if field.name == "UPLOAD_DIRECTORY" {
				// Only level 0 uses this field. The value was validated
				// against fixed temporary-directory shapes above.
				if d.SecurityLevel != "0" || field.typ != "hidden" {
					continue
				}
			}
			if field.typ == "hidden" || field.typ == "submit" {
				if e = w.WriteField(field.name, field.value); e != nil {
					return nil, errors.New("upload control encoding failed")
				}
			}
		}
		h := make(textproto.MIMEHeader)
		h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="filename"; filename="%s"`, filename))
		h.Set("Content-Type", "image/png")
		part, e := w.CreatePart(h)
		if e != nil {
			return nil, errors.New("multipart file part failed")
		}
		if _, e = part.Write(png); e != nil {
			return nil, errors.New("multipart file write failed")
		}
		if e = w.Close(); e != nil {
			return nil, e
		}
		code, body, e := request("POST", w.FormDataContentType(), &b)
		if e != nil {
			d.Reason = "bounded multipart request failed"
			return nil, errors.New("bounded multipart request failed")
		}
		result := mutClassify(code, body, filename)
		signals := mutUploadSignalSummary(code, body, filename)
		if test.name == "positive" {
			d.Positive = result
			d.PositiveSignals = signals
		} else {
			d.Negative = result
			d.NegativeSignals = signals
		}
	}
	d.Reason = "validated level and inert upload controls evaluated; no arbitrary execution demonstrated; remove inert test artifacts from lab storage"
	// The level-0 insecure setting can accept an unexpected filename extension.
	// This is reported only as upload-policy behavior, never PHP execution.
	return d.Positive == "accepted_observed" && (d.Negative == "rejected_observed" || (d.SecurityLevel == "0" && d.Negative == "accepted_observed")), nil
}
