// Package r3application implements a bounded, application-independent HTTP
// multipart assessment. It cannot access or remove server-side files.
package r3application

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"regexp"
	"strings"
)

const Mode = "application"

const maxResponseBytes = 128 * 1024 // bounded HTML upload responses on real PHP applications

var namePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,79}$`)
var envPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,79}$`)

type Approval struct {
	Mode                 string             `json:"mode"`
	ActionURL            string             `json:"action_url"`
	Parameter            string             `json:"parameter"`
	AllowWriteTest       bool               `json:"allow_write_test"`
	ExtensionControls    []ExtensionControl `json:"extension_controls,omitempty"`
	BypassControls []BypassControl `json:"bypass_controls,omitempty"`
	UploadProfile        string             `json:"upload_profile,omitempty"`
	RequireFilenameEcho  bool               `json:"require_filename_echo,omitempty"`
	AcceptMarker         string             `json:"accept_marker,omitempty"`
	RetrievalURLTemplate string             `json:"retrieval_url_template,omitempty"`
	PHPExtensionControl  bool               `json:"php_extension_control,omitempty"`
	Fields               map[string]string  `json:"fields,omitempty"`
	FieldEnvs            map[string]string  `json:"field_envs,omitempty"`
}

type Result struct {
	Outcome              string
	Reason               string
	Requests             int
	UploadStatus         int
	RetrievalStatus      int
	ExtensionStatus      int
	UploadAcceptance     bool
	RetrievalObserved    bool
	PHPExtensionAccepted bool
	PHPExtensionRejected bool
	ExtensionResults     []ExtensionResult
}

func Parse(data []byte) (Approval, error) {
	var a Approval
	d := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})))
	d.DisallowUnknownFields()
	if err := d.Decode(&a); err != nil {
		return a, err
	}
	if d.Decode(new(any)) != io.EOF {
		return a, errors.New("approval must be one JSON object")
	}
	return a, nil
}

func sameOrigin(a, b *url.URL) bool {
	return a.Scheme == b.Scheme && strings.EqualFold(a.Hostname(), b.Hostname()) && a.Port() == b.Port()
}

func pathCovered(scope, candidate string) bool {
	if scope == "" || scope == "/" {
		return true
	}
	if strings.HasSuffix(scope, "/") {
		return strings.HasPrefix(candidate, scope)
	}
	return candidate == scope || strings.HasPrefix(candidate, scope+"/")
}

func parseEndpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Opaque != "" || u.User != nil || u.Fragment != "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, errors.New("invalid HTTP(S) endpoint")
	}
	return u, nil
}

// Validate confines all operations to the explicitly approved action and,
// optionally, a separately approved retrieval URL template in the target scope.
func (a Approval) Validate(target string) error {
	if a.Mode != Mode || !a.AllowWriteTest {
		return errors.New("R3 application mode and explicit write approval required")
	}
	if err := a.validateExtensionControls(); err != nil {
		return err
	}
	if err := a.validateBypassControls(); err != nil {return err}
	t, err := parseEndpoint(target)
	if err != nil {
		return err
	}
	u, err := parseEndpoint(a.ActionURL)
	if err != nil || !sameOrigin(t, u) || !pathCovered(t.EscapedPath(), u.EscapedPath()) {
		return errors.New("upload action outside exact target origin and path scope")
	}
	if !namePattern.MatchString(a.Parameter) {
		return errors.New("invalid file input name")
	}
	if a.UploadProfile != "" && a.UploadProfile != "inert_text" && a.UploadProfile != "inert_png" {
		return errors.New("unsupported harmless upload profile")
	}
	if a.RequireFilenameEcho && a.AcceptMarker == "" {
		return errors.New("filename-echo verification requires a separate response acceptance marker")
	}
	if len(a.AcceptMarker) > 128 || strings.ContainsAny(a.AcceptMarker, "\r\n") {
		return errors.New("invalid accepted response marker")
	}
	if len(a.Fields)+len(a.FieldEnvs) > 16 {
		return errors.New("too many approved form fields")
	}
	for name, value := range a.Fields {
		if !namePattern.MatchString(name) || name == a.Parameter || len(value) > 256 {
			return errors.New("invalid approved form field")
		}
	}
	for name, env := range a.FieldEnvs {
		if _, exists := a.Fields[name]; exists {
			return errors.New("duplicate approved form field")
		}
		if !namePattern.MatchString(name) || name == a.Parameter || !envPattern.MatchString(env) {
			return errors.New("invalid approved environment field")
		}
	}
	if a.RetrievalURLTemplate != "" {
		if strings.Count(a.RetrievalURLTemplate, "{filename}") != 1 {
			return errors.New("retrieval template needs exactly one {filename} placeholder")
		}
		// Replace placeholder only for validation; generated filenames contain
		// exclusively safe alphanumeric / hyphen / period characters.
		r, er := parseEndpoint(strings.Replace(a.RetrievalURLTemplate, "{filename}", "vulnora-example.txt", 1))
		if er != nil || !sameOrigin(t, r) || !pathCovered(t.EscapedPath(), r.EscapedPath()) || r.String() == u.String() {
			return errors.New("retrieval endpoint outside approved target scope")
		}
	}
	return nil
}

func (a Approval) PlannedRequests() int {
	n := 1
	if a.RetrievalURLTemplate != "" {
		n++
	}
	if a.PHPExtensionControl {
		n++
	}
	n += len(a.ExtensionControls) + len(a.BypassControls)
	if a.RetrievalURLTemplate != "" {n += len(a.BypassControls)}
	return n
}

func newProof() (filename, marker, extension string, err error) {
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return
	}
	id := hex.EncodeToString(nonce[:])
	filename = "vulnora-r3-" + id + ".txt"
	extension = "vulnora-r3-" + id + ".php"
	marker = "VULNORA_R3_" + id
	return
}

// inertPNG appends a per-run tEXt chunk to a fixed 1x1 transparent PNG.
// The file is a valid image, contains no script, and carries a unique inert
// marker for optional exact-byte retrieval correlation.
func inertPNG(marker string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGNgYGAAAAAEAAH2FzhVAAAAAElFTkSuQmCC")
	if err != nil || len(raw) < 20 || !bytes.Equal(raw[:8], []byte{137, 80, 78, 71, 13, 10, 26, 10}) || !bytes.Equal(raw[len(raw)-8:len(raw)-4], []byte("IEND")) {
		return nil, errors.New("invalid inert PNG control")
	}
	data := append([]byte("Comment\x00"), []byte(marker)...)
	chunk := make([]byte, 12+len(data))
	binary.BigEndian.PutUint32(chunk[:4], uint32(len(data)))
	copy(chunk[4:8], "tEXt")
	copy(chunk[8:], data)
	binary.BigEndian.PutUint32(chunk[len(chunk)-4:], crc32.ChecksumIEEE(chunk[4:len(chunk)-4]))
	out := make([]byte, 0, len(raw)+len(chunk))
	out = append(out, raw[:len(raw)-12]...)
	out = append(out, chunk...)
	out = append(out, raw[len(raw)-12:]...)
	return out, nil
}

func uploadBody(a Approval, filename, value string) (string, string, error) {
	return uploadBodyTyped(a, filename, []byte(value), "")
}

func uploadBodyTyped(a Approval, filename string, contents []byte, fileType string) (string, string, error) {
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	for name, field := range a.Fields {
		if err := w.WriteField(name, field); err != nil {
			return "", "", err
		}
	}
	for name, env := range a.FieldEnvs {
		value, ok := os.LookupEnv(env)
		if !ok || value == "" || len(value) > 2048 {
			return "", "", fmt.Errorf("required approved form environment variable for %s unavailable", name)
		}
		if err := w.WriteField(name, value); err != nil {
			return "", "", err
		}
	}
	var f io.Writer
	var err error
	if fileType == "" {
		f, err = w.CreateFormFile(a.Parameter, filename)
	} else {
		h := make(textproto.MIMEHeader)
		h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, a.Parameter, filename))
		h.Set("Content-Type", fileType)
		f, err = w.CreatePart(h)
	}
	if err != nil {
		return "", "", err
	}
	if _, err = f.Write(contents); err != nil {
		return "", "", err
	}
	if err = w.Close(); err != nil {
		return "", "", err
	}
	return body.String(), w.FormDataContentType(), nil
}

// Execute issues only approved requests. The scanner must validate the
// discovered form, scope, authorization and full worst-case request budget
// before calling. No URL, body, marker, cookie or remote artifact is logged.
func Execute(ctx context.Context, client *http.Client, a Approval, cookie string, count func(method string)) Result {
	result := Result{Outcome: "inconclusive", Reason: "bounded R3 application assessment incomplete"}
	filename, marker, extension, err := newProof()
	if err != nil {
		result.Reason = "unable to create unique harmless upload proof"
		return result
	}
	safe := *client
	safe.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	safe.Jar = nil // never reuse ambient cookies outside exact scanner-supplied context
	do := func(method, endpoint, contentType, body string) (int, string, error) {
		req, er := http.NewRequestWithContext(ctx, method, endpoint, strings.NewReader(body))
		if er != nil {
			return 0, "", er
		}
		req.Header.Set("User-Agent", "vulnora/authorized-r3")
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		if count != nil {
			count(method)
		}
		result.Requests++
		resp, er := safe.Do(req)
		if er != nil {
			return 0, "", er
		}
		defer resp.Body.Close()
		b, er := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		if er != nil || len(b) > maxResponseBytes {
			return resp.StatusCode, "", errors.New("R3 response too large")
		}
		return resp.StatusCode, string(b), nil
	}
	contents := []byte(marker + "\n")
	fileType := ""
	if a.UploadProfile == "inert_png" {
		filename = strings.TrimSuffix(filename, ".txt") + ".png"
		contents, err = inertPNG(marker)
		if err != nil {
			result.Reason = "unable to create harmless PNG control"
			return result
		}
		fileType = "image/png"
	}
	body, ct, err := uploadBodyTyped(a, filename, contents, fileType)
	if err != nil {
		result.Reason = "approved form inputs not available"
		return result
	}
	status, response, err := do("POST", a.ActionURL, ct, body)
	result.UploadStatus = status
	if err != nil {
		result.Reason = "approved upload request failed"
		return result
	}
	if status < 200 || status >= 300 {
		result.Outcome = "upload_rejected_or_unavailable"
		result.Reason = "server did not return a successful upload response"
		return result
	}
	result.UploadAcceptance = responseAcceptance(uploadVisibleText(response), a.AcceptMarker, filename, a.RequireFilenameEcho)
	result.Outcome = "upload_response_observed"
	result.Reason = "successful HTTP upload response only; stored file or vulnerability not proven"
	if result.UploadAcceptance {
		result.Outcome = "upload_acceptance_observed"
		result.Reason = "application-specific acceptance marker observed; storage and execution not established"
	}
	if a.RetrievalURLTemplate != "" {
		retrievalURL := strings.Replace(a.RetrievalURLTemplate, "{filename}", filename, 1)
		s, received, er := do("GET", retrievalURL, "", "")
		result.RetrievalStatus = s
		if er == nil && s == 200 && ((a.UploadProfile == "inert_png" && bytes.Equal([]byte(received), contents)) || (a.UploadProfile != "inert_png" && strings.TrimSpace(received) == marker)) {
			result.RetrievalObserved = true
			result.Outcome = "upload_retrieval_observed"
			result.Reason = "unique harmless marker retrieved at separately approved URL; no PHP execution demonstrated"
		}
	}
	if a.PHPExtensionControl {
		// Plain text only: never upload a PHP program or OS command to a real app.
		body, ct, er := uploadBody(a, extension, "VULNORA_R3_INERT_EXTENSION_"+marker+"\n")
		if er != nil {
			result.Reason += "; extension control inputs unavailable"
			return result
		}
		s, resp, er := do("POST", a.ActionURL, ct, body)
		result.ExtensionStatus = s
		if er == nil {
			result.PHPExtensionAccepted = s >= 200 && s < 300 && a.AcceptMarker != "" && strings.Contains(resp, a.AcceptMarker)
			result.PHPExtensionRejected = s == 415 || s == 403
		}
		if result.PHPExtensionAccepted {
			result.Reason += "; plain-text .php extension accepted, but PHP execution not assessed"
		} else if result.PHPExtensionRejected {
			result.Reason += "; plain-text .php extension rejected"
		} else {
			result.Reason += "; extension policy inconclusive"
		}
	}
	if len(a.ExtensionControls) > 0 && a.validateExtensionControls() == nil {
		a.executeExtensionControls(&result, do, response)
	}
	if len(a.BypassControls) > 0 && a.validateBypassControls() == nil && result.UploadAcceptance {
		a.executeBypassControls(&result, do, response)
	}
	return result
}
