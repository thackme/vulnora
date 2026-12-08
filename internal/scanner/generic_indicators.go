package scanner

import (
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// This file holds site-independent passive detectors. Each one reads a
// response already received during the crawl: it sends no new requests and
// no test input, so it is safe to run against any authorised target. Findings
// are reported as "potential" (an indicator was observed, not exploitation)
// or "observed" (an attack surface exists), never as proof of exploitation.
// Raw response bodies and any matched user input are never copied into
// evidence; detectors describe the signature they saw instead.

// genericIndicatorModules are the site-independent passive detectors added to
// the built-in set. They cover R1, R3, R4, R5 and R7 on arbitrary sites by
// recognising the error signatures and attack surfaces those weaknesses leave
// in ordinary responses.
func genericIndicatorModules() []Module {
	return []Module{
		fileInclusionIndicator{},
		pathTraversalIndicator{},
		commandExecIndicator{},
		deserializationIndicator{},
		fileUploadSurface{},
	}
}

// htmlBody reports whether a response is HTML-ish and in a readable 2xx/3xx or
// 4xx/5xx range worth inspecting for error text. Binary and static assets are
// skipped by the crawl before modules run, so this only guards content type.
func textualBody(resp Response) bool {
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if ct == "" {
		return resp.Body != ""
	}
	switch {
	case strings.Contains(ct, "text/"),
		strings.Contains(ct, "html"),
		strings.Contains(ct, "json"),
		strings.Contains(ct, "xml"),
		strings.Contains(ct, "javascript"):
		return true
	}
	return false
}

// docExtension suppresses documentation pages, which routinely quote error
// messages as examples. Those quotes are not evidence of a live weakness.
func docExtension(rawURL string) bool {
	if u, err := url.Parse(rawURL); err == nil {
		switch strings.ToLower(path.Ext(u.Path)) {
		case ".md", ".markdown", ".rst", ".txt", ".pdf":
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// R1: PHP file inclusion (LFI/RFI) indicators
// ---------------------------------------------------------------------------

type fileInclusionIndicator struct{}

func (fileInclusionIndicator) ID() string { return "file-inclusion-indicator" }

// include()/require() failures emit a distinctive two-part warning: a
// "failed to open stream" or "Failed opening ... for inclusion" message that
// names include/require. This signature means user input very likely reaches
// an inclusion sink.
var (
	inclusionFailOpen = regexp.MustCompile(`(?i)failed to open stream`)
	inclusionForInc   = regexp.MustCompile(`(?i)failed opening ['"][^'"]*['"] for inclusion`)
	inclusionCall     = regexp.MustCompile(`(?i)\b(include|include_once|require|require_once)\s*\(`)
	inclusionWrapper  = regexp.MustCompile(`(?i)(php://filter|php://input|data://|expect://|phar://)`)
	inclusionURLInc   = regexp.MustCompile(`(?i)URL file-access is disabled`)
)

func (fileInclusionIndicator) Check(resp Response) []Finding {
	if !textualBody(resp) || docExtension(resp.URL) {
		return nil
	}
	body := resp.Body
	forInc := inclusionForInc.MatchString(body)
	stream := inclusionFailOpen.MatchString(body) && inclusionCall.MatchString(body)
	urlInc := inclusionURLInc.MatchString(body)
	wrapper := inclusionWrapper.MatchString(body)
	if !forInc && !stream && !urlInc && !wrapper {
		return nil
	}
	evidence := "Response carries an include/require failure signature (failed-to-open-stream near an inclusion call)"
	switch {
	case forInc:
		evidence = `Response contains a "Failed opening ... for inclusion" warning, which indicates user input reaches an include()/require() path`
	case urlInc:
		evidence = `Response reports "URL file-access is disabled", revealing a remote-inclusion attempt reached the inclusion sink`
	case wrapper:
		evidence = "Response reflects a PHP stream wrapper (php://, data://, phar://), a common local/remote file-inclusion vector"
	}
	return []Finding{{
		RuleID:          "file-inclusion-indicator",
		VulnerabilityID: "php.file_inclusion_indicator",
		Name:            "Possible file inclusion exposure",
		Severity:        "medium",
		Status:          "potential",
		URL:             redactedURL(resp.URL),
		Area:            "R1 File inclusion",
		Evidence:        evidence + ". Request input and response body not recorded.",
		Description:     "An inclusion warning or stream-wrapper trace suggests user input can influence an include()/require() target, which enables local or remote file inclusion. Not confirmed as exploitable here.",
		Remediation:     "Never pass request input to include()/require(). Use a fixed allow-list of includable files and set allow_url_include=Off and allow_url_fopen=Off.",
		References:      []string{"https://owasp.org/www-community/attacks/Path_Traversal", "https://www.php.net/manual/en/function.include.php"},
	}}
}

// ---------------------------------------------------------------------------
// R7: path traversal / arbitrary file access indicators
// ---------------------------------------------------------------------------

type pathTraversalIndicator struct{}

func (pathTraversalIndicator) ID() string { return "path-traversal-indicator" }

// Filesystem functions that receive attacker-influenced paths leak a
// "No such file or directory" or "failed to open stream" error naming a
// filesystem function (fopen, file_get_contents, readfile, etc.), or they
// return the unmistakable first line of a Unix passwd / Windows hosts file.
var (
	fsNoSuchFile  = regexp.MustCompile(`(?i)(fopen|file_get_contents|readfile|file\(|fpassthru|include|require)\s*\([^)]*\).*?(no such file or directory|failed to open stream)`)
	fsOpenBasedir = regexp.MustCompile(`(?i)open_basedir restriction in effect`)
	passwdLeak    = regexp.MustCompile(`(?m)^root:.*?:0:0:`)
	winIniLeak    = regexp.MustCompile(`(?i)\[(fonts|extensions|mci extensions|files)\]\s`)
)

func (pathTraversalIndicator) Check(resp Response) []Finding {
	if !textualBody(resp) || docExtension(resp.URL) {
		return nil
	}
	body := resp.Body
	confirmedLeak := passwdLeak.MatchString(body) || winIniLeak.MatchString(body)
	basedir := fsOpenBasedir.MatchString(body)
	fsErr := fsNoSuchFile.MatchString(body)
	if !confirmedLeak && !basedir && !fsErr {
		return nil
	}
	status, severity := "potential", "medium"
	evidence := "Response carries a filesystem error (no such file / failed to open stream) tied to a file-reading function, indicating user input reaches a filesystem path"
	if basedir {
		evidence = "Response reports an open_basedir restriction, which reveals a filesystem path outside the web root was requested"
	}
	if confirmedLeak {
		status, severity = "confirmed", "high"
		evidence = "Response body contains the signature of a sensitive system file (Unix passwd or Windows ini), which confirms arbitrary file read. File contents not recorded."
	}
	f := Finding{
		RuleID:          "path-traversal-indicator",
		VulnerabilityID: "php.path_traversal_indicator",
		Name:            "Possible path traversal / arbitrary file read",
		Severity:        severity,
		Status:          status,
		URL:             redactedURL(resp.URL),
		Area:            "R7 Path traversal",
		Evidence:        evidence + ". Request input not recorded.",
		Description:     "A filesystem error signature or leaked system-file content indicates user input can influence a file path, which enables directory traversal and arbitrary file disclosure.",
		Remediation:     "Resolve request-supplied paths with realpath() and confirm the result stays under an allowed base directory; prefer opaque identifiers mapped server-side to fixed paths.",
		References:      []string{"https://owasp.org/www-community/attacks/Path_Traversal"},
	}
	if confirmedLeak {
		f.VerifiedEffect = "A sensitive system file was disclosed in the response; the file's contents were not copied and no further access was attempted"
		f.ExploitabilityStatus = "bounded_effect_verified"
	}
	return []Finding{f}
}

// ---------------------------------------------------------------------------
// R5: OS command execution indicators
// ---------------------------------------------------------------------------

type commandExecIndicator struct{}

func (commandExecIndicator) ID() string { return "command-exec-indicator" }

// Command sinks (system, exec, shell_exec, passthru, popen, proc_open) that
// receive attacker input surface shell error text, or PHP warnings naming the
// function, or the recognisable output of a disabled-functions notice.
var (
	shellError  = regexp.MustCompile(`(?i)(/bin/(sh|bash):|sh:\s+\d*:?\s|command not found|cannot execute|is not recognized as an internal or external command)`)
	cmdFuncWarn = regexp.MustCompile(`(?i)(system|exec|shell_exec|passthru|popen|proc_open)\s*\(\)[^<]{0,80}(has been disabled|is not allowed)`)
	uidGidLeak  = regexp.MustCompile(`(?i)uid=\d+\([a-z0-9_-]+\)\s+gid=\d+\(`)
)

func (commandExecIndicator) Check(resp Response) []Finding {
	if !textualBody(resp) || docExtension(resp.URL) {
		return nil
	}
	body := resp.Body
	shell := shellError.MatchString(body)
	warn := cmdFuncWarn.MatchString(body)
	idOut := uidGidLeak.MatchString(body)
	if !shell && !warn && !idOut {
		return nil
	}
	status, severity := "potential", "medium"
	evidence := "Response carries shell error output (e.g. 'command not found' / 'not recognized'), which indicates user input reaches a command interpreter"
	if warn {
		evidence = "Response shows a PHP warning that a command-execution function is disabled, revealing that a command sink was reached"
	}
	if idOut {
		status, severity = "confirmed", "high"
		evidence = "Response contains the output of the Unix id command (uid=/gid=), confirming command execution. Command and output detail not recorded."
	}
	f := Finding{
		RuleID:          "command-exec-indicator",
		VulnerabilityID: "php.command_exec_indicator",
		Name:            "Possible OS command execution",
		Severity:        severity,
		Status:          status,
		URL:             redactedURL(resp.URL),
		Area:            "R5 Command injection",
		Evidence:        evidence + ". Request input not recorded.",
		Description:     "Shell error output or command-function warnings indicate user input can reach an OS command, which enables command injection.",
		Remediation:     "Avoid passing request input to system()/exec()/shell_exec()/passthru(). Where a command is unavoidable, use escapeshellarg() on every argument and prefer a fixed argument vector over a shell string.",
		References:      []string{"https://owasp.org/www-community/attacks/Command_Injection"},
	}
	if idOut {
		f.VerifiedEffect = "Command output appeared in the response; no further commands were issued and no system changes were made"
		f.ExploitabilityStatus = "bounded_effect_verified"
	}
	return []Finding{f}
}

// ---------------------------------------------------------------------------
// R4: insecure deserialization indicators
// ---------------------------------------------------------------------------

type deserializationIndicator struct{}

func (deserializationIndicator) ID() string { return "deserialization-indicator" }

// A PHP serialized object leaked into a cookie or reflected in a body, or an
// unserialize()/__PHP_Incomplete_Class error, indicates the application moves
// serialized data across a trust boundary.
var (
	phpSerializedObject = regexp.MustCompile(`(?i)\bO:\d+:"[^"]+":\d+:\{`)
	phpSerializedArray  = regexp.MustCompile(`(?i)\ba:\d+:\{[is]:\d+`)
	incompleteClass     = regexp.MustCompile(`(?i)__PHP_Incomplete_Class`)
	unserializeError    = regexp.MustCompile(`(?i)unserialize\(\)[^<]{0,80}(error|offset|expects parameter)`)
)

func (deserializationIndicator) Check(resp Response) []Finding {
	if docExtension(resp.URL) {
		return nil
	}
	// Serialized data is most meaningful in a cookie (crosses the trust
	// boundary on every request). Check Set-Cookie values first.
	cookieSerialized := false
	if resp.Header != nil {
		for _, c := range (&http.Response{Header: resp.Header}).Cookies() {
			raw := c.Value
			if dec, err := url.QueryUnescape(raw); err == nil {
				raw = dec
			}
			if phpSerializedObject.MatchString(raw) || phpSerializedArray.MatchString(raw) {
				cookieSerialized = true
				break
			}
		}
	}
	bodyErr := textualBody(resp) && (incompleteClass.MatchString(resp.Body) || unserializeError.MatchString(resp.Body))
	bodyObject := textualBody(resp) && phpSerializedObject.MatchString(resp.Body)
	if !cookieSerialized && !bodyErr && !bodyObject {
		return nil
	}
	severity := "medium"
	evidence := "A serialized PHP object/array was observed in a response body, indicating serialized data crosses a trust boundary"
	switch {
	case cookieSerialized:
		severity = "high"
		evidence = "A cookie carries a serialized PHP object/array (O:/a: signature), so attacker-controlled serialized data is deserialized on every request. Cookie value not recorded."
	case bodyErr:
		evidence = "Response shows an unserialize()/__PHP_Incomplete_Class error, indicating deserialization of untrusted input"
	}
	return []Finding{{
		RuleID:          "deserialization-indicator",
		VulnerabilityID: "php.deserialization_indicator",
		Name:            "Possible insecure deserialization",
		Severity:        severity,
		Status:          "potential",
		URL:             redactedURL(resp.URL),
		Area:            "R4 Deserialization",
		Evidence:        evidence,
		Description:     "PHP unserialize() on attacker-controlled data allows object injection: a crafted serialized payload can trigger magic methods (__wakeup/__destruct) and chain to code execution or other effects. Not confirmed as exploitable here.",
		Remediation:     "Do not call unserialize() on request data. Use json_decode() for data interchange, or pass allowed_classes=>false; sign and verify any serialized state stored in cookies.",
		References:      []string{"https://owasp.org/www-community/vulnerabilities/PHP_Object_Injection", "https://www.php.net/manual/en/function.unserialize.php"},
	}}
}

// ---------------------------------------------------------------------------
// R3: file upload attack surface
// ---------------------------------------------------------------------------

type fileUploadSurface struct{}

func (fileUploadSurface) ID() string { return "file-upload-surface" }

var (
	multipartForm = regexp.MustCompile(`(?is)<form\b[^>]*enctype\s*=\s*['"]?multipart/form-data`)
	fileInput     = regexp.MustCompile(`(?is)<input\b[^>]*type\s*=\s*['"]?file['"]?`)
	acceptAttr    = regexp.MustCompile(`(?is)<input\b[^>]*type\s*=\s*['"]?file['"]?[^>]*\baccept\s*=`)
)

func (fileUploadSurface) Check(resp Response) []Finding {
	if !textualBody(resp) || docExtension(resp.URL) {
		return nil
	}
	body := resp.Body
	hasFileInput := fileInput.MatchString(body)
	if !hasFileInput && !multipartForm.MatchString(body) {
		return nil
	}
	clientRestriction := acceptAttr.MatchString(body)
	evidence := "Page exposes a file-upload control (input type=file / multipart form)."
	if !clientRestriction {
		evidence += " No client-side accept filter is present; server-side validation must be verified."
	} else {
		evidence += " A client-side accept filter is present, but it is bypassable and does not substitute for server-side validation."
	}
	return []Finding{{
		RuleID:          "file-upload-surface",
		VulnerabilityID: "php.file_upload_surface",
		Name:            "File upload attack surface",
		Severity:        "low",
		Status:          "observed",
		URL:             redactedURL(resp.URL),
		Area:            "R3 File upload",
		Evidence:        evidence,
		Description:     "A file-upload feature is a high-risk surface: if the server trusts the client-supplied name, type or content, an attacker may upload a web shell or overwrite files. This detector reports the surface only; it does not upload anything.",
		Remediation:     "Validate uploads server-side: allow-list extensions and MIME by content inspection, store outside the web root or with execution disabled, and assign a server-generated filename.",
		References:      []string{"https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload"},
	}}
}

// redactedURL strips query, fragment and credentials so a reflected or
// attacker-chosen value in the URL is never copied into a finding.
func redactedURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return redactQuery(u)
}
