package verification

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/thackme/vulnora/internal/operations/contract"
)

// CommandInjectionLab verifies that a deliberately vulnerable *localhost PHP fixture*
// interprets a fixed, harmless second echo command. No arbitrary command payloads.
func CommandInjectionLab(s contract.Step, values map[string]any, _ contract.Fetch, ctx context.Context) (any, error) {
	probe, p := values[s.Input].(contract.Response)
	baseline, b := values[s.Baseline].(contract.Response)
	control, c := values[s.ReferenceProof].(contract.Response)
	if !p || !b || !c {
		return nil, errors.New("command proof requires probe, baseline and negative control")
	}
	if s.Parameter != "input" || s.Value != "VULNORA_CMD_EXEC_2026" || s.DenyMarker != "VULNORA_CMD_BASE" {
		return nil, errors.New("command proof requires fixed markers")
	}
	cases := []struct {
		r     contract.Response
		input string
	}{
		{probe, "VULNORA_CMD_BASE && echo VULNORA_CMD_EXEC_2026"},
		{baseline, "VULNORA_CMD_BASE"},
		{control, "VULNORA_CMD_UNRELATED"},
	}
	var origin *url.URL
	for i, tc := range cases {
		u, err := url.Parse(tc.r.URL)
		if err != nil || u.Scheme != "http" || u.User != nil || tc.r.Method != "GET" {
			return nil, errors.New("invalid command proof response")
		}
		host := u.Hostname()
		if net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() || (u.Path != "/command-vulnerable.php" && u.Path != "/command-secure.php") {
			return nil, errors.New("command proof restricted to localhost PHP fixture")
		}
		if v, ok := uniqueParam(u, "input"); !ok || v != tc.input || len(u.Query()) != 1 {
			return nil, errors.New("command proof input does not match fixed control")
		}
		if i == 0 {
			origin = u
		} else if u.Host != origin.Host || u.Path != origin.Path || u.Scheme != origin.Scheme {
			return nil, errors.New("command proof controls must target same endpoint")
		}
		if tc.r.Status != 200 {
			contract.PublishValidationDiagnostic(ctx, "inconclusive", "command fixture control returned unexpected HTTP status")
			return false, nil
		}
	}
	// Normalize line endings and per-line trailing spaces. Windows cmd.exe's
	// `echo NAME && echo PROOF` can produce `NAME <CRLF>PROOF<CRLF>`.
	// Retain line boundaries and insist on exactly two distinct output lines:
	// a reflected payload must not count as execution.
	lines := func(r contract.Response) []string {
		body := strings.ReplaceAll(r.Body, "\r\n", "\n")
		body = strings.ReplaceAll(body, "\r", "\n")
		parts := strings.Split(strings.Trim(body, "\n"), "\n")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		return parts
	}
	pLines, bLines, cLines := lines(probe), lines(baseline), lines(control)
	if len(bLines) != 1 || bLines[0] != s.DenyMarker || len(cLines) != 1 || cLines[0] != "VULNORA_CMD_UNRELATED" {
		contract.PublishValidationDiagnostic(ctx, "inconclusive", "baseline or independent control did not match expected output")
		return false, nil
	}
	verified := len(pLines) == 2 && pLines[0] == s.DenyMarker && pLines[1] == s.Value
	if verified {
		// Record the benign command output the shell actually returned. The
		// second line is produced only by executing the injected `echo`
		// separator, never by reflecting the input, so capturing it documents
		// confirmed command execution without retaining any arbitrary body.
		contract.PublishValidationDiagnostic(ctx, "confirmed",
			"injected benign command separator executed; captured command output lines: "+
				strconv.Quote(pLines[0])+" then "+strconv.Quote(pLines[1])+
				" (second line returned only by executing the injected echo, not by reflection)")
	} else {
		contract.PublishValidationDiagnostic(ctx, "not_observed", "baseline and independent control matched; fixture proof did not match")
	}
	return verified, nil
}
