package response

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"html"
	"net/http"
	"net/url"
	"strings"
)

// PHPInfoPublic requires a response from the scanner's isolated anonymous transport.
// This is disclosure verification, never a PHP execution or privilege escalation check.
func PHPInfoPublic(s contract.Step, values map[string]any, _ contract.Fetch, ctx context.Context) (any, error) {
	r, err := get(s, values)
	if err != nil {
		return nil, err
	}
	verdict, reason := "not_observed", "public PHP configuration exposure not demonstrated"
	defer func() { contract.PublishValidationDiagnostic(ctx, verdict, reason) }()
	if r.AuthContext != "anonymous" || r.Method != http.MethodGet {
		verdict, reason = "inconclusive", "response did not use a verified anonymous GET context"
		return false, nil
	}
	u, err := url.Parse(r.URL)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !strings.EqualFold(strings.TrimSuffix(u.Path, "/"), "/phpinfo.php") && !strings.HasSuffix(strings.ToLower(u.Path), "/phpinfo.php") {
		verdict, reason = "inconclusive", "response URL does not identify an exact phpinfo.php resource"
		return false, nil
	}
	if r.Status >= 300 && r.Status < 400 {
		reason = "anonymous request redirected; public PHPinfo exposure not demonstrated"
		return false, nil
	}
	if r.Status == http.StatusUnauthorized || r.Status == http.StatusForbidden || r.Status == http.StatusNotFound {
		reason = "anonymous access denied or PHPinfo resource absent"
		return false, nil
	}
	if r.Status != http.StatusOK {
		verdict, reason = "inconclusive", "anonymous HTTP response did not provide verifiable PHPinfo content"
		return false, nil
	}
	contentType := strings.ToLower(r.Headers.Get("Content-Type"))
	if !strings.Contains(contentType, "text/html") && !strings.Contains(contentType, "application/xhtml+xml") {
		verdict, reason = "inconclusive", "HTTP 200 response was not a declared HTML document"
		return false, nil
	}
	body := strings.ToLower(html.UnescapeString(r.Body))
	if !strings.Contains(body, "php version") || !(strings.Contains(body, "phpinfo()") || strings.Contains(body, "php credits")) || !strings.Contains(body, "server api") {
		verdict, reason = "inconclusive", "PHPinfo structural markers were insufficient"
		return false, nil
	}
	verdict, reason = "public_exposure_confirmed", "anonymous GET returned HTTP 200 HTML with PHP version, PHPinfo-specific and Server API markers; disclosure only"
	return true, nil
}
