package verification

import (
	"html"
	"net/url"
	"strings"
)

// normalizeSQLReflections masks only complete controlled probe payloads.
// Never globally replace the ordinary baseline value: short baselines
// such as "1" can also occur in unrelated database results.
func normalizeSQLReflections(body string, probes ...string) string {
	for _, probe := range probes {
		if probe == "" {
			continue
		}

		for _, variant := range []string{
			probe,
			html.EscapeString(probe),
			url.QueryEscape(probe),
		} {
			if variant != "" {
				body = strings.ReplaceAll(body, variant, "[INPUT]")
			}
		}
	}

	return strings.TrimSpace(body)
}
