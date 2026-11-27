package scanner

import (
	"regexp"
	"strings"

	"github.com/YOUR_USERNAME/php-assessment/internal/advisory"
)

// VersionEvidence reconciles self-reported version strings without assuming
// that an incomplete banner, prerelease or conflicting deployment is exact.
type VersionEvidence struct {
	Status string `json:"status"`
	Version string `json:"version,omitempty"`
	Reason string `json:"reason"`
}

var exactPHPHeader = regexp.MustCompile(`(?i)^PHP/([0-9]+\.[0-9]+\.[0-9]+)$`)
var exactPHPInfoHeading = regexp.MustCompile(`(?is)<h1\b[^>]*>\s*PHP Version ([0-9]+\.[0-9]+\.[0-9]+)\s*</h1>`)
var phpHeaderPrefix = regexp.MustCompile(`(?i)^PHP/([0-9]+)(?:\.([0-9]+|x))?$`)

func reconcilePHPVersion(responses map[string]Response) VersionEvidence {
	exact := map[string]bool{}
	partial := map[string]bool{}
	uncertain := false
	add := func(v string) {
		if _, err := advisory.ParseVersion(v); err == nil { exact[v] = true } else { uncertain = true }
	}
	for _, r := range responses {
		for _, raw := range r.Header.Values("X-Powered-By") {
			h := strings.TrimSpace(raw)
			if m := exactPHPHeader.FindStringSubmatch(h); m != nil { add(m[1]) } else if m := phpHeaderPrefix.FindStringSubmatch(h); m != nil {
				p := m[1]; if m[2] != "" && !strings.EqualFold(m[2], "x") { p += "."+m[2] }; partial[p] = true
			} else if strings.HasPrefix(strings.ToLower(h), "php/") { uncertain = true }
		}
		if len(verifyPHPInfo(r)) != 0 {
			for _, m := range exactPHPInfoHeading.FindAllStringSubmatch(r.Body, -1) { add(m[1]) }
		}
	}
	if len(exact)>1 || uncertain { return VersionEvidence{Status:"inconclusive", Reason:"Conflicting or unsupported PHP version disclosures; exact applicability not established."} }
	for v := range exact {
		for p := range partial { if !strings.HasPrefix(v,p+".") { return VersionEvidence{Status:"inconclusive",Reason:"Incomplete banner conflicts with exact version disclosure."} } }
		return VersionEvidence{Status:"observed",Version:v,Reason:"Consistent exact self-reported PHP version; vendor patch status and runtime prerequisites remain unverified."}
	}
	return VersionEvidence{Status:"not_assessed",Reason:"No exact PHP patch version observed."}
}
