package scanner

import (
	"net/url"
	"strings"

	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
)

// eligibleGETCandidate is a conservative, workflow-defined selection policy.
// Parameter names alone never authorize an unsafe endpoint or state transition.
func eligibleGETCandidate(def workflow.Definition, parameter string) bool {
	name := strings.ToLower(strings.TrimSpace(parameter))
	if name == "" || riskyParameter(name) {
		return false
	}
	// Route/layout selectors are never valid SQL GET probe inputs.
	switch name {
	case "page", "view", "template", "include", "file", "redirect", "redirectpage", "return", "returnurl", "callback", "next", "level1hintincludefile":
		return false
	}
	names := def.CandidateParameters
	if names == "" && def.IsBoundedSQLGET() {
		// Backwards-compatible limited defaults. Custom candidate lists are
		// specified in YAML/JSON, and do not require core Go code changes.
		names = "id,user_id,product_id,item_id,record_id,search,query,q,name,username,keyword,term,lookup"
	}
	if names == "" {
		return true
	}
	for _, allowed := range strings.Split(names, ",") {
		if strings.EqualFold(strings.TrimSpace(allowed), name) {
			return true
		}
	}
	return false
}

// parameterIsListed matches a comma-delimited parameter policy from YAML/JSON.
func parameterIsListed(names, parameter string) bool {
	for _, value := range strings.Split(names, ",") {
		if strings.EqualFold(strings.TrimSpace(value), strings.TrimSpace(parameter)) && strings.TrimSpace(parameter) != "" {
			return true
		}
	}
	return false
}

// candidatePathAllowed applies declarative endpoint prerequisites before any
// SQL request. Exact path equality avoids suffix confusion (/a/sqli/evil).
func candidatePathAllowed(def workflow.Definition, address string) bool {
	if def.CandidatePaths == "" && def.ExcludeCandidatePaths == "" {
		return true
	}
	u, err := url.Parse(address)
	if err != nil || u == nil {
		return false
	}
	path := u.EscapedPath()
	matches := func(list string) bool {
		for _, item := range strings.Split(list, ",") {
			if strings.TrimSpace(item) == path {
				return true
			}
		}
		return false
	}
	if def.CandidatePaths != "" && !matches(def.CandidatePaths) {
		return false
	}
	return !matches(def.ExcludeCandidatePaths)
}
