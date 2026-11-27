package scanner

import (
	"net/url"
	"strings"
)

func discoveryCandidateMatches(f DiscoveryFilter, address, parameter string) bool {
	if f.Parameter != "" && f.Parameter != parameter {
		return false
	}
	u, err := url.Parse(address)
	if err != nil || u == nil {
		return false
	}
	return f.PathSuffix == "" || strings.HasSuffix(strings.ToLower(u.Path), strings.ToLower(f.PathSuffix))
}

func discoveryMatches(f DiscoveryFilter, endpoints map[string]map[string]bool, forms []Form) []string {
	matched := map[string]bool{}
	for address, names := range endpoints {
		for name := range names {
			if discoveryCandidateMatches(f, address, name) {
				matched[address+"|"+name] = true
			}
		}
	}
	for _, form := range forms {
		if !strings.EqualFold(form.Method, "GET") {
			continue
		}
		for _, name := range form.Fields {
			if discoveryCandidateMatches(f, form.Action, name) {
				matched[form.Action+"|"+name] = true
			}
		}
	}
	out := make([]string, 0, len(matched))
	for name := range matched {
		out = append(out, name)
	}
	return out
}
