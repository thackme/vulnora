package scanner

// RuntimeReview tracks defensive configuration review completeness. It does
// not determine attack feasibility or infer that runtime internals are safe.
type RuntimeReview struct {
	Area string `json:"area"`
	Status string `json:"status"`
	Evidence string `json:"evidence"`
	Limitations string `json:"limitations"`
	Remediation string `json:"remediation"`
}

func runtimeReviews(settings []RuntimeSetting) []RuntimeReview {
	index := map[string]string{}
	values := map[string]string{}
	for _, s := range settings { index[s.Name] = s.Status; if s.Status == "observed" { values[s.Name] = s.LocalValue } }
	groups := []struct {area string; names []string; limitation, remediation string}{
		{"Memory policy", []string{"memory_limit"}, "Memory safety, allocation failures and process behavior not assessed.", "Review resource limits and vendor security updates with the administrator."},
		{"Multipart and upload policy", []string{"file_uploads", "post_max_size", "upload_max_filesize"}, "Request parsing and upload behavior not assessed.", "Review upload size and content policies; validate using approved benign fixtures."},
		{"Session upload policy", []string{"session.upload_progress.enabled", "session.upload_progress.cleanup"}, "Cross-request state and worker isolation not assessed.", "Review session cleanup and isolation configuration with the administrator."},
		{"CGI configuration policy", []string{"cgi.force_redirect"}, "Direct reachability and argument handling not assessed.", "Review deployment configuration and vendor security guidance."},
	}
	out := make([]RuntimeReview, 0, len(groups))
	for _, g := range groups {
		status := "observed"
		for _, name := range g.names {
			if index[name] == "inconclusive" { status = "inconclusive"; break }
			if index[name] != "observed" { status = "not_assessed" }
		}
		detail := "Required configuration disclosures were observed; operational review remains pending."
		if status == "not_assessed" { detail = "One or more required configuration disclosures are missing." }
		if status == "inconclusive" { detail = "One or more configuration disclosures are ambiguous." }
		if status == "observed" {
			switch g.area {
			case "Memory policy":
				if values["memory_limit"] == "-1" { detail = "Disclosed PHP memory limit is unlimited; review resource policy. Memory corruption is not established." }
			case "CGI configuration policy":
				if values["cgi.force_redirect"] == "off" { detail = "Disclosed CGI redirect guard is disabled; review deployment applicability and access policy. Argument injection is not established." }
				if values["cgi.force_redirect"] == "on" { detail = "Disclosed CGI redirect guard is enabled; effective deployment and argument handling remain unverified." }
			case "Session upload policy":
				if values["session.upload_progress.enabled"] == "on" && values["session.upload_progress.cleanup"] == "off" { detail = "Upload progress is enabled and automatic cleanup is disabled in disclosed configuration; review session lifecycle policy. Stale request state is not established." }
				if values["session.upload_progress.enabled"] == "off" { detail = "Upload progress is disabled in disclosed configuration; other deployment contexts remain unverified." }
			}
		}
		out = append(out, RuntimeReview{Area:g.area, Status:status, Evidence:detail, Limitations:g.limitation, Remediation:g.remediation})
	}
	return out
}
