package assessment

import "strings"

// Only value-free metadata from an existing report is considered. This review
// neither contacts the target nor infers that a submission would be accepted.
type uploadReviewForm struct {
	Action string `json:"action"`
	Method string `json:"method"`
	Enctype string `json:"enctype"`
	Controls []struct {
		Name string `json:"name"`
		Type string `json:"type"`
		Disabled bool `json:"disabled"`
	} `json:"controls"`
}

func uploadFormReviews(forms []uploadReviewForm, file, origin, auth string) []EvidenceEntry {
	var out []EvidenceEntry
	seen := map[[4]string]bool{}
	for _, form := range forms {
		method := strings.ToUpper(strings.TrimSpace(form.Method))
		encoding := strings.ToLower(strings.TrimSpace(strings.SplitN(form.Enctype, ";", 2)[0]))
		for _, control := range form.Controls {
			if !strings.EqualFold(strings.TrimSpace(control.Type), "file") || control.Disabled || strings.TrimSpace(control.Name) == "" { continue }
			key := [4]string{form.Action, control.Name, method, encoding}
			if seen[key] { continue }; seen[key] = true
			status := "inconclusive"
			detail := "Enabled file input disclosed; POST multipart submission metadata not established."
			if method == "POST" && encoding == "multipart/form-data" && form.Action != "" {
				status = "observed"
				detail = "Enabled named file input in a POST multipart form; submission and server-side policy not tested."
			}
			out = append(out, EvidenceEntry{Category: "Upload form metadata review", Endpoint: form.Action, Parameter: control.Name, Classification: status, EvidenceOrigin: origin, SourceFile: file, Evidence: detail, Exploitability: "not_established", Authentication: auth, Limitations: "File acceptance, type validation, filename handling, storage authorization and executable risk not assessed by form metadata.", Remediation: "Review server-side file type and size allowlists, generated filenames, storage outside public web roots and authorized retrieval."})
		}
	}
	return out
}
