package assessment

import "strings"

// CompatibilityReviewRow is an offline inventory of the *recorded* surface.
// It never certifies real-world compatibility or an executed HTTP operation.
type CompatibilityReviewRow struct {
	Source           string `json:"source"`
	Target           string `json:"target"`
	Authentication   string `json:"authentication"`
	GETForms         int    `json:"get_forms"`
	POSTForms        int    `json:"post_forms"`
	OtherForms       int    `json:"other_forms"`
	GETAssessments   int    `json:"get_parameter_assessments"`
	POSTAssessments  int    `json:"post_parameter_assessments"`
	OtherAssessments int    `json:"other_parameter_assessments"`
	Status           string `json:"status"`
	Limitations      string `json:"limitations"`
}

func compatibilityReview(source, target, auth string, forms []uploadReviewForm, pa []struct {
	Workflow  string `json:"workflow"`
	Method    string `json:"method"`
	URL       string `json:"url"`
	Parameter string `json:"parameter"`
	Outcome   string `json:"outcome"`
	Reason    string `json:"reason"`
}) []CompatibilityReviewRow {
	r := CompatibilityReviewRow{Source: source, Target: target, Authentication: auth, Status: "metadata_only", Limitations: "Source-reported metadata only. No new requests, POST replay, authorization or broad application compatibility established."}
	for _, f := range forms {
		switch strings.ToUpper(strings.TrimSpace(f.Method)) {
		case "GET":
			r.GETForms++
		case "POST":
			r.POSTForms++
		default:
			r.OtherForms++
		}
	}
	for _, a := range pa {
		switch strings.ToUpper(strings.TrimSpace(a.Method)) {
		case "GET":
			r.GETAssessments++
		case "POST":
			r.POSTAssessments++
		default:
			r.OtherAssessments++
		}
	}
	return []CompatibilityReviewRow{r}
}
