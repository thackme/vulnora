package assessment

import (
	"bytes"
	"html/template"
	"net/url"
	"os"
	"strings"
)

const reportHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Vulnora | Vulnerability and Exploitability Assessment</title>
<style>
:root{color-scheme:light}*{box-sizing:border-box}body{margin:0;background:#edf1f5;color:#1b2635;font:14px/1.48 Arial,Helvetica,sans-serif}main{max-width:900px;margin:24px auto;background:#fff;box-shadow:0 4px 24px #101c2d12;padding:38px 46px}
h1{font-size:26px;line-height:1.16;margin:8px 0 6px}h2{font-size:17px;color:#173451;border-bottom:1px solid #c9d3df;padding-bottom:5px;margin:28px 0 10px}h3{font-size:14px;margin:15px 0 6px;color:#173451}p{margin:6px 0}small,.muted{color:#556477}.brand{font-size:12px;letter-spacing:1.4px;font-weight:700;color:#214e70;text-transform:uppercase}.cover{border-top:5px solid #183c59;padding-top:19px;margin-bottom:22px}.cover .subtitle{color:#526577;font-size:13px}.meta-grid{display:grid;grid-template-columns:120px 1fr;gap:4px 12px;border-top:1px solid #d6e0e8;padding-top:12px;margin-top:16px}.meta-grid strong{color:#24374a}
.summary{display:grid;grid-template-columns:repeat(3,1fr);gap:9px;margin:13px 0 16px}.metric{border:1px solid #d3dce6;padding:10px 12px}.metric b{font-size:22px;display:block;color:#1b3854}.metric span{font-size:12px;color:#536273}
.notice{border-left:3px solid #8da2b5;padding:7px 11px;background:#f4f7f9;color:#3d5164;font-size:12px}
table{border-collapse:collapse;width:100%;table-layout:fixed}th,td{border-bottom:1px solid #d9e0e7;padding:7px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:#e9eff5;font-size:12px}td{font-size:12px}.finding-index th:nth-child(1){width:7%}.finding-index th:nth-child(2){width:36%}.finding-index th:nth-child(3){width:13%}.finding-index th:nth-child(4){width:12%}.finding-index th:nth-child(5){width:19%}.finding-index th:nth-child(6){width:13%}
.finding{margin:13px 0 18px;padding:0;border:0;border-top:2px solid #244762;break-inside:auto;page-break-inside:auto}.finding-location{display:block;margin-top:2px;color:#536273;font-size:10px;font-weight:400}.finding-head{display:flex;justify-content:space-between;gap:10px;align-items:flex-start;margin-top:7px}.finding h3{margin:0;color:#163b58;font-size:16px;line-height:1.35}.finding-number{font-size:11px;color:#607286;text-transform:uppercase;font-weight:700;letter-spacing:.6px}.ratings{display:flex;gap:12px;flex-wrap:wrap;margin:7px 0 9px;font-size:12px}.ratings span{white-space:normal}.ratings strong{font-weight:700}.rating{padding:2px 7px;border:1px solid #cbd7e2;background:#f5f7fa}.confirmed{border-color:#91b3a0;background:#e8f2ec}.potential{border-color:#dcc48b;background:#faf2df}
.field-label{font-weight:700;color:#253b50;margin-top:8px;font-size:12px;break-after:avoid}.field-text{font-size:12px;white-space:normal;overflow-wrap:anywhere}.fineprint{color:#516273;font-size:11px}
.scope-table th:first-child{width:29%}.scope-table th:nth-child(2){width:47%}.scope-table th:nth-child(3){width:24%}
.appendix{margin-top:25px;border-top:1px solid #cbd6e1;font-size:12px}.appendix details{border-bottom:1px solid #e0e6ed;padding:6px 0}.appendix summary{font-weight:700;color:#234260;cursor:pointer}.appendix .muted{font-size:11px}.appendix table td,.appendix table th{font-size:11px}.sourcehash{font-family:monospace;font-size:10px;word-break:break-all}.limitations{font-size:12px;padding-left:19px}.limitations li{margin:4px 0}.foot{font-size:11px;color:#5c6b79;border-top:1px solid #d7dfe6;padding-top:10px;margin-top:22px}
@page{size:A4 portrait;margin:15mm 15mm 18mm}
/* Page margin content cannot become a separate document page. */
@page{@bottom-center{content:"Vulnora | Evidence-backed vulnerability assessment | Authorized assessment only";font:8pt Arial,Helvetica,sans-serif;color:#5c6b79;border-top:0.5pt solid #d7dfe6;padding-top:3pt}}
@media print{
 html,body{background:#fff!important;font:9.4pt/1.32 Arial,Helvetica,sans-serif}
 main{box-shadow:none;margin:0;max-width:none;padding:0}
 h1{font-size:19pt;margin:5pt 0 3pt}h2{font-size:12pt;margin:8pt 0 4pt;padding-bottom:2pt}h3{font-size:10pt}
 .cover{padding-top:5pt;margin-bottom:9pt}.cover .subtitle{margin:2pt 0}
 .meta-grid{margin-top:7pt;padding-top:6pt;grid-template-columns:95pt 1fr;gap:2pt 8pt}
 .summary{margin:6pt 0 8pt;gap:7pt}.metric{padding:5pt}.metric b{font-size:14pt}
 .notice{font-size:8pt;padding:4pt 7pt;margin:5pt 0}
 .scope-table td,.scope-table th,.finding-index td,.finding-index th{font-size:8.1pt;padding:3.2pt 4pt;line-height:1.22}
 .scope-table th:first-child{width:25%}.scope-table th:nth-child(2){width:55%}.scope-table th:nth-child(3){width:20%}
 .finding-index th:nth-child(1){width:7%}.finding-index th:nth-child(2){width:36%}.finding-index th:nth-child(3){width:13%}.finding-index th:nth-child(4){width:12%}.finding-index th:nth-child(5){width:19%}.finding-index th:nth-child(6){width:13%}
 .finding{margin:6pt 0 8pt;padding:0;border-top:1.5pt solid #244762;break-inside:auto;page-break-inside:auto}
 .finding-head{display:block;margin-top:4pt}.finding h3{font-size:10pt}
 .finding-number{font-size:8pt}.ratings{margin:4pt 0 5pt;gap:5pt;font-size:8pt}.rating{padding:1pt 4pt}
 .field-label{font-size:8.2pt;margin:4pt 0 2pt;break-after:avoid;page-break-after:avoid}
 .field-text,.fineprint{font-size:8.2pt;line-height:1.26;overflow-wrap:anywhere}
 .finding .field-label{display:inline;margin:0 4pt 0 0}
 .finding .field-label::after{content:":"}
 .finding .field-text{display:inline;margin:0}
 .finding .field-text::after{content:"";display:block;height:2pt}
 .finding-number,.finding-head,.ratings{break-after:avoid;page-break-after:avoid}
 .finding-number + .finding-head{break-before:avoid;page-break-before:avoid}
 .finding-index tr,.scope-table tr{break-inside:avoid;page-break-inside:avoid}
 .finding-index thead{display:table-header-group}
 #findings{break-before:auto;page-break-before:auto}
 #findings-summary,#findings,#conclusion,#limitations{break-before:auto;break-after:auto;page-break-before:auto;page-break-after:auto}
 .appendix{display:none!important}
 .foot{display:none!important} /* footer text is printed in the @page margin box */
 a{color:#1b2635;text-decoration:none}
}

</style></head><body><main>
<header class="cover"><div class="brand">Vulnora</div><h1>Vulnerability and Exploitability Assessment</h1><p class="subtitle">Automated PHP and web application security assessment</p><div class="meta-grid"><strong>Prepared by</strong><span>Vulnora automated assessment engine</span><strong>Reporting date</strong><span>{{.GeneratedAt}} UTC</span><strong>Report scope</strong><span>{{len .Sources}} supplied source report(s); no additional network requests</span><strong>Generator</strong><span>Vulnora v{{.GeneratorVersion}} (report engine)</span></div></header>
<section id="executive-summary"><h2>1. Executive summary</h2><p>{{.Submission.ExecutiveSummary}}</p><div class="summary"><div class="metric"><b>{{len .Confirmed}}</b><span>Confirmed findings</span></div><div class="metric"><b>{{len .Potential}}</b><span>Potential findings requiring validation</span></div><div class="metric"><b>{{len .Sources}}</b><span>Assessed source reports</span></div></div><p class="notice">Severity is source-reported. Published CVSS and assumption-qualified conditional CVSS scenarios are distinct; a conditional score is not proof of an actual vulnerability or impact. An assessed workflow or version match does not establish successful exploitation.</p></section>
<section id="scope"><h2>2. Scope and approach</h2><p>Automated, authorization-bounded examination of the submitted scan evidence. The report distinguishes verified findings from potential issues, observations, and negative controls.</p><table class="scope-table"><thead><tr><th>Evidence source</th><th>Target</th><th>Authentication</th></tr></thead><tbody>{{range .Sources}}<tr><td>{{.File}}</td><td>{{.Target}}</td><td>{{human .Authentication}}</td></tr>{{end}}</tbody></table><p class="fineprint">All statements are limited to source evidence. No new HTTP requests were made during offline report generation.</p></section>
<section id="findings-summary"><h2>3. Findings summary</h2><table class="finding-index"><thead><tr><th>ID</th><th>Finding</th><th>Status</th><th>Severity</th><th>Exploitability</th><th>CVSS</th></tr></thead><tbody>{{range $i,$f := .Findings}}<tr><td>F-{{printf "%02d" (add $i 1)}}</td><td>{{$f.Category}}<span class="finding-location">{{location $f.Endpoint $f.Parameter}}</span></td><td>{{human $f.Classification}}</td><td>{{human $f.Severity}}</td><td>{{$f.ExploitabilityAssessment}}</td><td>{{if $f.CVSS}}{{printf "%.1f" $f.CVSS.Score}} (v{{$f.CVSS.Version}}){{if eq $f.CVSS.RatingType "conditional_scenario_not_verified_impact"}}†{{end}}{{else}}Not scored{{end}}</td></tr>{{else}}<tr><td colspan="6">No confirmed or potential findings.</td></tr>{{end}}</tbody></table><p class="fineprint">advisory scores are references, not proof of target exploitability. Published advisory references are distinct from calculated conditional scenarios (†). CVSS scenarios assume an impact and access context; they do NOT confirm vulnerability or exploitability.</p></section>
<section id="findings"><h2>4. Detailed security findings</h2>{{range $i,$f := .Findings}}<article class="finding"><div class="finding-number">Finding F-{{printf "%02d" (add $i 1)}}</div><div class="finding-head"><h3>{{$f.Category}}</h3></div><div class="ratings"><span class="rating {{$f.Group}}"><strong>Status:</strong> {{human $f.Classification}}</span><span class="rating"><strong>Severity:</strong> {{human $f.Severity}}</span><span class="rating"><strong>Risk:</strong> {{human $f.RiskLevel}}</span><span class="rating"><strong>Exploitability:</strong> {{$f.ExploitabilityAssessment}}</span><span class="rating"><strong>CVSS:</strong> {{if $f.CVSS}}{{printf "%.1f" $f.CVSS.Score}} (v{{$f.CVSS.Version}}){{if eq $f.CVSS.RatingType "conditional_scenario_not_verified_impact"}} — hypothetical scenario{{end}}{{else}}Not scored{{end}}</span></div>{{if $f.CVSS}}<p class="field-label">CVSS scoring evidence</p><p class="field-text">{{$f.CVSS.Vector}}. Source: {{$f.CVSS.Source}}. {{if $f.CVSS.ObservedEvidence}}Observed: {{$f.CVSS.ObservedEvidence}}.{{end}} {{if $f.CVSS.Assumptions}}Assumed metrics: {{$f.CVSS.Assumptions}}.{{end}}</p>{{end}}{{if $f.VerifiedEffect}}<p class="field-label">Verified bounded effect</p><p class="field-text">{{$f.VerifiedEffect}}.</p><p class="field-label">Broader exploitability</p><p class="field-text">{{if eq $f.ExploitabilityStatus "not_established"}}Not established beyond the approved bounded test{{else}}Not established beyond the source-described bounded effect; no broader exploitability is demonstrated{{end}}.</p>{{end}}<p class="field-label">Affected endpoint</p><p class="field-text">{{$f.Endpoint}}{{if $f.Parameter}} (parameter: {{$f.Parameter}}){{end}}</p><p class="field-label">Evidence / proof of observation</p><p class="field-text">{{$f.Evidence}}</p>{{if and (eq $f.Group "confirmed") (not $f.VerifiedEffect) (eq $f.ExploitabilityStatus "not_established") $f.Evidence}}<p class="field-label">Evidence and exploitability boundary</p><p class="field-text">The source classifies this finding as confirmed. The recorded evidence is limited to the stated assessment scope; broader exploitability has not been established.</p>{{end}}<p class="field-label">Impact and exploitability</p><p class="field-text">{{compactImpact $f}}</p><p class="field-label">Remediation</p><p class="field-text">{{$f.Remediation}}</p>{{if $f.Limitations}}<p class="field-label">Verification limitations</p><p class="field-text fineprint">{{$f.Limitations}}</p>{{end}}<p class="fineprint">Confidence: {{human $f.Confidence}}. {{if $f.CWE}}{{$f.CWE}}. {{end}}{{if $f.OWASP}}{{$f.OWASP}}. {{end}}Evidence source: {{$f.Sources}}</p></article>{{else}}<p>No findings in the supplied reports.</p>{{end}}</section>
<section id="conclusion"><h2>5. Conclusion and remediation priorities</h2><p>Address confirmed issues according to business impact and validated evidence. Independently validate potential findings before asserting their exploitability or accepting a final risk rating. Retain source reports for reproducibility.</p><p class="notice">Observed technology disclosures, CVE applicability reviews, workflow outcomes and negative controls are supporting assessment data, not additional confirmed vulnerabilities.</p></section>
<section id="limitations"><h2>6. Assessment limitations</h2><ul class="limitations">{{range .Limitations}}<li>{{.}}</li>{{end}}</ul></section>
<section class="appendix"><h2>Technical appendix (interactive HTML only)</h2><p class="muted">Raw observations and test outcomes are preserved here and in the source JSON, but excluded from the printable report.</p>
<details><summary>Observations ({{len .Observations}})</summary><table><thead><tr><th>Observation</th><th>Outcome</th><th>Evidence</th></tr></thead><tbody>{{range .NonFindings}}{{if eq .Group "observation"}}<tr><td>{{.Category}}<span class="finding-location">{{location .Endpoint .Parameter}}</span></td><td>{{.Classification}}</td><td>{{.Evidence}}</td></tr>{{end}}{{end}}</tbody></table></details>
<details><summary>Negative controls ({{len .NegativeControls}})</summary><table><tbody>{{range .NonFindings}}{{if eq .Group "negative_control"}}<tr><td>{{.Category}}<span class="finding-location">{{location .Endpoint .Parameter}}</span></td><td>{{.Classification}}</td><td>{{.Limitations}}</td></tr>{{end}}{{end}}</tbody></table></details>
<details><summary>Consolidated advisory applicability review ({{len .AdvisoryReview}})</summary><table><tbody>{{range .AdvisoryReview}}<tr><td>{{.ID}}</td><td>{{.VersionStatus}}</td><td>{{.ExposureStatus}}</td><td>{{.Decision}}</td><td>{{range .Sources}}{{.}}; {{end}}</td></tr>{{end}}</tbody></table></details>
<details><summary>Workflow execution ({{len .WorkflowOutcomes}})</summary><table><tbody>{{range .WorkflowOutcomes}}<tr><td>{{.ID}}</td><td>{{.Outcome}}</td><td>{{.Reason}}</td></tr>{{end}}</tbody></table></details>
<details><summary>SHA-256 evidence provenance</summary><table><tbody>{{range .Sources}}<tr><td>{{.File}}</td><td class="sourcehash">{{.SHA256}}</td></tr>{{end}}</tbody></table></details>
</section><footer class="foot">Vulnora | Evidence-backed vulnerability assessment | For authorized security assessment only. Review the original evidence before formal submission.</footer>
</main></body></html>`

// WriteHTML renders escaped report text; it includes no scripts or external assets.
func WriteHTML(path string, r UnifiedReport) error {
	r.Integrity = r.IntegrityReview()
	r.AssessmentMatrix = r.Matrix()
	r.Submission = r.SubmissionSummary()
	rows := r.AssessmentMatrix
	view := struct {
		UnifiedReport
		Findings    []MatrixRow
		NonFindings []MatrixRow
	}{UnifiedReport: r}
	for _, row := range rows {
		if row.Group == "confirmed" || row.Group == "potential" {
			view.Findings = append(view.Findings, row)
		} else {
			view.NonFindings = append(view.NonFindings, row)
		}
	}
	t, err := template.New("report").Funcs(template.FuncMap{
		"add":           func(a, b int) int { return a + b },
		"human":         humanAssessmentLabel,
		"location":      reportFindingLocation,
		"compactImpact": conciseFindingImpact,
	}).Parse(reportHTML)
	if err != nil {
		return err
	}
	var b bytes.Buffer
	if err := t.Execute(&b, view); err != nil {
		return err
	}
	return os.WriteFile(path, b.Bytes(), 0600)
}

// humanAssessmentLabel changes presentation only. JSON retains machine-readable values.
func humanAssessmentLabel(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "not_established", "not_demonstrated", "unverified":
		return "Not established"
	case "source_confirmed":
		return "Confirmed by source evidence"
	case "heuristic_review_required":
		return "Requires verification"
	case "authenticated_verified_with_cookie":
		return "Authenticated (session verified)"
	case "authenticated_verified_with_credentials":
		return "Authenticated (credentials verified)"
	case "not-configured":
		return "Not configured"
	case "login-page-observed":
		return "Login form observed"
	case "info", "informational":
		return "Informational"
	case "not_rated":
		return "Not rated"
	case "confirmed":
		return "Confirmed"
	case "potential":
		return "Potential"
	}
	cleaned := strings.TrimSpace(value)
	if strings.HasPrefix(strings.ToLower(cleaned), "provisional_") {
		return humanAssessmentLabel(cleaned[len("provisional_"):]) + " (provisional)"
	}
	return strings.ReplaceAll(cleaned, "_", " ")
}

// reportFindingLocation is display-only: the full source endpoint is retained in
// the finding and JSON. Query values are excluded from the compact index label.
func reportFindingLocation(endpoint, parameter string) string {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed == nil || parsed.Host == "" {
		if parameter != "" {
			return "Parameter: " + parameter
		}
		return "Location not specified"
	}
	location := parsed.Host + parsed.EscapedPath()
	if parsed.Path == "" {
		location += "/"
	}
	if parameter != "" {
		location += " | parameter: " + parameter
	}
	return location
}

// conciseFindingImpact removes only repeated presentation boilerplate. Original
// risk, impact and effect fields remain unchanged in the unified JSON report.
func conciseFindingImpact(f MatrixRow) string {
	var parts []string
	impact := strings.TrimSpace(f.ImpactScope)
	if impact != "" && impact != "Not established beyond source evidence" &&
		!strings.HasPrefix(impact, "Verified bounded behavior: ") {
		parts = append(parts, impact)
	}
	if f.VerifiedEffect != "" {
		parts = append(parts, "Broader business impact and deployment-specific prerequisites require independent review.")
	} else if basis := strings.TrimSpace(f.RiskBasis); basis != "" {
		parts = append(parts, basis)
	}
	if len(parts) == 0 {
		return "Impact has not been established beyond the stated evidence."
	}
	return strings.Join(parts, " ")
}
