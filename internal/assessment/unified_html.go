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
.finding{margin:13px 0 18px;padding:0;border:0;border-top:2px solid #244762;break-inside:auto;page-break-inside:auto}.advisory-review{border-top:1.5px solid #a7b6c5;margin:12px 0;padding-top:7px}.advisory-review p{margin:4px 0}.advisory-review h3{margin:4px 0 6px}.advisory-meta{color:#354e65;font-size:12px}.finding-location{display:block;margin-top:2px;color:#536273;font-size:10px;font-weight:400}.finding-head{display:flex;justify-content:space-between;gap:10px;align-items:flex-start;margin-top:7px}.finding h3{margin:0;color:#163b58;font-size:16px;line-height:1.35}.finding-number{font-size:11px;color:#607286;text-transform:uppercase;font-weight:700;letter-spacing:.6px}.ratings{display:flex;gap:12px;flex-wrap:wrap;margin:7px 0 9px;font-size:12px}.ratings span{white-space:normal}.ratings strong{font-weight:700}.rating{padding:2px 7px;border:1px solid #cbd7e2;background:#f5f7fa}.confirmed{border-color:#91b3a0;background:#e8f2ec}.potential{border-color:#dcc48b;background:#faf2df}
.field-label{font-weight:700;color:#253b50;margin-top:8px;font-size:12px;break-after:avoid}.field-text{font-size:12px;white-space:normal;overflow-wrap:anywhere}.fineprint{color:#516273;font-size:11px}.cvss-summary{font-size:12px;line-height:1.35;margin:5px 0 7px;overflow-wrap:anywhere}.cvss-summary strong{color:#253b50}.cvss-ledger td{font-size:11px;line-height:1.36}
.scope-table th:first-child{width:72%}.scope-table th:nth-child(2){width:28%}
.appendix{margin-top:25px;border-top:1px solid #cbd6e1;font-size:12px}.appendix details{border-bottom:1px solid #e0e6ed;padding:6px 0}.appendix summary{font-weight:700;color:#234260;cursor:pointer}.appendix .muted{font-size:11px}.appendix table td,.appendix table th{font-size:11px}.sourcehash{font-family:monospace;font-size:10px;word-break:break-all}.limitations{font-size:12px;padding-left:19px}.limitations li{margin:4px 0}.foot{font-size:11px;color:#5c6b79;border-top:1px solid #d7dfe6;padding-top:10px;margin-top:22px}
/* Interactive HTML layout only: CVSS vectors, rating chips, and long
   evidence strings wrap within the viewport; print/PDF rules stay intact. */
@media screen{
 main{width:min(900px,calc(100% - 24px));min-width:0}
 main>section,.finding,.advisory-review,.ratings,.cvss-summary,.appendix{max-width:100%;min-width:0}
 .rating{max-width:100%;min-width:0;overflow-wrap:anywhere;word-break:break-word}
 .ratings span,.cvss-summary,.cvss-ledger td,.advisory-meta,.advisory-review p,.finding-index td,.r3-ledger td{overflow-wrap:anywhere;word-break:break-word}
 .cvss-ledger p{max-width:100%;overflow-wrap:anywhere}
}
@media screen and (max-width:640px){
 main{width:100%;margin:0;padding:20px 14px}
 .summary{grid-template-columns:repeat(3,minmax(0,1fr))}
 .metric{min-width:0;padding:7px}
 .meta-grid{grid-template-columns:100px minmax(0,1fr)}
}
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
 .scope-table th:first-child{width:72%}.scope-table th:nth-child(2){width:28%}
 .finding-index th:nth-child(1){width:7%}.finding-index th:nth-child(2){width:36%}.finding-index th:nth-child(3){width:13%}.finding-index th:nth-child(4){width:12%}.finding-index th:nth-child(5){width:19%}.finding-index th:nth-child(6){width:13%}
 .finding{margin:6pt 0 8pt;padding:0;border-top:1.5pt solid #244762;break-inside:auto;page-break-inside:auto}.advisory-review{margin:6pt 0;padding-top:5pt;break-inside:avoid;page-break-inside:avoid}.advisory-review p,.advisory-meta{font-size:8.2pt;line-height:1.26}
 .finding-head{display:block;margin-top:4pt}.finding h3{font-size:10pt}
 .finding-number{font-size:8pt}.ratings{margin:4pt 0 5pt;gap:5pt;font-size:8pt}.rating{padding:1pt 4pt}
 .field-label{font-size:8.2pt;margin:4pt 0 2pt;break-after:avoid;page-break-after:avoid}
 .field-text,.fineprint{font-size:8.2pt;line-height:1.26;overflow-wrap:anywhere}
 .cvss-summary{font-size:8.2pt;line-height:1.23;margin:2pt 0 4pt;break-inside:avoid;page-break-inside:avoid}
 .finding .field-label{display:inline;margin:0 4pt 0 0}
 .finding .field-label::after{content:":"}
 .finding .field-text{display:inline;margin:0}
 .finding .field-text::after{content:"";display:block;height:2pt}
 .finding-number,.finding-head,.ratings{break-after:avoid;page-break-after:avoid}
 .finding-number + .finding-head{break-before:avoid;page-break-before:avoid}
 .finding-index tr,.scope-table tr{break-inside:avoid;page-break-inside:avoid}
 .finding-index thead{display:table-header-group}
 #findings{break-before:auto;page-break-before:auto}
 #findings-summary,#findings,#advisory-section,#conclusion,#limitations{break-before:auto;break-after:auto;page-break-before:auto;page-break-after:auto}
 #advisory-section > h2,#advisory-section > .notice{break-after:avoid;page-break-after:avoid}
  #conclusion,#limitations{margin-top:4pt;break-inside:avoid;page-break-inside:avoid}
 #limitations .limitations{margin:3pt 0 0;padding-left:14pt}
 #limitations .limitations li{margin:2pt 0}
 .finding-number,.finding-head{break-after:avoid;page-break-after:avoid}
 .finding-tail{break-inside:avoid;page-break-inside:avoid}
 .appendix{display:none!important}
 .foot{display:none!important} /* footer text is printed in the @page margin box */
 a{color:#1b2635;text-decoration:none}
}

</style></head><body><main>
<header class="cover"><div class="brand">Vulnora</div><h1>Vulnerability and Exploitability Assessment</h1><p class="subtitle">Automated PHP and web application security assessment</p><div class="meta-grid"><strong>Prepared by</strong><span>Vulnora automated assessment engine</span><strong>Report scope</strong><span>{{len .Sources}} supplied source report(s); no additional network requests</span><strong>Generator</strong><span>Vulnora v{{.GeneratorVersion}} (report engine)</span></div></header>
<section id="executive-summary"><h2>1. Executive summary</h2><p>{{.Submission.ExecutiveSummary}}</p><div class="summary"><div class="metric"><b>{{len .Confirmed}}</b><span>Confirmed findings</span></div><div class="metric"><b>{{.ApplicationPotential}}</b><span>Potential application findings</span></div><div class="metric"><b>{{len .AdvisoryCandidates}}</b><span>Runtime and component advisory reviews</span></div></div><p class="notice">Source data includes {{len .Potential}} potential entries overall. The advisory section separately presents {{len .AdvisoryCandidates}} records, including potential applicability assessments and any component inventory observations. Counts and machine-readable classifications remain unchanged. Published advisory scores are references, not proof of target exploitability; conditional CVSS (†) uses unverified impact assumptions.</p></section>
<section id="scope"><h2>2. Scope and approach</h2><p>Automated, authorization-bounded examination of the submitted scan evidence. The report distinguishes verified findings from potential issues, observations, and negative controls.</p><table class="scope-table"><thead><tr><th>Target</th><th>Authentication</th></tr></thead><tbody>{{range .Sources}}<tr><td>{{.Target}}</td><td>{{human .Authentication}}</td></tr>{{end}}</tbody></table><p class="fineprint">All statements are limited to source evidence. No new HTTP requests were made during offline report generation.</p></section>
<section id="findings-summary"><h2>3. Findings summary</h2><table class="finding-index"><thead><tr><th>ID</th><th>Finding</th><th>Status</th><th>Severity</th><th>Exploitability</th><th>CVSS</th></tr></thead><tbody>{{range $i,$f := .Findings}}<tr><td>F-{{printf "%02d" (add $i 1)}}</td><td>{{$f.Category}}<span class="finding-location">{{location $f.Endpoint $f.Parameter}}</span></td><td>{{human $f.Classification}}</td><td>{{human $f.Severity}}</td><td>{{$f.ExploitabilityAssessment}}</td><td>{{if $f.CVSS}}{{printf "%.1f" $f.CVSS.Score}} (v{{$f.CVSS.Version}}){{if eq $f.CVSS.RatingType "conditional_scenario_not_verified_impact"}}†{{end}}{{else}}Not scored{{end}}</td></tr>{{else}}<tr><td colspan="6">No confirmed or potential findings.</td></tr>{{end}}</tbody></table><p class="fineprint">† marks a hypothetical CVSS scenario requiring validation of its assumptions. Published CVE scores are advisory references, not target exploitability proof. Version-only CVE advisories are reviewed separately below, not counted here as demonstrated application vulnerabilities. CWE is indicative taxonomy, not additional proof; Not assigned means the evidence does not support a specific CWE.</p></section>
<section id="findings"><h2>4. Detailed security findings</h2>{{range $i,$f := .Findings}}<article class="finding"><div class="finding-number">Finding F-{{printf "%02d" (add $i 1)}}</div><div class="finding-head"><h3>{{$f.Category}}</h3></div><span class="finding-location">{{location $f.Endpoint $f.Parameter}}</span><div class="ratings"><span class="rating {{$f.Group}}"><strong>Status:</strong> {{human $f.Classification}}</span><span class="rating"><strong>Severity:</strong> {{human $f.Severity}}</span><span class="rating"><strong>Risk:</strong> {{human $f.RiskLevel}}</span><span class="rating"><strong>Exploitability:</strong> {{$f.ExploitabilityAssessment}}</span><span class="rating"><strong>CWE:</strong> {{cweLabel $f.CWE}}</span><span class="rating"><strong>OWASP:</strong> {{if $f.OWASP}}{{$f.OWASP}}{{else}}Not assigned{{end}}</span><span class="rating"><strong>CVSS:</strong> {{if $f.CVSS}}{{printf "%.1f" $f.CVSS.Score}} (v{{$f.CVSS.Version}}){{if eq $f.CVSS.RatingType "conditional_scenario_not_verified_impact"}} — hypothetical scenario{{end}}{{else}}Not scored{{end}}</span></div>{{if $f.TaxonomyNotAssignedReason}}<p class="fineprint"><strong>Taxonomy limitation:</strong> {{$f.TaxonomyNotAssignedReason}}</p>{{end}}{{if $f.CVSSNotScoredReason}}<p class="fineprint"><strong>CVSS not scored:</strong> {{$f.CVSSNotScoredReason}}</p>{{end}}{{if $f.CVSS}}<p class="cvss-summary"><strong>CVSS vector:</strong> {{$f.CVSS.Vector}}. <strong>Scoring basis:</strong> {{cvssBrief $f.CVSS}}</p>{{end}}{{if $f.VerifiedEffect}}<p class="field-label">Verified bounded effect</p><p class="field-text">{{$f.VerifiedEffect}}.</p><p class="field-label">Broader exploitability</p><p class="field-text">{{if eq $f.ExploitabilityStatus "not_established"}}Not established beyond the approved bounded test{{else}}Not established beyond the source-described bounded effect; no broader exploitability is demonstrated{{end}}.</p>{{end}}<p class="field-label">Affected endpoint</p><p class="field-text">{{$f.Endpoint}}{{if $f.Parameter}} (parameter: {{$f.Parameter}}){{end}}</p><p class="field-label">Evidence / proof of observation</p><p class="field-text">{{$f.Evidence}}</p>{{if and (eq $f.Group "confirmed") (not $f.VerifiedEffect) (eq $f.ExploitabilityStatus "not_established") $f.Evidence}}<p class="field-label">Evidence and exploitability boundary</p><p class="field-text">The source classifies this finding as confirmed. The recorded evidence is limited to the stated assessment scope; broader exploitability has not been established.</p>{{end}}<p class="field-label">Impact and exploitability</p><p class="field-text">{{compactImpact $f}}</p><p class="field-label">Remediation</p><p class="field-text">{{$f.Remediation}}</p><div class="finding-tail">{{if $f.Limitations}}<p class="field-label">Verification limitations</p><p class="field-text fineprint">{{$f.Limitations}}</p>{{end}}<p class="fineprint">Confidence: {{human $f.Confidence}}. {{if $f.CWE}}{{cweLabel $f.CWE}}. {{end}}{{if $f.OWASP}}{{$f.OWASP}}. {{end}}Detailed evidence provenance is retained in the source JSON</p></div></article>{{else}}<p>No findings in the supplied reports.</p>{{end}}</section>
{{if .AdvisoryCandidates}}<section id="advisory-section"><h2>5. Runtime and component advisory applicability — not a verified target vulnerability</h2><p class="notice">The entries below reflect version-range or local component inventory evidence, not demonstrated target vulnerabilities. Published severity and CVSS describe the advisory, not confirmed impact on this scanned deployment. Confirm deployment identity, installed dependencies, patch status and relevant prerequisites before assigning target risk.</p>{{range $i,$a := .AdvisoryCandidates}}<article class="advisory-review"><div class="finding-number">Advisory A-{{printf "%02d" (add $i 1)}} | Original evidence: {{$a.Reference}}</div><h3>{{$a.Category}}</h3><p class="advisory-meta"><strong>Source status:</strong> {{human $a.Classification}} | <strong>Published severity:</strong> {{human $a.Severity}} | <strong>Target exploitability:</strong> Not established | <strong>CVSS:</strong> {{if $a.CVSS}}{{printf "%.1f" $a.CVSS.Score}} (v{{$a.CVSS.Version}}) — published advisory{{else}}Not scored{{end}}</p>{{if $a.CVSS}}<p><strong>Published CVSS evidence:</strong> {{$a.CVSS.Vector}}. Source: {{$a.CVSS.Source}}</p>{{end}}<p><strong>Advisory evidence:</strong> {{$a.Evidence}}</p>{{if $a.CWE}}<p><strong>CWE:</strong> {{cweLabel $a.CWE}} | <strong>OWASP:</strong> {{$a.OWASP}}</p>{{end}}<p><strong>Assessed target:</strong> {{$a.Endpoint}}</p>{{if $a.Limitations}}<p><strong>Unverified prerequisites:</strong> {{$a.Limitations}}</p>{{end}}<p><strong>Remediation guidance:</strong> {{$a.Remediation}}</p><p class="fineprint">This is an advisory applicability assessment; no exploit confirmation is implied.</p></article>{{end}}</section>{{end}}
{{if .NativeR2LabReviews}}<section id="r2-native-lab"><h2>R2. Independent native laboratory verification — not target exploitability</h2><p class="notice">This is a local, explicitly authorized PHP-FPM Docker experiment. Its memory-safety result belongs to the instrumented PHP test builds, not automatically to the scanned HTTP target.</p>{{range .NativeR2LabReviews}}<article class="advisory-review"><h3>PHP 8.3.36 affected versus PHP 8.3.37 fixed</h3><p><strong>Laboratory outcome:</strong> {{.Status}} | <strong>Diagnostic checks:</strong> {{.ChecksPassed}}/{{.ChecksTotal}} | <strong>Integrity-checked artifacts:</strong> {{.ArtifactsVerified}}/{{.ArtifactsTotal}}</p><p><strong>Observed effect:</strong> {{.ObservedEffect}}</p><p><strong>Acceptance manifest SHA-256:</strong> {{.ManifestSHA256}}</p><p><strong>Evidence location:</strong> {{.EvidenceDirectory}}</p><p class="fineprint"><strong>Limitations:</strong> {{.Limitations}}</p></article>{{end}}</section>{{end}}
{{if .R3Assessments}}<section id="r3-upload-assessment"><h3>File upload assessment (R3) — observed behavior</h3><p class="fineprint">The table preserves authorized upload workflow results and their evidence limitations. Accepted files, retrieved markers, and extension-policy controls are observations, not automatically confirmed vulnerabilities or arbitrary PHP execution.</p><table class="r3-ledger"><thead><tr><th>Workflow / source</th><th>Outcome</th><th>Evidence and assessment limits</th></tr></thead><tbody>{{range .R3Assessments}}<tr><td><strong>{{.Workflow}}</strong><span class="finding-location">{{if .Endpoint}}{{.Endpoint}}{{end}}{{if .Parameter}} | File input: {{.Parameter}}{{end}}</span>{{if .Authentication}}<span class="finding-location">{{human .Authentication}}{{if .SecurityLevel}} | Security level: {{.SecurityLevel}}{{end}}</span>{{else}}{{if .SecurityLevel}}<span class="finding-location">Security level: {{.SecurityLevel}}</span>{{end}}{{end}}</td><td>{{human .Outcome}} <span class="finding-location">{{.Outcome}}</span></td><td>{{if .Reason}}{{.Reason}}{{else}}No specific evidence reason recorded; inspect the source report before interpretation.{{end}}</td></tr>{{end}}</tbody></table><p class="fineprint">No additional uploads or HTTP requests were made while rendering this report. These rows do not change confirmed, potential or advisory counts.</p></section>{{end}}
{{if .AutomaticCoverage}}<section id="automatic-workflow-coverage"><h3>Automatic SQL and file-path workflow coverage (R6/R7)</h3><p class="fineprint">This table records installed workflow outcomes, including inapplicable or unassessed checks. A workflow observation is not independent proof of exploitability; the dedicated source-attested R6/R7 lab findings are listed above when established.</p><table><thead><tr><th>Workflow</th><th>Outcome</th><th>Reason / assessment limits</th></tr></thead><tbody>{{range .AutomaticCoverage}}<tr><td>{{.ID}}</td><td>{{human .Outcome}}</td><td>{{.Reason}}</td></tr>{{end}}</tbody></table>{{if .R7ParameterEvidence}}<p class="field-label">R7 file-parameter evidence (not unrestricted file access)</p><table><thead><tr><th>Endpoint and parameter</th><th>Classification</th><th>Evidence</th></tr></thead><tbody>{{range .R7ParameterEvidence}}<tr><td>{{.Endpoint}} ({{.Parameter}})</td><td>{{human .Classification}}</td><td>{{.Evidence}}</td></tr>{{end}}</tbody></table>{{end}}</section>{{end}}
<section id="conclusion"><h2>{{if .AdvisoryCandidates}}6{{else}}5{{end}}. Conclusion and remediation priorities</h2><p>Address confirmed issues according to business impact and validated evidence. Independently validate potential findings before asserting their exploitability or accepting a final risk rating. Retain source reports for reproducibility.</p><p class="notice">Observed technology disclosures, CVE applicability reviews, workflow outcomes and negative controls are supporting assessment data, not additional confirmed vulnerabilities.</p></section>
<section id="limitations"><h2>{{if .AdvisoryCandidates}}7{{else}}6{{end}}. Assessment limitations</h2><ul class="limitations">{{range .Limitations}}<li>{{.}}</li>{{end}}</ul></section>
<section class="appendix"><h2>Technical appendix (interactive HTML only)</h2><p class="muted">Raw observations and test outcomes are preserved here and in the source JSON, but excluded from the printable report.</p>
<details><summary>Observations ({{len .Observations}})</summary><table><thead><tr><th>Observation</th><th>Outcome</th><th>Evidence</th></tr></thead><tbody>{{range .NonFindings}}{{if eq .Group "observation"}}<tr><td>{{.Category}}<span class="finding-location">{{location .Endpoint .Parameter}}</span></td><td>{{.Classification}}</td><td>{{.Evidence}}</td></tr>{{end}}{{end}}</tbody></table></details>
<details><summary>Negative controls ({{len .NegativeControls}})</summary><table><tbody>{{range .NonFindings}}{{if eq .Group "negative_control"}}<tr><td>{{.Category}}<span class="finding-location">{{location .Endpoint .Parameter}}</span></td><td>{{.Classification}}</td><td>{{.Limitations}}</td></tr>{{end}}{{end}}</tbody></table></details>
<details><summary>Consolidated advisory applicability review ({{len .AdvisoryReview}})</summary><p class="muted">The number of contributing source reports is shown without exposing saved filenames. Full per-source identifiers are preserved in the machine-readable evidence summary.</p><table><thead><tr><th>Advisory</th><th>Version status</th><th>Exposure</th><th>Decision</th><th>Source count</th></tr></thead><tbody>{{range .AdvisoryReview}}<tr><td>{{.ID}}</td><td>{{.VersionStatus}}</td><td>{{.ExposureStatus}}</td><td>{{.Decision}}</td><td>{{len .Sources}}</td></tr>{{end}}</tbody></table></details>
<details><summary>Workflow execution ({{len .WorkflowOutcomes}})</summary><table><tbody>{{range .WorkflowOutcomes}}<tr><td>{{.ID}}</td><td>{{.Outcome}}</td><td>{{.Reason}}</td></tr>{{end}}</tbody></table></details>
<details><summary>Full CVSS scoring provenance (findings)</summary><p class="muted">These are the source-attributed scoring inputs. Conditional impact metrics are hypothetical and do not establish deployment risk. The printable edition shows a short interpretation while retaining the verified effect and limitations.</p><table class="cvss-ledger"><thead><tr><th>Finding</th><th>Scoring inputs and assumptions</th></tr></thead><tbody>{{range $i,$f := .Findings}}{{if $f.CVSS}}<tr><td>F-{{printf "%02d" (add $i 1)}}<span class="finding-location">{{$f.Category}}</span></td><td><strong>Score:</strong> {{printf "%.1f" $f.CVSS.Score}} (v{{$f.CVSS.Version}}) | <strong>Rating type:</strong> {{$f.CVSS.RatingType}}<p><strong>Vector:</strong> {{$f.CVSS.Vector}}</p><p><strong>Source:</strong> {{$f.CVSS.Source}}</p>{{if $f.CVSS.ObservedEvidence}}<p><strong>Observed basis:</strong> {{$f.CVSS.ObservedEvidence}}</p>{{end}}{{if $f.CVSS.Assumptions}}<p><strong>Assumed metrics:</strong> {{$f.CVSS.Assumptions}}</p>{{end}}</td></tr>{{end}}{{end}}</tbody></table></details>
<details><summary>SHA-256 evidence provenance</summary><table><tbody>{{range $i,$source := .Sources}}<tr><td>Evidence source {{add $i 1}}</td><td class="sourcehash">{{$source.SHA256}}</td></tr>{{end}}</tbody></table></details>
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
		Findings             []MatrixRow
		AdvisoryCandidates   []MatrixRow
		ApplicationPotential int
		NonFindings          []MatrixRow
		AutomaticCoverage    []WorkflowLedgerEntry
		R7ParameterEvidence  []EvidenceEntry
	}{UnifiedReport: r}
	view.Findings, view.AdvisoryCandidates, view.NonFindings, view.ApplicationPotential = reportPresentationRows(rows)
	for _, entry := range r.WorkflowOutcomes {
		switch entry.ID {
		case "generic-sql-get", "generic-sql-post", "generic-path-traversal", "fi-canary":
			view.AutomaticCoverage = append(view.AutomaticCoverage, entry)
		}
	}
	for _, entry := range append(append([]EvidenceEntry{}, r.Observations...), r.NegativeControls...) {
		if entry.Category == "Controlled path traversal" {
			view.R7ParameterEvidence = append(view.R7ParameterEvidence, entry)
		}
	}

	t, err := template.New("report").Funcs(template.FuncMap{
		"add":           func(a, b int) int { return a + b },
		"human":         humanAssessmentLabel,
		"location":      reportFindingLocation,
		"cweLabel":      cweLabel,
		"compactImpact": conciseFindingImpact,
		"cvssBrief":     conciseCVSSBasis,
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

// conciseCVSSBasis explains only the primary privilege and impact assumptions
// in the printed report. Full source, observed facts, and assumptions remain
// available in the interactive HTML appendix and unified JSON.
func conciseCVSSBasis(rating *CVSSRating) string {
	if rating == nil {
		return ""
	}
	if rating.RatingType != "conditional_scenario_not_verified_impact" {
		return "Source-attributed score; review the vector and supporting evidence against the deployment."
	}
	privileges := "Privilege requirement is a scenario assumption"
	switch {
	case strings.Contains(rating.Assumptions, "anonymous HTTP GET explicitly verified"):
		privileges = "PR:N supported by anonymous HTTP GET"
	case strings.Contains(rating.Assumptions, "no authentication configured"):
		privileges = "PR:N observed without configured scan authentication"
	case strings.Contains(rating.Assumptions, "owned session required"):
		privileges = "PR:L required by the owned lab session"
	case strings.Contains(rating.Vector, "/PR:L/"):
		privileges = "PR:L assumed, not validated in production"
	}
	impact := "security impact unverified"
	switch {
	case strings.Contains(rating.Vector, "/C:L/"):
		impact = "C:L impact hypothetical"
	case strings.Contains(rating.Vector, "/I:L/"):
		impact = "I:L impact hypothetical"
	case strings.Contains(rating.Vector, "/A:L"):
		impact = "A:L impact hypothetical"
	}
	return privileges + "; " + impact + ". Remaining metrics are scenario assumptions; see HTML appendix."
}
