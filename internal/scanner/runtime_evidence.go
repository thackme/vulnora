package scanner

import (
 "net/url"
 "html"
 "regexp"
 "sort"
 "strings"
)

// RuntimeEvidence describes disclosed configuration, not direct FastCGI reachability.
type RuntimeEvidence struct {
 Endpoint string `json:"endpoint"`
 SAPI string `json:"sapi"`
 Evidence string `json:"evidence"`
 PrerequisiteReview string `json:"prerequisite_review,omitempty"`
 Configuration []RuntimeSetting `json:"configuration,omitempty"`
 Reviews []RuntimeReview `json:"reviews,omitempty"`
}

// RuntimeSetting is restricted to non-secret settings disclosed in phpinfo.
// Missing, conflicting, or unrecognized values are not interpreted as disabled.
type RuntimeSetting struct {
 Name string `json:"name"`
 LocalValue string `json:"local_value,omitempty"`
 MasterValue string `json:"master_value,omitempty"`
 Status string `json:"status"`
 Interpretation string `json:"interpretation"`
}

var runtimeConfigRow = regexp.MustCompile(`(?is)<tr\b[^>]*>\s*<td\b[^>]*>\s*([a-z_.]+)\s*</td>\s*<td\b[^>]*>\s*([^<>]{1,64})\s*</td>\s*<td\b[^>]*>\s*([^<>]{1,64})\s*</td>\s*</tr>`)
var sizeValue = regexp.MustCompile(`^(?:-1|[0-9]{1,12}[KMG]?)$`)

func runtimeSettings(body string) []RuntimeSetting {
 specs := []struct{name, kind, meaning string}{
  {"memory_limit","size","Memory limit disclosure only; allocation failures and memory safety are not established."},
  {"file_uploads","bool","File upload configuration disclosure; upload endpoint behavior is not established."},
  {"post_max_size","size","Request body size policy disclosure; multipart processing behavior is not established."},
  {"upload_max_filesize","size","Upload size policy disclosure; file type validation is not established."},
  {"session.upload_progress.enabled","bool","Session upload progress configuration disclosure; unsafe state handling is not established."},
  {"session.upload_progress.cleanup","bool","Upload progress cleanup configuration disclosure; cross-request state reuse is not established."},
  {"cgi.force_redirect","bool","CGI redirect policy disclosure; reachable CGI argument handling is not established."},
  {"display_errors","bool","Error display configuration disclosure; sensitive output is not established."},
 }
 rows := map[string][][2]string{}
 for _, m := range runtimeConfigRow.FindAllStringSubmatch(body,-1) {
  name := strings.ToLower(m[1])
  a,b := strings.TrimSpace(html.UnescapeString(m[2])),strings.TrimSpace(html.UnescapeString(m[3]))
  rows[name]=append(rows[name],[2]string{a,b})
 }
 out:=make([]RuntimeSetting,0,len(specs))
 for _, spec:=range specs {
  entry:=RuntimeSetting{Name:spec.name,Status:"not_assessed",Interpretation:spec.meaning}
  values:=rows[spec.name]
  if len(values)==1 {
   normalize:=func(v string) (string,bool) {
    v=strings.ToUpper(v)
    if spec.kind=="size" {return v,sizeValue.MatchString(v)}
    switch v {case "ON","1","TRUE":return "on",true; case "OFF","0","FALSE":return "off",true}
    return "",false
   }
   a,okA:=normalize(values[0][0]); b,okB:=normalize(values[0][1])
   if okA && okB {entry.Status="observed"; entry.LocalValue=a; entry.MasterValue=b} else {entry.Status="inconclusive"}
  } else if len(values)>1 {entry.Status="inconclusive"}
  if entry.Status=="observed" {
   switch entry.Name {
   case "file_uploads":
    if entry.LocalValue=="on" { entry.Interpretation += " Enabled configuration warrants review of authorized upload endpoints; no upload is performed by this check." } else {entry.Interpretation += " Disabled in this disclosed context; other contexts may differ."}
   case "display_errors":
    if entry.LocalValue=="on" {entry.Interpretation += " Review production error-display policy and private logging."}
   case "session.upload_progress.cleanup":
    if entry.LocalValue=="off" {entry.Interpretation += " Review session cleanup policy; stale worker state is not demonstrated."}
   }
  }
  out=append(out,entry)
 }
 return out
}

var sapiRow = regexp.MustCompile(`(?is)<tr\b[^>]*>\s*<td\b[^>]*>\s*Server API\s*</td>\s*<td\b[^>]*>\s*(FPM/FastCGI|CGI/FastCGI|Apache 2\.0 Handler|Built-in HTTP server|Command Line Interface)\s*</td>\s*</tr>`)

func runtimeEvidence(responses map[string]Response) []RuntimeEvidence {
 out := []RuntimeEvidence{}
 seen := map[string]bool{}
 for _, r := range responses {
  if len(verifyPHPInfo(r)) == 0 { continue }
  match := sapiRow.FindStringSubmatch(r.Body)
  if len(match) != 2 { continue }
  u, err := url.Parse(r.URL); if err != nil { continue }
  u.RawQuery = ""; u.Fragment = ""; u.User = nil
  sapi := strings.ToLower(match[1]); key := u.String()+"|"+sapi
  if seen[key] { continue }; seen[key] = true
  review := "CGI/FastCGI deployment not indicated by disclosed SAPI; other deployments and runtime conditions remain unverified."
  if sapi == "fpm/fastcgi" || sapi == "cgi/fastcgi" { review = "CGI/FastCGI deployment indicated by disclosed SAPI; direct reachability, argument handling and vulnerable runtime conditions remain unverified." }
  settings := runtimeSettings(r.Body)
  out = append(out, RuntimeEvidence{Endpoint:u.String(), SAPI:sapi, Evidence:"phpinfo-style response disclosed Server API: "+sapi, PrerequisiteReview:review, Configuration:settings, Reviews:runtimeReviews(settings)})
 }
 sort.Slice(out,func(i,j int)bool { if out[i].Endpoint==out[j].Endpoint {return out[i].SAPI<out[j].SAPI}; return out[i].Endpoint<out[j].Endpoint })
 return out
}
