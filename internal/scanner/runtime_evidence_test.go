package scanner

import (
 "net/http"
 "testing"
)

func TestRuntimeEvidenceScopedDisclosure(t *testing.T) {
 h := http.Header{"Content-Type": []string{"text/html"}}
 r := Response{URL:"http://localhost/phpinfo.php?secret=hidden", StatusCode:200, Header:h, Body:`<html>PHP Version 8.2.12 PHP Credits<table><tr><td class="e">Server API</td><td class="v">FPM/FastCGI</td></tr></table></html>`}
 got := runtimeEvidence(map[string]Response{"a":r,"b":r})
 if len(got)!=1 || got[0].SAPI!="fpm/fastcgi" || got[0].Endpoint!="http://localhost/phpinfo.php" { t.Fatalf("unexpected evidence: %+v",got) }
 r.StatusCode=403
 if len(runtimeEvidence(map[string]Response{"a":r}))!=0 { t.Fatal("blocked response cannot establish disclosure") }
 r.StatusCode=200; r.Body=`<tr><td>Server API</td><td>FPM/FastCGI</td></tr>`
 if len(runtimeEvidence(map[string]Response{"a":r}))!=0 { t.Fatal("generic markup cannot establish phpinfo disclosure") }
}

func TestV0998RuntimeConfigurationEvidence(t *testing.T) {
 body := `<tr><td>memory_limit</td><td>128M</td><td>256M</td></tr>
 <tr><td>session.upload_progress.enabled</td><td>On</td><td>Off</td></tr>
 <tr><td>session.upload_progress.cleanup</td><td>On</td><td>On</td></tr>
 <tr><td>session.upload_progress.cleanup</td><td>Off</td><td>Off</td></tr>
 <tr><td>file_uploads</td><td>SECRET_VALUE</td><td>On</td></tr>
 <tr><td>private_key</td><td>SECRET_VALUE</td><td>SECRET_VALUE</td></tr>`
 settings:=runtimeSettings(body)
 byName:=map[string]RuntimeSetting{}
 for _,s:=range settings {byName[s.Name]=s}
 if len(settings)!=8 || byName["memory_limit"].LocalValue!="128M" || byName["memory_limit"].MasterValue!="256M" {t.Fatalf("unexpected settings: %+v",settings)}
 if byName["session.upload_progress.enabled"].LocalValue!="on" || byName["session.upload_progress.enabled"].MasterValue!="off" {t.Fatal("expected local/master distinction")}
 if byName["session.upload_progress.cleanup"].Status!="inconclusive" || byName["file_uploads"].Status!="inconclusive" || byName["file_uploads"].LocalValue!="" {t.Fatal("invalid or conflicting values must not be emitted")}
 if byName["cgi.force_redirect"].Status!="not_assessed" {t.Fatal("missing setting is not observed")}
 if _,found:=byName["private_key"];found {t.Fatal("unexpected private data")}
}
