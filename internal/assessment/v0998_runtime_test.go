package assessment

import "testing"

func TestV0998RuntimeSettingsDoNotPromoteFindings(t *testing.T) {
 p:=testReport(t,t.TempDir(),"runtime.json",`{"target":"http://localhost/","status":"completed","php_runtime_evidence":[{"endpoint":"http://localhost/phpinfo.php","sapi":"fpm/fastcgi","evidence":"SAPI disclosed","configuration":[{"name":"memory_limit","local_value":"128M","master_value":"128M","status":"observed","interpretation":"Configuration only"},{"name":"file_uploads","status":"not_assessed"}]}]}`)
 r,err:=BuildUnifiedReport([]string{p},"")
 if err!=nil {t.Fatal(err)}
 if len(r.Confirmed)!=0 || len(r.Potential)!=0 || len(r.NegativeControls)!=0 {t.Fatalf("configuration promoted: %+v",r.Summary)}
 if len(r.Observations)<3 {t.Fatalf("missing observations: %+v",r.Summary)}
}
