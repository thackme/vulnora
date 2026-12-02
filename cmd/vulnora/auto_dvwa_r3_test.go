package main

import (
    "bytes"
    "context"
    "fmt"
    "io"
    "net/http"
    "net/http/httptest"
    "strings"
    "testing"
    "time"

    "github.com/thackme/vulnora/internal/scanner"
)

func TestDVWAR3ApprovedLowHarmlessCanary(t *testing.T) {
    t.Setenv("VULNORA_R3_UPLOAD_APPROVED","YES")
    t.Setenv("VULNORA_DVWA_R3_TEST_COOKIE","PHPSESSID=fakefixture; security=low")
    uploads:=map[string][]byte{}
    var requests,posts int
    srv:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
        requests++
        if r.Header.Get("Cookie")!="PHPSESSID=fakefixture; security=low" {
            t.Errorf("missing approved lab cookie")
        }
        switch {
        case r.URL.Path=="/dvwa/security.php" && r.Method=="GET":
            fmt.Fprint(w,"<em>Username:</em> admin <em>Security Level:</em> low")
        case r.URL.Path=="/dvwa/vulnerabilities/upload/" && r.Method=="GET":
            fmt.Fprint(w,`<h1>Vulnerability: File Upload</h1>
                <form enctype="multipart/form-data" action="#" method="POST">
                <input type="hidden" name="MAX_FILE_SIZE" value="100000"/>
                <input name="uploaded" type="file"/>
                <input type="submit" name="Upload" value="Upload"/></form>`)
        case r.URL.Path=="/dvwa/vulnerabilities/upload/" && r.Method=="POST":
            posts++
            if err:=r.ParseMultipartForm(1024);err!=nil {t.Error(err);w.WriteHeader(400);return}
            file,h,err:=r.FormFile("uploaded")
            if err!=nil{t.Error(err);w.WriteHeader(400);return}
            defer file.Close()
            b,_:=io.ReadAll(file)
            if r.PostFormValue("Upload")!="Upload" || r.PostFormValue("MAX_FILE_SIZE")!="100000"{t.Error("missing DVWA upload controls")}
            if !strings.HasPrefix(h.Filename,"vulnora-r3-"){t.Error("unexpected filename")}
            uploads[h.Filename]=b
            fmt.Fprintf(w,"<pre>../../hackable/uploads/%s succesfully uploaded!</pre>",h.Filename)
        case strings.HasPrefix(r.URL.Path,"/dvwa/hackable/uploads/") && r.Method=="GET":
            name:=strings.TrimPrefix(r.URL.Path,"/dvwa/hackable/uploads/")
            b,ok:=uploads[name];if !ok {http.NotFound(w,r);return}
            if strings.HasSuffix(name,".php") {
                text:=string(b)
                if !strings.HasPrefix(text,"<?php echo '")||!strings.HasSuffix(text,"'; ?>"){t.Error("unsafe PHP payload");w.WriteHeader(400);return}
                fmt.Fprint(w,strings.TrimSuffix(strings.TrimPrefix(text,"<?php echo '"),"'; ?>"))
            }else {w.Write(b)}
        default:
            t.Errorf("unexpected path or method: %s %s",r.Method,r.URL.Path)
            http.NotFound(w,r)
        }
    }))
    defer srv.Close()
    plan:=autoDVWAPlan{Enabled:true,Security:"low",R3Upload:true}
    result:=verifyDVWAR3Upload(context.Background(),srv.URL+"/dvwa/","VULNORA_DVWA_R3_TEST_COOKIE",plan,2*time.Second)
    if !result.Confirmed || result.Outcome!="confirmed_bounded_php_upload_execution" || result.Requests!=7 || requests!=7 || posts!=2 {
        t.Fatalf("verification %+v requests=%d posts=%d",result,requests,posts)
    }
    var png,php int
    for name,b:=range uploads {
        if strings.HasSuffix(name,".png"){png++;if !bytes.HasPrefix(b,[]byte{137,80,78,71}){t.Fatal("PNG not inert")}}
        if strings.HasSuffix(name,".php"){php++;if !bytes.HasPrefix(b,[]byte("<?php echo 'VULNORA_R3_PROOF_")){t.Fatal("script not echo-only")}}
    }
    if png!=1||php!=1{t.Fatalf("unexpected files: %v",uploads)}
    rep:=scanner.Report{Target:srv.URL+"/dvwa/"}
    // This integration-level adapter is called with an approved plan.
    runAutomaticDVWAR3Upload(context.Background(),&rep,plan,"VULNORA_DVWA_R3_TEST_COOKIE",2*time.Second)
    if len(rep.Findings)!=1||rep.Findings[0].VulnerabilityID!="php.executable_upload"{
        t.Fatalf("R3 finding missing: %+v %+v",rep.Findings,rep.ParameterAssessments)
    }
}
func TestDVWAR3NeverUploadsWithoutExplicitApproval(t *testing.T){
    t.Setenv("VULNORA_R3_UPLOAD_APPROVED","")
    t.Setenv("VULNORA_DVWA_R3_TEST_COOKIE","PHPSESSID=fixture; security=low")
    var requests int
    srv:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){requests++;w.WriteHeader(200)}))
    defer srv.Close()
    plan:=autoDVWAPlan{Enabled:true,Security:"low",R3Upload:true}
    result:=verifyDVWAR3Upload(context.Background(),srv.URL+"/dvwa/","VULNORA_DVWA_R3_TEST_COOKIE",plan,2*time.Second)
    if requests!=0||result.Requests!=0||result.Outcome!="not_assessed"{t.Fatalf("unapproved R3 touched target: %+v",result)}
}
func TestDVWAR3JointReservationAndFallback(t *testing.T){
    t.Setenv("VULNORA_R3_UPLOAD_APPROVED","YES")
    t.Setenv("VULNORA_DVWA_R3_TEST_COOKIE","PHPSESSID=fixture; security=low")
    o:=autoDVWAOptions{
        Target:"http://192.168.28.130/dvwa/",Scope:"path",
        CookieEnv:"VULNORA_DVWA_R3_TEST_COOKIE",Active:true,Authorized:true,
        MaxRequests:240,MaxActiveRequests:80,Timeout:5*time.Second,BrowserXSS:true,
    }
    p:=selectAutomaticDVWA(o)
    if !p.Enabled||!p.BrowserXSS||!p.R8WeakID||!p.R3Upload||p.ReservedRequests()!=38{
        t.Fatalf("full combined plan unavailable: %+v",p)
    }
    // Dedicated checks need seven ordinary active requests after their reservation.
    o.MaxActiveRequests=44
    p=selectAutomaticDVWA(o)
    if !p.Enabled||!p.R8WeakID||p.R3Upload||p.ReservedRequests()!=31{
        t.Fatalf("R3 violated shared active reservation: %+v",p)
    }
    o.MaxActiveRequests=45
    p=selectAutomaticDVWA(o)
    if !p.R3Upload||p.ReservedRequests()!=38{t.Fatalf("R3 boundary refused: %+v",p)}
    o.MaxRequests=57
    p=selectAutomaticDVWA(o)
    if !p.Enabled||p.R3Upload{t.Fatalf("R3 violated overall request limit: %+v",p)}
    o.MaxRequests=58
    p=selectAutomaticDVWA(o)
    if !p.R3Upload{t.Fatalf("R3 exact HTTP budget boundary refused: %+v",p)}
    o.MaxActiveRequests=80
    o.MaxRequests=240
    o.BrowserXSS=false
    p=selectAutomaticDVWA(o)
    if !p.R8WeakID||!p.R3Upload||p.ReservedRequests()!=31{t.Fatalf("R3 with R8: %+v",p)}
    t.Setenv("VULNORA_R3_UPLOAD_APPROVED","")
    p=selectAutomaticDVWA(o)
    if p.R3Upload||p.ReservedRequests()!=24{t.Fatalf("unapproved R3 reserved requests: %+v",p)}
}
