package main

// Fixed, approval-gated DVWA Low R3 canary. This is not a generic upload
// operation. Exactly seven scoped requests are permitted, including both
// authenticated security-level guards. All submitted files are harmless, and
// uploaded files may persist until the lab owner removes them.
import (
    "bytes"
    "context"
    "crypto/rand"
    "encoding/base64"
    "encoding/hex"
    "fmt"
    "io"
    "mime/multipart"
    "net"
    "net/http"
    "net/url"
    "os"
    "regexp"
    "strings"
    "time"

    "github.com/thackme/vulnora/internal/scanner"
)

const dvwaR3ReservedRequests = 7
const dvwaR3Workflow = "dvwa-automatic-r3-upload"

var dvwaR3Tags = regexp.MustCompile(`(?s)<[^>]*>`)

type dvwaR3Result struct {
    Outcome string
    Reason string
    Requests int
    Confirmed bool
}

func dvwaR3Approval() bool {
    return os.Getenv("VULNORA_R3_UPLOAD_APPROVED") == "YES"
}

func dvwaR3Eligible(target, cookieEnv string, plan autoDVWAPlan) bool {
    u, err := url.Parse(target)
    if err != nil || u == nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/dvwa/" {
        return false
    }
    ip := net.ParseIP(u.Hostname())
    if ip == nil || ip.To4() == nil || (!ip.IsPrivate() && !ip.IsLoopback()) ||
        (u.Port() != "" && u.Port() != "80" && u.Port() != "8080" && !ip.IsLoopback()) {
        return false
    }
    level, ok := parseDVWASecurityCookie(os.Getenv(cookieEnv))
    return ok && level == "low" && plan.Enabled && plan.Security == "low" && plan.R3Upload && dvwaR3Approval()
}

func dvwaR3SecurityVerified(body []byte) bool {
    plain := strings.ToLower(strings.Join(strings.Fields(dvwaR3Tags.ReplaceAllString(string(body), " ")), " "))
    return strings.Contains(plain, "security level: low") && strings.Contains(plain, "username:")
}

func dvwaR3FormVerified(body []byte) bool {
    text := strings.ToLower(string(body))
    // Fail closed if the form shape deviates from DVWA's fixed Low fixture.
    return strings.Contains(text, "vulnerability: file upload") &&
        strings.Contains(text, "multipart/form-data") &&
        (strings.Contains(text, "name=\"uploaded\"") || strings.Contains(text, "name='uploaded'")) &&
        (strings.Contains(text, "name=\"upload\"") || strings.Contains(text, "name='upload'")) &&
        (strings.Contains(text, "name=\"max_file_size\"") || strings.Contains(text, "name='max_file_size'"))
}

func dvwaR3UploadAccepted(body []byte, filename string) bool {
    text := strings.ToLower(string(body))
    // The Low fixture deliberately spells "succesfully" with one s.
    return strings.Contains(text, strings.ToLower(filename)) && strings.Contains(text, "succesfully uploaded!")
}

func verifyDVWAR3Upload(ctx context.Context, target, cookieEnv string, plan autoDVWAPlan, timeout time.Duration) dvwaR3Result {
    r := dvwaR3Result{Outcome:"inconclusive",Reason:"DVWA R3 preconditions or verification incomplete"}
    if !dvwaR3Eligible(target, cookieEnv, plan) || timeout < time.Second || timeout > 15*time.Second {
        r.Outcome="not_assessed"
        r.Reason="DVWA R3 requires exact authorized private /dvwa/ Low lab, valid session cookie and VULNORA_R3_UPLOAD_APPROVED=YES"
        return r
    }
    rawCookie:=os.Getenv(cookieEnv)
    if strings.ContainsAny(rawCookie, "\r\n") {return r}
    u,_:=url.Parse(target)
    securityURL:=u.ResolveReference(&url.URL{Path:"/dvwa/security.php"}).String()
    formURL:=u.ResolveReference(&url.URL{Path:"/dvwa/vulnerabilities/upload/"}).String()
    client:=&http.Client{
        Timeout:timeout,
        Transport:&http.Transport{Proxy:nil,DisableKeepAlives:true},
        CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse},
    }
    request:=func(method,urlStr,contentType string,body io.Reader)(int,[]byte,error){
        if r.Requests>=dvwaR3ReservedRequests {return 0,nil,fmt.Errorf("DVWA R3 hard request cap reached")}
        requestURL,err:=url.Parse(urlStr)
        if err!=nil || requestURL.Scheme!=u.Scheme || requestURL.Host!=u.Host ||
            !strings.HasPrefix(requestURL.EscapedPath(),"/dvwa/") ||
            requestURL.RawQuery!="" || requestURL.User!=nil {
            return 0,nil,fmt.Errorf("DVWA R3 request outside fixed scope")
        }
        req,err:=http.NewRequestWithContext(ctx,method,urlStr,body)
        if err!=nil{return 0,nil,err}
        req.Header.Set("Cookie",rawCookie)
        if contentType!=""{req.Header.Set("Content-Type",contentType)}
        r.Requests++
        res,err:=client.Do(req)
        if err!=nil{return 0,nil,err}
        defer res.Body.Close()
        payload,err:=io.ReadAll(io.LimitReader(res.Body,524289))
        if err!=nil || len(payload)>524288{return 0,nil,fmt.Errorf("DVWA R3 bounded response too large or unreadable")}
        return res.StatusCode,payload,nil
    }
    if status,body,err:=request("GET",securityURL,"",nil);err!=nil||status!=200||!dvwaR3SecurityVerified(body){
        r.Reason="DVWA R3 initial authenticated Low security guard failed";return r
    }
    if status,body,err:=request("GET",formURL,"",nil);err!=nil||status!=200||!dvwaR3FormVerified(body){
        r.Reason="DVWA R3 fixed multipart upload form not verified; no files sent";return r
    }

    var nonce [12]byte
    if _,err:=rand.Read(nonce[:]);err!=nil {r.Reason="random canary generation failed";return r}
    stamp:=hex.EncodeToString(nonce[:])
    pngName:="vulnora-r3-"+stamp+".png"
    phpName:="vulnora-r3-"+stamp+".php"
    png,err:=base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGNgYGAAAAAEAAH2FzhVAAAAAElFTkSuQmCC")
    if err!=nil{return r}
    // A fixed echo-only PHP expression is the sole executable control:
    // no command execution, file access, networking, user inputs or secrets.
    marker:="VULNORA_R3_PROOF_"+stamp
    php:=[]byte("<?php echo '"+marker+"'; ?>")

    upload:=func(name,typ string,payload []byte)(bool,error){
        var b bytes.Buffer
        w:=multipart.NewWriter(&b)
        if err:=w.WriteField("MAX_FILE_SIZE","100000");err!=nil{return false,err}
        if err:=w.WriteField("Upload","Upload");err!=nil{return false,err}
        header,err:=w.CreateFormFile("uploaded",name)
        if err!=nil{return false,err}
        if _,err:=header.Write(payload);err!=nil{return false,err}
        if err:=w.Close();err!=nil{return false,err}
        status,response,err:=request("POST",formURL,w.FormDataContentType(),&b)
        return err==nil && status==200 && dvwaR3UploadAccepted(response,name),err
    }
    accepted,err:=upload(pngName,"image/png",png)
    if err!=nil || !accepted {
        r.Reason="DVWA R3 benign image positive upload was not accepted";return r
    }
    uploadedURL:=func(name string) string {
        return u.ResolveReference(&url.URL{Path:"/dvwa/hackable/uploads/"+name}).String()
    }
    status,imageBody,err:=request("GET",uploadedURL(pngName),"",nil)
    if err!=nil || status!=200 || !bytes.Equal(imageBody,png){
        r.Reason="DVWA R3 positive image upload could not be retrieved with exact bytes";return r
    }
    phpAccepted,err:=upload(phpName,"application/octet-stream",php)
    if err!=nil{
        r.Reason="DVWA R3 PHP-extension inert canary submission failed";return r
    }
    if !phpAccepted{
        r.Outcome="not_observed"
        r.Reason="DVWA R3 benign PNG accepted and retrieved, PHP-extension echo-only canary rejected or acceptance unverified"
        // Final security guard is still required before any policy conclusion.
    }
    status,phpBody,err:=request("GET",uploadedURL(phpName),"",nil)
    executed:=err==nil && status==200 && string(bytes.TrimSpace(phpBody))==marker
    if phpAccepted && executed {
        r.Outcome="confirmed_bounded_php_upload_execution"
        r.Reason="independent benign PNG acceptance/retrieval and echo-only PHP canary execution verified; no shell or arbitrary commands"
        r.Confirmed=true
    } else if phpAccepted {
        r.Outcome="upload_acceptance_observed"
        r.Reason="PHP-extension canary accepted, but isolated PHP execution marker not observed; execution remains unverified"
    }
    if status,body,err:=request("GET",securityURL,"",nil);err!=nil||status!=200||!dvwaR3SecurityVerified(body) {
        r.Outcome="inconclusive"
        r.Reason="DVWA R3 final security/authentication guard failed; no upload policy finding"
        r.Confirmed=false
    }
    return r
}

func appendAutoDVWAR3NotAssessed(report *scanner.Report,reason string){
    report.ParameterAssessments=append(report.ParameterAssessments,scanner.ParameterAssessment{
        Workflow:dvwaR3Workflow,Method:"POST",URL:report.Target+"vulnerabilities/upload/",
        Parameter:"uploaded",Outcome:"not_assessed",Reason:reason,
    })
    report.Stats.WorkflowsSkipped++
}

func runAutomaticDVWAR3Upload(ctx context.Context,report *scanner.Report,plan autoDVWAPlan,cookieEnv string,timeout time.Duration){
    if !plan.R3Upload {
        reason:="DVWA R3 needs explicit VULNORA_R3_UPLOAD_APPROVED=YES and verified Low session; no file uploads sent"
        if dvwaR3Approval() && plan.Security=="low" {
            reason="DVWA R3 upload not reserved: insufficient remaining approved HTTP/active-request budget"
        }
        appendAutoDVWAR3NotAssessed(report,reason)
        return
    }
    result:=verifyDVWAR3Upload(ctx,report.Target,cookieEnv,plan,timeout)
    report.Stats.RequestsTotal+=result.Requests
    report.Stats.ActiveRequests+=result.Requests
    report.Stats.WorkflowRequests+=result.Requests
    // The fixed sequence has up to five GETs, two POSTs. Count GETs
    // by the known stage count only after all requests completed.
    // All seven requests are bounded active operations, irrespective of verb.
    if result.Requests>0{report.Stats.WorkflowsExecuted++}else{report.Stats.WorkflowsSkipped++}
    report.ParameterAssessments=append(report.ParameterAssessments,scanner.ParameterAssessment{
        Workflow:dvwaR3Workflow,Method:"POST",URL:report.Target+"vulnerabilities/upload/",
        Parameter:"uploaded",Outcome:result.Outcome,Reason:result.Reason,
    })
    if result.Confirmed {
        report.Findings=append(report.Findings,scanner.Finding{
            Kind:"finding",RuleID:dvwaR3Workflow,VulnerabilityID:"php.executable_upload",
            Name:"Bounded PHP upload execution in authorized DVWA Low lab",
            Severity:"high",Status:"confirmed",URL:report.Target+"vulnerabilities/upload/",
            Parameter:"uploaded",
            Evidence:"Unique inert image uploaded and retrieved byte-identically; separately approved echo-only PHP canary produced its exact nonce when retrieved from fixed DVWA upload location; authenticated Low pre/postflight passed",
            VerifiedEffect:"Fixed echo-only PHP canary executed after authenticated upload; no command, file read, arbitrary code or remote access attempted",
            ExploitabilityStatus:"bounded_effect_verified",
            CVSSNotScoredReason:"Only approved harmless PHP echo canary execution demonstrated in isolated training lab; broader impact not tested",
            Description:"DVWA Low permits a controlled PHP file upload and subsequent server-side execution in its fixed training upload directory. Files may remain until manually removed.",
            Remediation:"Deny executable extensions, verify server-side MIME and content, store uploads outside executable webroots and disable script execution in upload directories.",
        })
    } else if result.Outcome=="upload_acceptance_observed" {
        report.Observations=append(report.Observations,scanner.Finding{
            Kind:"observation",RuleID:dvwaR3Workflow,
            Name:"DVWA PHP-extension upload accepted without execution proof",Severity:"info",Status:"observed",
            URL:report.Target+"vulnerabilities/upload/",Parameter:"uploaded",
            Evidence:"Unique benign image accepted/retrieved and inert PHP-extension canary accepted; execution marker not demonstrated",
            Description:"Acceptance alone does not establish executable upload.",Remediation:"Enforce allowed upload types and disable script execution in upload storage.",
        })
    }
}
