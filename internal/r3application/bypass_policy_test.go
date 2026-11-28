package r3application

import (
 "bytes"
 "context"
 "fmt"
 "image/png"
 "io"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
)

func approvedBypassSet() []BypassControl {
 return []BypassControl{
  {Technique:"mixed_case_script",Expected:"reject",RejectMarker:"not allowed"},
  {Technique:"double_extension",Expected:"observe",RejectMarker:"not allowed"},
  {Technique:"trailing_dot",Expected:"reject",RejectMarker:"not allowed"},
  {Technique:"mime_spoof",Expected:"reject",RejectMarker:"not allowed"},
  {Technique:"signature_mismatch",Expected:"observe",RejectMarker:"not allowed"},
 }
}

func TestBypassInertControlsEvidenceAndBudget(t *testing.T) {
 names:=map[string]bool{}
 requests:=0
 contents:=map[string][]byte{}
 server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  requests++
  if r.URL.Path=="/app/retrieve" || strings.HasPrefix(r.URL.Path,"/app/received/") {
   name:=strings.TrimPrefix(r.URL.Path,"/app/received/")
   data,ok:=contents[name]
   if !ok {http.NotFound(w,r);return}
   _,_=w.Write(data);return
  }
  if r.Method!=http.MethodPost || r.URL.RequestURI()!="/app/upload.php" {http.NotFound(w,r);return}
  if r.Header.Get("Cookie")!="PHPSESSID=test" {w.WriteHeader(401);return}
  if err:=r.ParseMultipartForm(8192);err!=nil {t.Error(err);w.WriteHeader(400);return}
  f,h,err:=r.FormFile("document");if err!=nil {t.Error(err);w.WriteHeader(400);return};defer f.Close()
  data,_:=io.ReadAll(f)
  if bytes.Contains(data,[]byte("<?php")) || bytes.Contains(data,[]byte("<script")) {t.Error("executable or script data submitted")}
  if names[h.Filename] {t.Error("filename reused")};names[h.Filename]=true
  if r.FormValue("submit")!="Upload" {t.Error("missing approved submit control")}
  if strings.HasSuffix(h.Filename,".php.png") {
    if _,err:=png.Decode(bytes.NewReader(data));err!=nil{t.Errorf("bad png: %v",err)}
    contents[h.Filename]=data
    fmt.Fprintf(w,"File moved to /uploads/%s",h.Filename)
  }else if strings.HasSuffix(h.Filename,".png") && r.MultipartForm.File["document"][0].Header.Get("Content-Type")=="image/png" {
    if _,err:=png.Decode(bytes.NewReader(data));err==nil {
        contents[h.Filename]=data
        fmt.Fprintf(w,"File moved to /uploads/%s",h.Filename)
    }else {fmt.Fprint(w,"File type not allowed")}
  }else {fmt.Fprint(w,"File extension not allowed")}
 }))
 defer server.Close()
 a:=Approval{Mode:Mode,AllowWriteTest:true,ActionURL:server.URL+"/app/upload.php",Parameter:"document",UploadProfile:"inert_png",AcceptMarker:"File moved to",RequireFilenameEcho:true,Fields:map[string]string{"submit":"Upload"},RetrievalURLTemplate:server.URL+"/app/received/{filename}",BypassControls:approvedBypassSet()}
 if err:=a.Validate(server.URL+"/app/");err!=nil {t.Fatal(err)}
 if a.PlannedRequests()!=12 {t.Fatalf("expected upper request budget 12, got %d",a.PlannedRequests())}
 for scan:=0;scan<2;scan++ {
  before:=requests
  got:=Execute(context.Background(),server.Client(),a,"PHPSESSID=test",nil)
  if !got.UploadAcceptance || !got.RetrievalObserved || len(got.ExtensionResults)!=5 {t.Fatalf("scan %d %+v",scan,got)}
  if got.Requests != requests-before {t.Fatalf("request accounting drift: result=%d observed=%d",got.Requests,requests-before)}
  if got.Requests > a.PlannedRequests() {t.Fatalf("budget exceeded: %+v",got)}
  expected:=[]string{"expected_rejection_observed","no_policy_conclusion","expected_rejection_observed","expected_rejection_observed","no_policy_conclusion"}
  for i,v:=range got.ExtensionResults {
   if v.Comparison!=expected[i] {t.Errorf("scan %d control %d: got %+v",scan,i,v)}
  }
  if got.ExtensionResults[1].Outcome!="bypass_acceptance_observed" || !got.ExtensionResults[1].RetrievalVerified {t.Fatalf("double-extension evidence missing: %+v",got.ExtensionResults[1])}
 }
 if len(names)!=12 {t.Fatalf("expected 12 unique files, got %d",len(names))}
}

func TestBypassUnexpectedAcceptanceNotAutoConfirmed(t *testing.T){
 server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if err:=r.ParseMultipartForm(2048);err!=nil{t.Error(err);return}
  files:=r.MultipartForm.File["file"]
  if len(files)!=1 {t.Fatal("file missing")}
  fmt.Fprintf(w,"File moved to /uploads/%s",files[0].Filename)
 }))
 defer server.Close()
 a:=Approval{Mode:Mode,AllowWriteTest:true,ActionURL:server.URL+"/upload",Parameter:"file",UploadProfile:"inert_png",AcceptMarker:"File moved to",RequireFilenameEcho:true,BypassControls:[]BypassControl{{Technique:"mixed_case_script",Expected:"reject",RejectMarker:"not allowed"}}}
 if err:=a.Validate(server.URL+"/");err!=nil{t.Fatal(err)}
 got:=Execute(context.Background(),server.Client(),a,"",nil)
 if len(got.ExtensionResults)!=1 || got.ExtensionResults[0].Comparison!="unexpected_acceptance_review" || got.ExtensionResults[0].RetrievalVerified {t.Fatalf("false confirmation boundary: %+v",got)}
}

func TestBypassConfigValidation(t *testing.T) {
 a:=Approval{Mode:Mode,AllowWriteTest:true,ActionURL:"https://test.invalid/app/upload",Parameter:"file",AcceptMarker:"Stored",RequireFilenameEcho:true,BypassControls:approvedBypassSet()}
 if err:=a.Validate("https://test.invalid/app/");err!=nil{t.Fatal(err)}
 cases:=[]struct{name string; change func(*Approval)}{
  {"not-approved",func(b *Approval){b.AllowWriteTest=false}},
  {"no-response-marker",func(b *Approval){b.AcceptMarker=""}},
  {"no-filename-echo",func(b *Approval){b.RequireFilenameEcho=false}},
  {"duplicate-technique",func(b *Approval){b.BypassControls[1]=b.BypassControls[0]}},
  {"unknown-technique",func(b *Approval){b.BypassControls[0].Technique="htaccess"}},
  {"bad-expectation",func(b *Approval){b.BypassControls[0].Expected="vulnerable"}},
  {"host-outside-scope",func(b *Approval){b.ActionURL="https://other.invalid/app/upload"}},
  {"reject-marker-collision",func(b *Approval){b.BypassControls[0].RejectMarker="Stored"}},
  {"too-many",func(b *Approval){b.BypassControls=append(b.BypassControls,BypassControl{Technique:"mixed_case_script",Expected:"reject"})}},
 }
 for _,tc:=range cases {t.Run(tc.name,func(t *testing.T){b:=a;b.BypassControls=append([]BypassControl(nil),a.BypassControls...);tc.change(&b);if err:=b.Validate("https://test.invalid/app/");err==nil{t.Fatal("accepted unsafe approval")}})}
}

func TestBypassStopsAfterAuthenticationRedirect(t *testing.T) {
 posts:=0
 server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  posts++
  if err:=r.ParseMultipartForm(2048);err!=nil{t.Error(err);return}
  files:=r.MultipartForm.File["file"]
  if len(files)!=1{t.Fatal("missing upload part")}
  if posts==1 {fmt.Fprintf(w,"Stored /uploads/%s",files[0].Filename);return}
  w.Header().Set("Location","/login")
  w.WriteHeader(302)
 }))
 defer server.Close()
 a:=Approval{Mode:Mode,AllowWriteTest:true,ActionURL:server.URL+"/upload",Parameter:"file",UploadProfile:"inert_png",AcceptMarker:"Stored",RequireFilenameEcho:true,BypassControls:approvedBypassSet()}
 if err:=a.Validate(server.URL+"/");err!=nil{t.Fatal(err)}
 got:=Execute(context.Background(),server.Client(),a,"",nil)
 if got.Requests!=2 || posts!=2 || len(got.ExtensionResults)!=1 || got.ExtensionResults[0].Comparison!="authentication_inconclusive" {t.Fatalf("unexpected authenticated continuation: %+v posts=%d",got,posts)}
}

func TestBypassRequiresAcceptedBaseline(t *testing.T){
 posts:=0
 server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){posts++;fmt.Fprint(w,"upload not accepted")}));defer server.Close()
 a:=Approval{Mode:Mode,AllowWriteTest:true,ActionURL:server.URL+"/upload",Parameter:"file",UploadProfile:"inert_png",AcceptMarker:"Stored",RequireFilenameEcho:true,BypassControls:approvedBypassSet()}
 if err:=a.Validate(server.URL+"/");err!=nil{t.Fatal(err)}
 got:=Execute(context.Background(),server.Client(),a,"",nil)
 if posts!=1 || got.Requests!=1 || len(got.ExtensionResults)!=0 {t.Fatalf("bypass ran without accepted baseline: %+v",got)}
}
