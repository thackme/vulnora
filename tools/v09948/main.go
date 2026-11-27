// v09948 performs two independent, conservative checks: bounded localhost live
// dependency execution and mentor R1-R9 evidence coverage reconciliation.
package main

import (
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "io"
 "net"
 "net/http"
 "net/url"
 "os"
 "path/filepath"
 "strings"
 "time"
)

type Check struct { ID string `json:"id"`; Requirement string `json:"requirement"`; Status string `json:"status"`; Detail string `json:"detail"`; HTTPRequests int `json:"http_requests"` }
type CoverageInput struct { Version string `json:"version"`; Scope string `json:"scope"`; Target string `json:"target"`; Decision string `json:"decision"`; Requests int `json:"requests"`; MaxRequests int `json:"max_requests"`; Checks []Check `json:"checks"`; Limitations []string `json:"limitations"` }
type ScopeEntry struct { ID string `json:"id"`; Status string `json:"status"` }
type ScopeInput struct { Schema int `json:"schema_version"`; Entries []ScopeEntry `json:"entries"` }
type EvidenceHash struct { Path string `json:"path"`; SHA256 string `json:"sha256"` }
type ChainStep struct { ID string `json:"id"`; Status string `json:"status"`; Requests int `json:"requests"`; Evidence string `json:"evidence"` }
type Area struct { ID string `json:"id"`; FixtureChecks int `json:"fixture_checks"`; FixtureStatus string `json:"fixture_status"`; V1ContractStatus string `json:"v1_contract_status"`; Acceptance string `json:"acceptance"` }
type Report struct { SchemaVersion int `json:"schema_version"`; Decision string `json:"decision"`; Scope string `json:"scope"`; Inputs []EvidenceHash `json:"input_hashes"`; LiveChain []ChainStep `json:"live_chain"`; LiveRequests int `json:"live_requests"`; MaxRequests int `json:"max_requests"`; Areas []Area `json:"areas"`; Pending []string `json:"pending"` }

func readJSON(path string, dst any) (EvidenceHash,error) {
 b,err:=os.ReadFile(path); if err!=nil{return EvidenceHash{},err}
 dec:=json.NewDecoder(strings.NewReader(string(b))); dec.DisallowUnknownFields()
 if err=dec.Decode(dst);err!=nil{return EvidenceHash{},fmt.Errorf("%s: %w",path,err)}
 var tail any; if err=dec.Decode(&tail);!errors.Is(err,io.EOF){return EvidenceHash{},fmt.Errorf("%s: trailing JSON or invalid data",path)}
 h:=sha256.Sum256(b);return EvidenceHash{filepath.Base(path),hex.EncodeToString(h[:])},nil
}
func coverage(c CoverageInput, s ScopeInput)([]Area,error){
 if c.Decision!="passed_scoped"||c.Scope!="purpose_built_local_php_fixture_only"||c.Requests!=22||c.MaxRequests!=22||len(c.Checks)!=9||len(c.Limitations)==0||s.Schema!=1{return nil,errors.New("untrusted or incomplete coverage evidence")}
 valid:=map[string]bool{"R1":true,"R2":true,"R3":true,"R4":true,"R5":true,"R6":true,"R7":true,"R8":true,"R9":true}
 expected:=map[string]string{"R2_runtime_prerequisite":"R2","R3_public_upload_control":"R3","R3_private_upload_control":"R3","R3_php_execution_control":"R3","R3_php_rejection_control":"R3","R4_positive_negative":"R4","R7_outside_root_marker":"R7","R8_anonymous_controls":"R8","R8_authenticated_controls":"R8"}
 count:=map[string]int{}; seenChecks:=map[string]bool{};total:=0
 for _,ch:=range c.Checks {if !valid[ch.Requirement]||expected[ch.ID]!=ch.Requirement||seenChecks[ch.ID]||ch.Status!="passed"||ch.HTTPRequests<=0 {return nil,fmt.Errorf("unexpected, duplicate or failed check %q",ch.ID)};seenChecks[ch.ID]=true;count[ch.Requirement]++;total+=ch.HTTPRequests}
 if total!=22{return nil,errors.New("request accounting mismatch")}
 statuses:=map[string]string{};for _,entry:=range s.Entries {if valid[entry.ID]{if _,exists:=statuses[entry.ID];exists{return nil,fmt.Errorf("duplicate scope entry %s",entry.ID)};statuses[entry.ID]=entry.Status}}
 result:=[]Area{};for i:=1;i<=9;i++ {id:=fmt.Sprintf("R%d",i);if _,ok:=statuses[id];!ok{return nil,fmt.Errorf("missing v1 contract entry %s",id)};status:="no_fixture_evidence";if count[id]>0 {status="passed_scoped"};result=append(result,Area{id,count[id],status,statuses[id],"review_required"})}
 return result,nil
}
func localhost(base string) error {u,err:=url.Parse(base);if err!=nil||u.Scheme!="http"||u.User!=nil||u.RawQuery!=""||u.Fragment!=""||u.Path!=""{return errors.New("only plain HTTP localhost origin is permitted")}; h:=u.Hostname();ip:=net.ParseIP(h);if h!="localhost"&&(ip==nil||!ip.IsLoopback()){return errors.New("non-loopback target rejected")};if u.Port()==""{return errors.New("explicit local port required")};return nil}
func live(base string,authorize bool)([]ChainStep,int,error){
 if !authorize {return nil,0,errors.New("explicit -authorize-lab required")};if err:=localhost(base);err!=nil{return nil,0,err}
 client:=&http.Client{Timeout:4*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 steps:=[]ChainStep{}; requests:=0
 get:=func(v string)(int,string,http.Header,error){if requests>=4{return 0,"",nil,errors.New("budget exceeded")};u:=base+"/chain.php?value="+url.QueryEscape(v);requests++;resp,err:=client.Get(u);if err!=nil{return 0,"",nil,err};defer resp.Body.Close();b,err:=io.ReadAll(io.LimitReader(resp.Body,4097));if err!=nil{return 0,"",nil,err};if len(b)>4096{return 0,"",nil,errors.New("response too large")};return resp.StatusCode,string(b),resp.Header,nil}
 statusA,a,_,err:=get("ALPHA48");if err!=nil{return nil,requests,err};statusB,b,_,err:=get("BETA48");if err!=nil{return nil,requests,err};statusRepeat,rep,_,err:=get("ALPHA48");if err!=nil{return nil,requests,err}
 observed:=statusA==200&&statusB==200&&statusRepeat==200&&a==rep&&a!=b&&strings.Contains(a,"ALPHA48")&&strings.Contains(b,"BETA48")
 first:="not_observed";if observed{first="observed"};steps=append(steps,ChainStep{"compare_response",first,3,"live bounded GET comparison; repeatable input-dependent difference, not vulnerability confirmation"})
 if !observed {steps=append(steps,ChainStep{"header_review","skipped_dependency",0,"comparison prerequisite not met; no HTTP request sent"});return steps,requests,nil}
 code,_,headers,err:=get("ALPHA48");if err!=nil{return nil,requests,err};if code!=200{return nil,requests,fmt.Errorf("header step unexpected status %d",code)}
 steps=append(steps,ChainStep{"header_review","observed",1,"live response header observation; no security weakness inferred from header values"});_ = headers
 return steps,requests,nil
}
func run(base,coveragePath,scopePath string,authorize bool)(Report,error){out:=Report{SchemaVersion:1,Decision:"review_required",Scope:"local_lab_live_chain_and_offline_coverage_audit",MaxRequests:4,Pending:[]string{"Live chaining is limited to the fixed two-step localhost fixture; generalized multi-vulnerability execution still needs independent validation","R1-R9 evidence does not establish real-deployment coverage, and missing fixture areas require separate tests","R2 native-state, CGI argument applicability and human severity/mentor acceptance remain pending"}}
 var c CoverageInput;h,err:=readJSON(coveragePath,&c);if err!=nil{return out,err};out.Inputs=append(out.Inputs,h)
 // The full contract contains more fields; decode the subset without accepting malformed JSON.
 b,err:=os.ReadFile(scopePath);if err!=nil{return out,err};var s ScopeInput;if err=json.Unmarshal(b,&s);err!=nil{return out,err};var x any;if err=json.Unmarshal(b,&x);err!=nil{return out,err};hh:=sha256.Sum256(b);out.Inputs=append(out.Inputs,EvidenceHash{filepath.Base(scopePath),hex.EncodeToString(hh[:])})
 out.Areas,err=coverage(c,s);if err!=nil{return out,err}
 out.LiveChain,out.LiveRequests,err=live(base,authorize);if err!=nil{return out,err}
 return out,nil
}
func main(){base:=flag.String("base","http://127.0.0.1:18102","fixed local fixture origin");cv:=flag.String("coverage","coverage-v09937-phase4.json","existing PHP coverage evidence");scope:=flag.String("scope","release/v1-scope.json","mentor and planning requirements contract");auth:=flag.Bool("authorize-lab",false,"explicitly approve four bounded localhost GETs");out:=flag.String("output","v09948-dual-report.json","output report");flag.Parse();r,err:=run(*base,*cv,*scope,*auth);if err!=nil{fmt.Fprintln(os.Stderr,"v0.99.48 rejected:",err);os.Exit(1)};b,_:=json.MarshalIndent(r,"","  ");if err=os.WriteFile(*out,append(b,'\n'),0600);err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)};fmt.Printf("v0.99.48 dual review: %s (%d live steps, %d/%d requests; %d coverage areas); %s\n",r.Decision,len(r.LiveChain),r.LiveRequests,r.MaxRequests,len(r.Areas),*out)}
