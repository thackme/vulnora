package main

import (
    "fmt"
    "strings"
)

// Command Center surfaces every supported core and advanced command without
// inventing alternate scan implementations. The actual CLI command retains
// its own flag validation, explicit authorization gates, and request budgets.
type cliCommand struct { name, detail, syntax string }
type cliCommandGroup struct { name string; commands []cliCommand }

func cliCommandGroups() []cliCommandGroup {
    return []cliCommandGroup{
        {"SCANNING & DISCOVERY", []cliCommand{
            {"scan","Automatic PHP crawl and active workflow assessment","scan -u URL -scope path [-active -authorize-lab] -max-requests 120 -output report.json"},
            {"list","Browse categorized vulnerability workflows with exact IDs and legacy checks","list [-details] [-legacy-only]"},
            {"plan","Inspect validated workflow IDs, operators and prerequisites (offline)","plan [-workflow-ids ID]"},
            {"readiness","Check profile readiness (offline)","readiness -profile FILE"},
            {"preflight","Validate bounded profile and target prerequisites","preflight -profile FILE -u URL -active"},
            {"assessment-plan","Generate a profile-based assessment plan","assessment-plan -profile FILE -u URL"},
            {"binding-map","Map discovered bindings to profile","binding-map -profile FILE -report REPORT.json"},
            {"assessment-reconcile","Reconcile planned checks with report outcomes","assessment-reconcile -plan PLAN.json -report REPORT.json"},
        }},
        {"DVWA & AUTHENTICATION LABS", []cliCommand{
            {"dvwa-command-post","Bounded command input comparison","dvwa-command-post -u PRIVATE_DVWA_URL -expected-security low -cookie-env ENV -active -authorize-lab"},
            {"dvwa-xss-reflect","Inert XSS reflection checks","dvwa-xss-reflect -u PRIVATE_DVWA_URL -expected-security low -cookie-env ENV -active -authorize-lab"},
            {"dvwa-sql-confirm","Bounded SQL differential confirmation","dvwa-sql-confirm -u PRIVATE_DVWA_URL -expected-security low -cookie-env ENV -active -authorize-lab"},
            {"dvwa-sql-compare","Compare DVWA SQL behavior","dvwa-sql-compare -u PRIVATE_DVWA_URL -expected-security low -cookie-env ENV -active -authorize-lab"},
            {"dvwa-r8-authz","Private DVWA authorization controls","dvwa-r8-authz -u PRIVATE_DVWA_URL -nonadmin-cookie-env ENV -active -authorize-lab"},
            {"auth-workflow","Run a reviewed authenticated workflow","auth-workflow -config FILE -active -authorize-lab"},
            {"auth-discover","Discover authenticated entry points","auth-discover -u PRIVATE_URL -login-url URL -verify-url URL -authorize-lab"},
            {"auth-sql-check","Bounded authenticated SQL check","auth-sql-check -u PRIVATE_URL -login-url URL -verify-url URL -sql-endpoint URL -active -authorize-lab"},
        }},
        {"INPUT ANALYSIS & WORKFLOW ENGINE", []cliCommand{
            {"input-inventory","Extract sanitized inputs from scan JSON","input-inventory -report SCAN.json -output inventory.json"},
            {"input-plan","Create a non-executable input plan","input-plan -inventory INVENTORY.json -output plan.json"},
            {"request-templates","Create or validate request templates","request-templates -inventory INVENTORY.json -plan PLAN.json -output templates.json"},
            {"request-prepare","Prepare reviewed requests offline","request-prepare -templates TEMPLATES.json -output review.json"},
            {"request-compose","Compose workflow candidates offline","request-compose -inventory INVENTORY.json -templates TEMPLATES.json -baseline VALUE -changed VALUE -out-dir DIR"},
            {"request-workflow","Plan or run a bounded reviewed workflow","request-workflow -config WORKFLOW.json -plan"},
            {"request-header-templates","Create header observation templates","request-header-templates -templates TEMPLATES.json -form-id ID -output FILE"},
            {"request-operation","Execute an approved registered operation","request-operation -templates TEMPLATES.json -form-id ID -operation response.compare -baseline VALUE -changed VALUE -active -authorize-lab"},
            {"request-get-compare","Approved bounded HTTP response comparisons","request-get-compare -templates TEMPLATES.json -form-id ID -baseline VALUE -changed VALUE -active -authorize-lab"},
            {"request-runtime-check","Check exact read-only runtime prerequisites","request-runtime-check -templates TEMPLATES.json -authorize-lab"},
        }},
        {"REPORTS, INTELLIGENCE & MAINTENANCE", []cliCommand{
            {"evidence-report","Generate offline JSON, Markdown, HTML findings","evidence-report -inputs REPORT.json -output summary.json -markdown summary.md -html summary.html"},
            {"advisory-check","Offline PHP advisory version applicability","advisory-check -php-version 8.2.12 -output applicability.json"},
            {"advisory-update","Refresh PHP advisory metadata","advisory-update"},
            {"doctor","Check installation and dependencies","doctor [-full]"},
            {"version","Display version and build","version"},
            {"check-update","Verify update availability","check-update [-prerelease]"},
            {"update","Install verified native-package update","update [-prerelease]"},
            {"help","Show CLI usage and advanced options","help advanced"},
        }},
    }
}

// Minimal quote-aware argument parser. This is not a shell: no expansion,
// pipes, substitutions, commands or escapes are interpreted.
func cliSplitArguments(line string) ([]string,error) {
    var result []string
    var current strings.Builder
    quote:=rune(0)
    started:=false
    for _,r:=range line {
        switch {
        case quote!=0 && r==quote:quote=0
        case quote==0 && (r=='"' || r=='\''):quote=r;started=true
        case quote==0 && (r==' ' || r=='\t'):
            if started {result=append(result,current.String());current.Reset();started=false}
        default:current.WriteRune(r);started=true
        }
    }
    if quote!=0 {return nil,fmt.Errorf("unclosed quote in arguments")}
    if started {result=append(result,current.String())}
    return result,nil
}

func cliRejectInlineSecrets(args []string) error {
    for _,arg:=range args {
        lowered:=strings.ToLower(arg)
        if lowered=="-cookie" || strings.HasPrefix(lowered,"-cookie=") ||
            lowered=="--cookie" || strings.HasPrefix(lowered,"--cookie=") {
            return fmt.Errorf("raw cookies are not accepted in Command Center; use -session-cookie-env with a configured environment variable")
        }
    }
    return nil
}

func (m *cliMenu) commandCenter() error {
    groups:=cliCommandGroups()
    labels:=make([]string,len(groups))
    for i,g:=range groups {labels[i]=g.name}
    for {
        cat,err:=m.menu("COMMAND CENTER / COMPLETE CLI REFERENCE",labels,false)
        if err!=nil||cat==0{return err}
        group:=groups[cat-1]
        options:=make([]string,len(group.commands))
        for i,c:=range group.commands {options[i]=c.name+" — "+c.detail}
        for {
            choice,e:=m.menu(group.name,options,false)
            if e!=nil||choice==0{break}
            selected:=group.commands[choice-1]
            fmt.Fprintf(m.out,"\n  COMMAND: vulnora %s\n  %s\n  Example: vulnora %s\n",selected.name,selected.detail,selected.syntax)
            action,e:=m.ask("Enter 'help' for flag help, 'run' to provide arguments, or Enter to return","")
            if e!=nil{return e}
            switch strings.ToLower(action) {
            case "help":
                // -h is handled by the real command parser; no network.
                m.run([]string{selected.name,"-h"})
            case "run":
                fmt.Fprintln(m.out,"Enter flags only. Use environment-variable references for credentials. No shell syntax is executed.")
                text,e:=m.ask("Arguments (blank for none)","")
                if e!=nil{return e}
                params,e:=cliSplitArguments(text)
                if e!=nil{fmt.Fprintln(m.out,e);continue}
                if e=cliRejectInlineSecrets(params);e!=nil{fmt.Fprintln(m.out,e);continue}
                if selected.name=="update" {
                    fmt.Fprintln(m.out,"Updates may modify installed packages and require administrative privileges.")
                }
                approve,e:=m.ask("Execute the selected command? (yes/no)","no")
                if e!=nil{return e}
                if strings.EqualFold(approve,"yes"){
                    args:=append([]string{selected.name},params...)
                    // Only a scan with an output file opens results navigation.
                    if selected.name=="scan"{
                        if err=m.completedScan(args);err!=nil{fmt.Fprintln(m.out,err)}
                    } else {m.run(args)}
                }
            }
        }
    }
}
