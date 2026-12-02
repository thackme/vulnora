package main

import (
    "bytes"
    "path/filepath"
    "strings"
    "testing"

    "github.com/thackme/vulnora/internal/scanner"
    "github.com/thackme/vulnora/internal/workflow"
)

func catalogFixtureDefinitions(t *testing.T) []workflow.Definition {
    t.Helper()
    defs,err:=workflow.Load(filepath.Join("..","..","workflows"),workflow.DefaultRegistry())
    if err!=nil{t.Fatal(err)}
    if len(defs)==0{t.Fatal("no validated workflows")}
    return defs
}

func TestWorkflowCatalogPrintsExactIDsAndAllDefinitions(t *testing.T){
    defs:=catalogFixtureDefinitions(t)
    before:=make([]string,len(defs))
    for i,d:=range defs{before[i]=d.ID}
    for _,details:=range []bool{false,true}{
        var out bytes.Buffer
        writeWorkflowCatalog(&out,defs,"VERIFICATION",details)
        printed:=out.String()
        for i,d:=range defs{
            if d.ID!=before[i]{t.Fatal("catalog mutated workflow IDs or selection ordering")}
            if !strings.Contains(printed,"ID:       "+d.ID+"\n"){
                t.Errorf("missing exact ID: %s",d.ID)
            }
            if !strings.Contains(printed,"Name:     "+d.Name+"\n"){
                t.Errorf("missing friendly name for %s",d.ID)
            }
        }
        for _,category:=range []string{"R1","R2","R3","R4","R5","R6","R7","R8","R9"} {
            if !strings.Contains(printed,"["+category+"  "){
                t.Errorf("missing vulnerability section %s",category)
            }
        }
        if details&&!strings.Contains(printed,"Operator: "){t.Fatal("plan missing operator metadata")}
        if !strings.Contains(printed,"not proof of vulnerability"){t.Fatal("catalog must not assert exploitability")}
    }
}

func TestWorkflowCatalogClassificationFromRealDefinitions(t *testing.T){
    defs:=catalogFixtureDefinitions(t)
    expected:=map[string]string{
        "fi-canary":"R1",
        "r2-cgi-prerequisite":"R2",
        "r3-mutillidae-upload-bounded":"R3",
        "r4-php-serialized-post-bounded":"R4",
        "r5-dvwa-command-bounded":"R5",
        "r6-bounded-sqlite-lab":"R6",
        "generic-path-traversal":"R7",
        "r8-controlled-authorization":"R8",
        "phpinfo-workflow":"R9",
    }
    for _,d:=range defs{
        if want,ok:=expected[d.ID];ok{
            if got:=workflowCatalogCategory(d);got!=want{
                t.Errorf("%s classified as %s, expected %s",d.ID,got,want)
            }
            delete(expected,d.ID)
        }
    }
    if len(expected)>0{t.Fatalf("tracked workflow IDs missing: %v",expected)}
}

func TestLegacyCatalogUsesExistingRulesWithoutMutating(t *testing.T){
    rules,err:=scanner.LoadRules(filepath.Join("..","..","checks"))
    if err!=nil{t.Fatal(err)}
    var out bytes.Buffer
    writeLegacyRuleCatalog(&out,rules)
    for _,r:=range rules{
        if !strings.Contains(out.String(),"ID:       "+r.ID+"\n"){t.Fatalf("missing legacy rule ID %s",r.ID)}
    }
}

func TestProfileCatalogKeepsExactIDs(t *testing.T){
    var out bytes.Buffer
    writeProfileCatalog(&out,"demo","Demo profile",[]catalogProfileCheck{
        {id:"fi-canary",mode:"active",directory:"workflows",maps:"file",confidence:"high",reason:"fixture-bound"},
    })
    for _,piece:=range []string{"fi-canary","demo","active","fixture-bound","offline"}{
        if !strings.Contains(out.String(),piece){t.Errorf("profile catalog missing %s",piece)}
    }
}
