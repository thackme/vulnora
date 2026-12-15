package main

import (
    "fmt"
    "io"
    "sort"
    "strings"

    "github.com/thackme/vulnora/internal/scanner"
    "github.com/thackme/vulnora/internal/workflow"
)

// Workflow IDs are never rewritten, aliased or truncated. Catalog labels are
// presentation-only and are derived from the loaded, validated definitions.
type catalogGroup struct {
    label string
    entries []workflow.Definition
}

var catalogSections=[]struct{code,label string}{
    {"R1","File Inclusion"},
    {"R2","PHP Runtime / CGI / FPM"},
    {"R3","File Upload"},
    {"R4","Deserialization"},
    {"R5","Command Injection"},
    {"R6","SQL Injection"},
    {"R7","Path Traversal"},
    {"R8","Authentication / Authorization"},
    {"R9","Information Disclosure"},
    {"OTHER","Other Security Checks"},
}

// category is a display hint only. It has no effect on workflow selection.
func workflowCatalogCategory(d workflow.Definition) string {
    id:=strings.ToLower(d.ID)
    name:=strings.ToLower(d.Name)
    vid:=strings.ToLower(d.VulnerabilityID)
    words:=id+" "+name+" "+vid
    switch {
    case strings.HasPrefix(id,"r1-"),strings.HasPrefix(id,"fi-"),
        strings.Contains(words,"file inclusion"),strings.Contains(words,"file_inclusion"):
        return "R1"
    case strings.HasPrefix(id,"r2-"),strings.Contains(words,"php-cgi"),strings.Contains(words,"phpunit"),strings.Contains(words,"php2shell"),
        strings.Contains(words,"session-shutdown"),strings.Contains(words,"memory-advisory"):
        return "R2"
    case strings.HasPrefix(id,"r3-"),strings.Contains(words,"upload"):
        return "R3"
    case strings.HasPrefix(id,"r4-"),strings.Contains(words,"deserial"),
        strings.Contains(words,"serialization"):
        return "R4"
    case strings.HasPrefix(id,"r5-"),strings.Contains(words,"command"):
        return "R5"
    case strings.HasPrefix(id,"r6-"),strings.Contains(words,"sql"),strings.Contains(words,"sqlite"):
        return "R6"
    case strings.HasPrefix(id,"r7-"),strings.Contains(words,"traversal"):
        return "R7"
    case strings.HasPrefix(id,"r8-"),strings.Contains(words,"authorization"),
        strings.Contains(words,"authentication"),strings.Contains(words,"session-access"):
        return "R8"
    case strings.HasPrefix(id,"r9-"),strings.Contains(words,"phpinfo"),
        strings.Contains(words,"php-disclosure"),strings.Contains(words,"php-error"),
        strings.Contains(words,"information disclosure"):
        return "R9"
    default:
        return "OTHER"
    }
}

func catalogOrganize(defs []workflow.Definition) []catalogGroup {
    grouped:=make(map[string][]workflow.Definition)
    for _,d:=range defs {grouped[workflowCatalogCategory(d)]=append(grouped[workflowCatalogCategory(d)],d)}
    groups:=make([]catalogGroup,0,len(catalogSections))
    for _,section:=range catalogSections {
        entries:=grouped[section.code]
        if len(entries)==0 {continue}
        sort.Slice(entries,func(i,j int)bool{return entries[i].ID<entries[j].ID})
        groups=append(groups,catalogGroup{section.code+"  "+section.label,entries})
    }
    return groups
}

func catalogOperators(d workflow.Definition) string {
    names:=make([]string,0,len(d.Steps))
    seen:=map[string]bool{}
    for _,step:=range d.Steps {
        if step.Use!=""&&!seen[step.Use] {seen[step.Use]=true;names=append(names,step.Use)}
    }
    if len(names)==0{return "none"}
    return strings.Join(names,", ")
}

func catalogPrerequisites(d workflow.Definition) string {
    parts:=[]string{}
    if d.Requires!="" {parts=append(parts,"requires="+d.Requires)}
    if d.ForEach!="" {parts=append(parts,"discovery="+d.ForEach)}
    if d.ContextRequiredParameters!="" {parts=append(parts,"context="+d.ContextRequiredParameters)}
    if len(parts)==0{return "Evaluated by scanner at run time"}
    return strings.Join(parts," | ")
}

func catalogKind(d workflow.Definition) string {
    if d.Kind=="" {return "vulnerability/observation"}
    return d.Kind
}

func writeWorkflowCatalog(out io.Writer,defs []workflow.Definition,heading string,details bool) {
    groups:=catalogOrganize(defs)
    fmt.Fprintf(out,"VULNORA  |  %s\n",heading)
    fmt.Fprintf(out,"Validated installed definitions: %d   |   No network requests\n",len(defs))
    fmt.Fprintln(out,strings.Repeat("=",72))
    for _,group:=range groups {
        fmt.Fprintf(out,"\n[%s] (%d)\n",group.label,len(group.entries))
        fmt.Fprintln(out,strings.Repeat("-",72))
        for _,d:=range group.entries {
            // Exact ID is always displayed as a whole on its own line, so it
            // can be copied directly into -workflow-ids, even in narrow TTYs.
            fmt.Fprintf(out,"  ID:       %s\n",d.ID)
            fmt.Fprintf(out,"  Name:     %s\n",d.Name)
            fmt.Fprintf(out,"  Type:     %s   |   Severity: %s\n",catalogKind(d),d.Severity)
            if details {
                fmt.Fprintf(out,"  Operator: %s\n",catalogOperators(d))
                fmt.Fprintf(out,"  Needs:    %s\n",catalogPrerequisites(d))
                fmt.Fprintf(out,"  Steps:    %d\n",len(d.Steps))
                if d.VulnerabilityID!="" {fmt.Fprintf(out,"  Vuln ID:  %s\n",d.VulnerabilityID)}
            }
            fmt.Fprintln(out)
        }
    }
    fmt.Fprintln(out,"Workflow IDs above are unchanged. Copy the exact ID into -workflow-ids for a targeted scan.")
    fmt.Fprintln(out,"Workflow selection does not bypass scope, authorization, budgets or prerequisites.")
    fmt.Fprintln(out,"This is an offline definition catalog, not proof of vulnerability or target applicability.")
}

func writeLegacyRuleCatalog(out io.Writer,rules []scanner.Rule) {
    fmt.Fprintf(out,"\nLEGACY CHECKS (%d)\n",len(rules))
    fmt.Fprintln(out,strings.Repeat("-",72))
    sort.Slice(rules,func(i,j int)bool{return rules[i].ID<rules[j].ID})
    for _,r:=range rules {
        fmt.Fprintf(out,"  ID:       %s\n  Name:     %s\n  Severity: %s\n\n",r.ID,r.Name,r.Severity)
    }
}

func writeProfileCatalog(out io.Writer,profileID,profileName string,checks []catalogProfileCheck) {
    fmt.Fprintf(out,"VULNORA  |  PROFILE EXECUTION PLAN\nProfile: %s | %s\n",profileID,profileName)
    fmt.Fprintf(out,"Checks: %d | No network requests\n",len(checks))
    fmt.Fprintln(out,strings.Repeat("=",72))
    for _,c:=range checks {
        fmt.Fprintf(out,"  Workflow ID: %s\n  Mode:        %s\n  Directory:   %s\n",c.id,c.mode,c.directory)
        if c.maps!="" {fmt.Fprintf(out,"  Maps:        %s\n  Confidence:  %s\n  Reason:      %s\n",c.maps,c.confidence,c.reason)}
        fmt.Fprintln(out)
    }
    fmt.Fprintln(out,"Binding validation: passed (offline); target applicability and verification require a scan.")
    fmt.Fprintln(out,"Active checks require -active; profile targets are loopback-only.")
}

type catalogProfileCheck struct {
    id,mode,directory,maps,confidence,reason string
}
