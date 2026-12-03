package main

import (
    "bytes"
    "strings"
    "testing"
)

func TestCLIThemeMainMenuAndSelection(t *testing.T) {
    t.Setenv("NO_COLOR","")
    entries:=[]string{"Full Automatic Scan","Vulnerability-Based Scan","Passive Scan","Reports","Workflow Library","Doctor / Update"}
    var out bytes.Buffer
    cliRenderThemedMenu(&out,"VULNORA — MAIN MENU",entries,0,"VULNORA","C:/Reports")
    got:=out.String()
    for _,want:=range []string{"CYBER COMMAND CENTER","VULNORA","REPORTS  C:/Reports","Full Automatic Scan",
        "Doctor / Update","SELECTED OPERATION","Discover and assess","[Enter] Select"} {
        if !strings.Contains(got,want){t.Fatalf("missing %q in theme output: %s",want,got)}
    }
    if strings.Contains(got,"\x1b["){t.Fatal("NO_COLOR should disable ANSI styling")}
}

func TestCLIThemeHandlesLongPathsAndNoBanner(t *testing.T) {
    t.Setenv("NO_COLOR","")
    var out bytes.Buffer
    path:="C:/"+strings.Repeat("nested/",30)+"Reports"
    cliRenderThemedMenu(&out,"REPORTS",[]string{"Browse Saved Reports"},0,"",path)
    if strings.Contains(out.String(),path){t.Fatal("long path should not be printed in submenu")}
    if strings.Contains(out.String(),"SELECTED OPERATION"){t.Fatal("non-home menus should not show home description")}
    if got:=cliThemeClip("abcdefghi",6);got!="abc..." {t.Fatalf("clip=%q",got)}
}
