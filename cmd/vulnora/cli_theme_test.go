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
    cliRenderThemedMenu(&out,"VULNORA — MAIN MENU",entries,0,"VULNORA","C:/Reports",cliLogo)
    got:=out.String()
    for _,want:=range []string{"SECURITY ASSESSMENT","VULNORA","REPORTS  C:/Reports","Full Automatic Scan",
        "Doctor / Update","SELECTED OPERATION","Discover and assess","[Enter] Select"} {
        if !strings.Contains(got,want){t.Fatalf("missing %q in theme output: %s",want,got)}
    }
    if strings.Contains(got,"\x1b["){t.Fatal("NO_COLOR should disable ANSI styling")}
}

func TestCLIThemeHandlesLongPathsAndNoBanner(t *testing.T) {
    t.Setenv("NO_COLOR","")
    var out bytes.Buffer
    path:="C:/"+strings.Repeat("nested/",30)+"Reports"
    cliRenderThemedMenu(&out,"REPORTS",[]string{"Browse Saved Reports"},0,"",path,"")
    if strings.Contains(out.String(),path){t.Fatal("long path should not be printed in submenu")}
    if strings.Contains(out.String(),"SELECTED OPERATION"){t.Fatal("non-home menus should not show home description")}
    if got:=cliThemeClip("abcdefghi",6);got!="abc..." {t.Fatalf("clip=%q",got)}
}

func TestCLIRotatingBannersAreDistinctAndMultiline(t *testing.T) {
    if len(cliBanners)<8 { t.Fatalf("expected at least 8 launch banners, got %d",len(cliBanners)) }
    seen:=map[string]bool{}
    for i,banner:=range cliBanners {
        if seen[banner] {t.Fatalf("duplicate banner %d",i)}
        seen[banner]=true
        if !strings.Contains(banner,"VULNORA") && !strings.Contains(banner,"V U L N O R A"){
            t.Fatalf("banner %d is missing tool name",i)
        }
        if strings.Count(banner,"\n")<2 {t.Fatalf("banner %d is not multiline",i)}
        if strings.Contains(banner,`\n`){t.Fatalf("banner %d has literal escaped newlines",i)}
    }
}

func TestCLIHomeUsesPlainAlignedTerminalRows(t *testing.T) {
    t.Setenv("NO_COLOR","")
    var out bytes.Buffer
    entries:=[]string{"Full Automatic Scan","Vulnerability-Based Scan","Passive Scan","Reports","Workflow Library","Doctor / Update"}
    cliRenderThemedMenu(&out,"VULNORA - MAIN MENU",entries,0,cliBanners[0],"C:/Users/test/AppData/Local/Vulnora/Reports",cliLogo)
    text:=out.String()
    if strings.ContainsAny(text,"╭╮╰╯┌┐└┘│║╔╗") {
        t.Fatal("terminal home must not depend on unstable box-drawing frames")
    }
    for _,line:=range strings.Split(text,"\n") {
        if len([]rune(line))>62 {
            t.Fatalf("terminal home line exceeds standard layout width: %q",line)
        }
    }
    if !strings.Contains(text,"> 01  Full Automatic Scan") {t.Fatal("selected operation is not obvious")}
}

func TestCLIRotatingWordmarkPreservesSeparateLines(t *testing.T) {
    t.Setenv("NO_COLOR", "")
    var out bytes.Buffer
    banner := "VULNORA  //  SECURITY\nPHP vulnerability assessment\nEVIDENCE  /  WORKFLOWS  /  RESULTS"
    cliRenderThemedMenu(&out, "VULNORA - MAIN MENU",
        []string{"Full Automatic Scan"}, 0, banner, "C:/Reports", cliLogo)
    result := out.String()
    if !strings.Contains(result, "EVIDENCE  /  WORKFLOWS  /  RESULTS\n") {
        t.Fatalf("rotating tagline missing: %q", result)
    }
    if strings.Contains(result, "VULNORA  //  SECURITY") || strings.Contains(result, "PHP vulnerability assessment") {
        t.Fatal("bulky legacy wordmark still printed")
    }
    for _, line := range strings.Split(result, "\n") {
        if len([]rune(line)) > 62 {
            t.Fatalf("rendered line wider than 62 columns: %q", line)
        }
    }
}

func TestCLIWordmarksAreAlignedAndRotatable(t *testing.T) {
    if len(cliWordmarks) < 3 {
        t.Fatalf("need several rotating wordmark designs, got %d", len(cliWordmarks))
    }
    // Every heavy-block glyph must be the same fixed width on every row, so any
    // assembly of them is aligned (a ragged banner would be the bug).
    for letter, glyph := range cliHeavyGlyphs {
        for r, row := range glyph {
            if len([]rune(row)) != 8 {
                t.Fatalf("glyph %q row %d width %d != 8: %q", letter, r, len([]rune(row)), row)
            }
        }
    }
    for idx, wm := range cliWordmarks {
        if strings.TrimSpace(wm) == "" || strings.Count(wm, "\n") < 2 {
            t.Fatalf("wordmark %d too short: %q", idx, wm)
        }
    }
    // cliLogo must be one of the designs, and the compact shape must render on a
    // narrow terminal where cliLogo falls back.
    var narrow bytes.Buffer
    if !cliRenderBlockWordmark(&narrow, cliWordmarks[1], 62, false) {
        t.Fatal("compact wordmark should fit a 62-column terminal")
    }
}

func TestCLIBlockWordmarkResponsive(t *testing.T) {
    t.Setenv("NO_COLOR", "")
    var wide bytes.Buffer
    if !cliRenderBlockWordmark(&wide, cliLogo, 120, false) {
        t.Fatal("block wordmark should render on a wide terminal")
    }
    if !strings.Contains(wide.String(), "██╗") || strings.Count(strings.TrimSuffix(wide.String(), "\n"), "\n") != 5 {
        t.Fatalf("block wordmark malformed: %q", wide.String())
    }
    var narrow bytes.Buffer
    if cliRenderBlockWordmark(&narrow, cliLogo, 62, false) || narrow.Len() != 0 {
        t.Fatal("narrow terminal must use the compact fallback without partial art")
    }
}
