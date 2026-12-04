package main

import (
    "bytes"
    "strings"
    "testing"
)

func TestCenteredASCIIWordmarkWideAndNarrow(t *testing.T) {
    t.Setenv("NO_COLOR","")
    wide:=new(bytes.Buffer)
    cliRenderCenteredWordmark(wide,cliBanners[0],116,false)
    rows:=strings.Split(strings.TrimSuffix(wide.String(),"\n"),"\n")
    if len(rows)!=7 {t.Fatalf("expected 5 logo rows, subtitle and tagline, got %d:\n%s",len(rows),wide.String())}
    for i,line:=range rows {
        if len([]rune(line))>116 {t.Fatalf("row %d exceeds viewport: %q",i,line)}
    }
    // All five glyph rows must share the same left offset and exact width.
    offset:=len(rows[0])-len(strings.TrimLeft(rows[0]," "))
    expected:=cliWordmarkLines("#",2)
    for i:=0;i<5;i++ {
        if got:=rows[i];got!=strings.Repeat(" ",offset)+expected[i] {
            t.Fatalf("row %d moved glyph columns: %q",i,got)
        }
    }
    if offset<20 {t.Fatalf("logo is not horizontally centered in 116 columns: %d",offset)}
    if !strings.Contains(wide.String(),"PHP Vulnerability & Exploitability Assessment"){t.Fatal("missing subtitle")}

    narrow:=new(bytes.Buffer)
    cliRenderCenteredWordmark(narrow,cliBanners[0],32,false)
    if strings.Count(narrow.String(),"VULNORA")!=1 {t.Fatalf("missing narrow fallback: %s",narrow.String())}
    if strings.Contains(narrow.String(),"#") {t.Fatal("narrow viewport should not use oversized ASCII art")}
    for _,line:=range strings.Split(narrow.String(),"\n") {
        if len([]rune(line))>32 {t.Fatalf("narrow line overflow: %q",line)}
    }
}

func TestASCIIBannerVariantsAreLegibleAndDifferent(t *testing.T) {
    for _,letter:=range "VULNORA" {
        if _,ok:=cliWordmarkGlyphs[letter];!ok{t.Fatalf("missing glyph %c",letter)}
    }
    seen:=map[string]bool{}
    for i:=0;i<3;i++ {
        stroke,spacing:=cliWordmarkStyle(cliBanners[i])
        lines:=cliWordmarkLines(stroke,spacing)
        value:=strings.Join(lines,"\n")
        if seen[value] {t.Fatalf("duplicate visual banner style %d",i)}
        seen[value]=true
        if len(lines)!=5 {t.Fatal("incorrect number of glyph rows")}
        for _,line:=range lines {
            if len([]rune(line))!=len([]rune(lines[0])) {t.Fatal("misaligned glyph rows")}
        }
    }
}

func TestASCIIBannerOnlyOnHomeScreen(t *testing.T) {
    t.Setenv("NO_COLOR","")
    var home,submenu bytes.Buffer
    cliRenderThemedMenu(&home,"VULNORA — MAIN MENU",[]string{"Full Automatic Scan"},0,cliBanners[0],"C:/Reports")
    cliRenderThemedMenu(&submenu,"REPORTS",[]string{"Browse Saved Reports"},0,"","")
    if !strings.Contains(home.String(),"#   #"){t.Fatal("home did not render ASCII wordmark")}
    if strings.Contains(submenu.String(),"#   #"){t.Fatal("submenu unexpectedly rendered ASCII wordmark")}
}
