package main

import (
    "fmt"
    "io"
    "strings"
)

// ASCII-only, 5-row glyphs remain aligned in PowerShell, Windows Terminal,
// Command Prompt, and POSIX terminals without relying on block-glyph fonts.
var cliWordmarkGlyphs = map[rune][5]string{
    'V': {"#   #", "#   #", "#   #", " # # ", "  #  "},
    'U': {"#   #", "#   #", "#   #", "#   #", " ### "},
    'L': {"#    ", "#    ", "#    ", "#    ", "#####"},
    'N': {"#   #", "##  #", "# # #", "#  ##", "#   #"},
    'O': {" ### ", "#   #", "#   #", "#   #", " ### "},
    'R': {"#### ", "#   #", "#### ", "#  # ", "#   #"},
    'A': {" ### ", "#   #", "#####", "#   #", "#   #"},
}

// The three treatments rotate with the existing launch-selected banner. All
// spell VULNORA exactly; variation is deliberately restrained.
func cliWordmarkStyle(banner string) (stroke string, spacing int) {
    for i, candidate := range cliBanners {
        if candidate == banner {
            switch i % 3 {
            case 1: return "@", 1
            case 2: return "#", 1
            default: return "#", 2
            }
        }
    }
    return "#", 2
}

func cliWordmarkLines(stroke string, spacing int) []string {
    if spacing < 1 {spacing = 1}
    lines:=make([]string,5)
    for row:=0;row<5;row++ {
        glyphs:=make([]string,0,7)
        for _,letter:=range "VULNORA" {
            glyph:=cliWordmarkGlyphs[letter][row]
            glyphs=append(glyphs,strings.ReplaceAll(glyph,"#",stroke))
        }
        lines[row]=strings.TrimRight(strings.Join(glyphs,strings.Repeat(" ",spacing))," ")
    }
    return lines
}

func cliCenteredLine(value string, viewport int) string {
    length:=len([]rune(value))
    if viewport<=length{return value}
    return strings.Repeat(" ",(viewport-length)/2)+value
}

// cliRenderCenteredWordmark is home-only. ANSI styling is applied after
// positioning, so invisible escape bytes never affect visual centering.
func cliRenderCenteredWordmark(out io.Writer,banner string,viewport int,colored bool) {
    if viewport<=0 {viewport=62}
    tagline:=cliThemeTagline(banner)
    stroke,spacing:=cliWordmarkStyle(banner)
    logo:=cliWordmarkLines(stroke,spacing)
    maxWidth:=0
    for _,line:=range logo {
        if len([]rune(line))>maxWidth{maxWidth=len([]rune(line))}
    }
    if viewport<maxWidth+4 {
        // Narrow terminals get a readable wordmark rather than clipped art.
        logo=[]string{"VULNORA"}
    }
    for _,line:=range logo {
        line=cliCenteredLine(line,viewport)
        if colored {line="\x1b[1;36m"+line+"\x1b[0m"}
        fmt.Fprintln(out,line)
    }
    subtitle:="PHP Vulnerability & Exploitability Assessment"
    if viewport<len([]rune(subtitle)) {subtitle="PHP Security Assessment"}
    subtitle=cliCenteredLine(subtitle,viewport)
    if colored {subtitle="\x1b[90m"+subtitle+"\x1b[0m"}
    fmt.Fprintln(out,subtitle)
    if tagline!="" {
        tagline=cliThemeClip(tagline,viewport)
        line:=cliCenteredLine(tagline,viewport)
        if colored {line="\x1b[36m"+line+"\x1b[0m"}
        fmt.Fprintln(out,line)
    }
}
