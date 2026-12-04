package main

import (
    "fmt"
    "io"
    "os"
    "strings"
    "time"
)

const cliLogo = `  ██╗   ██╗██╗   ██╗██╗     ███╗   ██╗ ██████╗ ██████╗  █████╗
  ██║   ██║██║   ██║██║     ████╗  ██║██╔═══██╗██╔══██╗██╔══██╗
  ██║   ██║██║   ██║██║     ██╔██╗ ██║██║   ██║██████╔╝███████║
  ╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║██║   ██║██╔══██╗██╔══██║
   ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║╚██████╔╝██║  ██║██║  ██║
    ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝`

// Animation is TTY-only and never appears in redirected JSON, CLI scripts,
// or plain-text tests. NO_COLOR and TERM=dumb disable decoration.
func cliColorsEnabled() bool {
    if _,set:=os.LookupEnv("NO_COLOR");set{return false}
    return os.Getenv("TERM")!="dumb" && os.Getenv("CLICOLOR")!="0"
}

func cliStyledBanner(fallback string, tty bool) string {
    if !tty || !cliColorsEnabled() {return fallback}
    shades:=[]string{"\x1b[1;38;5;51m","\x1b[38;5;45m","\x1b[38;5;39m","\x1b[38;5;75m","\x1b[38;5;45m","\x1b[38;5;51m"}
    lines:=strings.Split(fallback,"\n")
    for i:=range lines {lines[i]=shades[i%len(shades)]+lines[i]+"\x1b[0m"}
    return strings.Join(lines,"\n")+"\n\x1b[38;5;250m     DISCOVER  •  ASSESS  •  VERIFY  •  REPORT\x1b[0m"
}

func cliMenuTitle(title string, tty bool) string {
    if !tty || !cliColorsEnabled(){return title}
    return "\x1b[1;38;5;51m╭─ "+title+" ─╮\x1b[0m"
}

// cliAnimateBanner plays one short intro for the selected rotating banner.
// Main-menu redraws always use the static banner, so keyboard navigation
// does not replay the effect or flicker. Never animate non-TTY output.
func cliAnimateBanner(out io.Writer, banner string) {
    if !cliColorsEnabled() {return}
    style:=0
    for i,candidate:=range cliBanners {
        if candidate==banner {style=i;break}
    }
    fmt.Fprint(out,"\x1b[?25l\x1b[2J\x1b[H")
    defer fmt.Fprint(out,"\x1b[?25h\x1b[0m")
    colors:=[]string{"\x1b[38;5;51m","\x1b[38;5;45m","\x1b[38;5;39m","\x1b[38;5;75m","\x1b[38;5;135m"}
    lines:=strings.Split(banner,"\n")
    switch style%3 {
    case 0: // scanline reveal
        for i,line:=range lines {
            fmt.Fprint(out,colors[i%len(colors)],line,"\x1b[0m\n")
            time.Sleep(32*time.Millisecond)
        }
    case 1: // character-group type-in
        for i,line:=range lines {
            fmt.Fprint(out,colors[i%len(colors)])
            chars:=[]rune(line)
            for j:=0;j<len(chars);j+=8 {
                end:=j+8;if end>len(chars){end=len(chars)}
                fmt.Fprint(out,string(chars[j:end]))
                time.Sleep(7*time.Millisecond)
            }
            fmt.Fprint(out,"\x1b[0m\n")
        }
    default: // two-tone pulse
        for _,shade:=range []string{"\x1b[38;5;238m","\x1b[38;5;45m","\x1b[38;5;51m"} {
            fmt.Fprint(out,"\x1b[H",shade,banner,"\x1b[0m")
            time.Sleep(85*time.Millisecond)
        }
        fmt.Fprintln(out)
    }
    fmt.Fprint(out,"\x1b[38;5;250m  DISCOVER  •  ASSESS  •  VERIFY  •  REPORT\x1b[0m\n")
    time.Sleep(220*time.Millisecond)
}


const cliThemeWidth = 70

func cliThemePlain(s string) string {
    // Do not let unexpected control characters from paths or labels redraw the terminal.
    var b strings.Builder
    for _,r:=range s {
        if r=='\t' {b.WriteByte(' ');continue}
        if r<32||r==127 {continue}
        b.WriteRune(r)
    }
    return b.String()
}

func cliThemeClip(s string, width int) string {
    chars:=[]rune(cliThemePlain(s))
    if len(chars)<=width{return string(chars)}
    if width<=3{return string(chars[:width])}
    return string(chars[:width-3])+"..."
}

func cliThemePanelLine(s string) string {
    s=cliThemeClip(s,cliThemeWidth-4)
    padding:=cliThemeWidth-4-len([]rune(s))
    return "│ "+s+strings.Repeat(" ",padding)+" │"
}

func cliThemeDescription(title string,selected int) string {
    if strings.Contains(title,"MAIN MENU") {
        descriptions:=[]string{
            "Discover and assess using all applicable installed workflows.",
            "Select vulnerability categories and their matching workflows.",
            "Crawl and observe without running active probes.",
            "Browse saved findings, evidence and HTML assessments.",
            "Explore installed workflow definitions and coverage.",
            "Validate dependencies, assets and release updates.",
        }
        if selected>=0&&selected<len(descriptions){return descriptions[selected]}
    }
    return "Use arrow keys to select an operation and Enter to continue."
}

// cliRenderThemedMenu is presentation only: the existing menu remains the sole
// owner of keyboard parsing, scan authorization and command dispatch.
// cliRenderThemedMenu renders a compact, two-column operator workspace.
// It is intentionally glyph-safe: no Unicode frames, no full-width ANSI
// background, and no terminal-width assumptions beyond a 62-column viewport.
// Selection and commands continue to be handled by cliMenu.menu.
func cliRenderThemedMenu(out io.Writer, title string, entries []string, selected int, banner, reportPath string) {
    const width = 62
    const left = 33
    const right = width-left-3
    colored := cliColorsEnabled()
    color := func(s, code string) string {
        if !colored {return s}
        return "\x1b["+code+"m"+s+"\x1b[0m"
    }
    cyan := func(s string) string {return color(s,"1;36")}
    dim := func(s string) string {return color(s,"90")}
    strong := func(s string) string {return color(s,"1;37")}
    rule := strings.Repeat("-",width)
    home := banner != ""
    viewport:=width
    if home {
        viewport=cliDetectedTerminalWidth()
        if viewport<=0 {viewport=width}
        fmt.Fprintln(out)
        cliRenderCenteredWordmark(out,banner,viewport,colored)
        fmt.Fprintln(out)
    }
    // Keep the navigation underneath the same centered banner on wide
    // terminals. Buffer only the visual panel; input behavior is unchanged.
    panelOut:=out
    var panel strings.Builder
    if home && viewport>width {panelOut=&panel}
    if !home {
        fmt.Fprintln(panelOut,cyan("VULNORA")+"  "+dim("SECURITY ASSESSMENT"))
    }
    fmt.Fprintln(panelOut,dim(rule))
    if home {
        fmt.Fprintln(panelOut,"MODE     Interactive")
        if reportPath=="" {reportPath="Unavailable"}
        fmt.Fprintln(panelOut,"REPORTS  "+cliThemeClip(reportPath,width-9))
        fmt.Fprintln(panelOut,dim(rule))
    }
    fmt.Fprintln(panelOut)
    label := cliThemeSectionTitle(title)
    fmt.Fprintln(panelOut,strong(cliThemeClip(label,width)))
    fmt.Fprintln(panelOut)
    if home {
        // Left menu is navigable; the right pane explains the selected action.
        fmt.Fprintln(panelOut,dim(cliThemeColumns("NAVIGATION","SELECTED OPERATION",left,right)))
        fmt.Fprintln(panelOut,dim(cliThemeColumns(strings.Repeat("-",left),strings.Repeat("-",right),left,right)))
        detail := cliThemeDescription(title,selected)
        detailLines := cliThemeWrap(detail,right)
        total:=len(entries)+1
        if len(detailLines)>total {total=len(detailLines)}
        for i:=0;i<total;i++ {
            item:=""
            if i<len(entries) {
                item=fmt.Sprintf("  %02d  %s",i+1,entries[i])
                if i==selected {item=fmt.Sprintf("> %02d  %s",i+1,entries[i])}
            } else if i==len(entries) {item="  00  Exit"}
            note:=""
            if i<len(detailLines) {note=detailLines[i]}
            menuText:=cliThemeClip(item,left)
            noteText:=cliThemeClip(note,right)
            row:=cliThemeColumns(menuText,noteText,left,right)
            if i==selected {row=cyan(row[:left])+row[left:]}
            fmt.Fprintln(panelOut,row)
        }
    } else {
        fmt.Fprintln(panelOut,dim("NAVIGATION"))
        for i,entry:=range entries {
            item:=fmt.Sprintf("  %02d  %s",i+1,entry)
            if selected==i {item=fmt.Sprintf("> %02d  %s",i+1,entry)}
            if selected==i {fmt.Fprintln(panelOut,cyan(cliThemeClip(item,width)))}
            if selected!=i {fmt.Fprintln(panelOut,cliThemeClip(item,width))}
        }
        fmt.Fprintln(panelOut,"  00  Back")
    }
    fmt.Fprintln(panelOut)
    fmt.Fprintln(panelOut,dim(rule))
    fmt.Fprintln(panelOut,dim("[Up/Down] Navigate  [Enter] Select  [Esc] Back  [0] Exit"))
    if home && viewport>width {
        inset:=strings.Repeat(" ",(viewport-width)/2)
        for _,row:=range strings.Split(strings.TrimSuffix(panel.String(),"\n"),"\n") {
            fmt.Fprintln(out,inset+row)
        }
    }
}

// cliThemeColumns aligns raw text before any ANSI styling is applied.
func cliThemeColumns(a,b string,left,right int) string {
    pad:=func(v string,w int) string {
        v=cliThemeClip(v,w)
        return v+strings.Repeat(" ",w-len([]rune(v)))
    }
    return pad(a,left)+"   "+pad(b,right)
}

func cliThemeSectionTitle(title string) string {
    if strings.Contains(title,"MAIN MENU") {return "WORKSPACE  /  OVERVIEW"}
    return strings.TrimSpace(strings.ReplaceAll(cliThemePlain(title),"VULNORA — ",""))
}

func cliThemeTagline(banner string) string {
    lines:=strings.Split(banner,"\n")
    if len(lines)>2 {
        tag:=strings.TrimSpace(cliThemePlain(lines[2]))
        if tag!="" {return tag}
    }
    return "Discover / Assess / Verify / Report"
}

func cliThemeWrap(value string,width int) []string {
    words:=strings.Fields(cliThemePlain(value))
    if len(words)==0{return nil}
    lines:=[]string{}
    line:=""
    for _,word:=range words {
        if line!=""&&len([]rune(line))+1+len([]rune(word))>width{
            lines=append(lines,line)
            line=""
        }
        if line!=""{line+=" "}
        line+=word
    }
    if line!=""{lines=append(lines,cliThemeClip(line,width))}
    return lines
}

func cliThemeMax(a,b int) int {if a>b{return a};return b}
