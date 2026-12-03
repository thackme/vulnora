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
func cliRenderThemedMenu(out io.Writer,title string,entries []string,selected int,banner,reportPath string) {
    colored:=cliColorsEnabled()
    accent:=func(s string) string {if !colored{return s};return "\x1b[1;38;5;51m"+s+"\x1b[0m"}
    secondary:=func(s string) string {if !colored{return s};return "\x1b[38;5;245m"+s+"\x1b[0m"}
    if banner!="" {
        fmt.Fprintln(out,cliStyledBanner(banner,true))
        fmt.Fprintln(out)
    }
    fmt.Fprintln(out,accent("╭"+strings.Repeat("─",cliThemeWidth-2)+"╮"))
    fmt.Fprintln(out,accent(cliThemePanelLine("VULNORA  /  CYBER COMMAND CENTER")))
    fmt.Fprintln(out,accent("├"+strings.Repeat("─",cliThemeWidth-2)+"┤"))
    fmt.Fprintln(out,cliThemePanelLine("MODE     Interactive terminal"))
    if banner!="" {
        if reportPath==""{reportPath="Unavailable"}
        fmt.Fprintln(out,cliThemePanelLine("REPORTS  "+reportPath))
    }
    fmt.Fprintln(out,accent("╰"+strings.Repeat("─",cliThemeWidth-2)+"╯"))
    fmt.Fprintln(out)
    fmt.Fprintln(out,accent("  ┌─ "+cliThemeClip(title,cliThemeWidth-9)+" "+strings.Repeat("─",cliThemeMax(0,cliThemeWidth-8-len([]rune(cliThemeClip(title,cliThemeWidth-9)))))+"┐"))
    for i,entry:=range entries {
        marker:=" "
        if selected==i{marker="›"}
        label:=fmt.Sprintf("%s %02d  %s",marker,i+1,entry)
        line:=cliThemePanelLine(label)
        if selected==i&&colored {
            fmt.Fprintln(out,"\x1b[48;5;24m\x1b[97;1m"+line+"\x1b[0m")
        }else{fmt.Fprintln(out,line)}
    }
    fmt.Fprintln(out,cliThemePanelLine(" 00  Back / Exit"))
    fmt.Fprintln(out,accent("  └"+strings.Repeat("─",cliThemeWidth-3)+"┘"))
    fmt.Fprintln(out)
    if banner!="" {
        fmt.Fprintln(out,accent("  SELECTED OPERATION"))
        fmt.Fprintln(out,"  "+cliThemeClip(cliThemeDescription(title,selected),cliThemeWidth-4))
        fmt.Fprintln(out)
    }
    fmt.Fprintln(out,secondary("  [↑↓] Navigate    [Enter] Select    [0 / Esc] Back or Exit"))
}

func cliThemeMax(a,b int) int {if a>b{return a};return b}
