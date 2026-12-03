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
    shades:=[]string{"\x1b[38;5;51m","\x1b[38;5;45m","\x1b[38;5;39m","\x1b[38;5;75m","\x1b[38;5;135m","\x1b[38;5;171m"}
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
