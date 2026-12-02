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

func cliAnimateBanner(out io.Writer) {
    if !cliColorsEnabled(){return}
    // Short startup sequence; never delay or redraw an active scan.
    states:=[]string{"◐","◓","◑","◒"}
    fmt.Fprint(out,"\x1b[?25l")
    defer fmt.Fprint(out,"\x1b[?25h\x1b[0m")
    for i:=0;i<4;i++ {
        fmt.Fprintf(out,"\r\x1b[38;5;%dm  %s  INITIALIZING VULNORA  %s\x1b[0m",39+i*24,states[i],strings.Repeat("▪",i+1))
        time.Sleep(65*time.Millisecond)
    }
    fmt.Fprint(out,"\r\x1b[2K")
}
