package main

import (
    "bytes"
    "fmt"
    "io"
    "os"
    "strconv"
    "strings"
    "time"
)

const cliLogo = `██╗   ██╗██╗   ██╗██╗     ███╗   ██╗ ██████╗ ██████╗  █████╗
██║   ██║██║   ██║██║     ████╗  ██║██╔═══██╗██╔══██╗██╔══██╗
██║   ██║██║   ██║██║     ██╔██╗ ██║██║   ██║██████╔╝███████║
╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║██║   ██║██╔══██╗██╔══██║
 ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║╚██████╔╝██║  ██║██║  ██║
  ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝`

// cliWordmarkGradient is the bright electric-cyan vertical gradient the static
// menu renders the wordmark in (brightest near the top, deepening toward the
// bottom). Every animation settles on this exact per-row gradient so the final
// animated frame matches the settled menu wordmark seamlessly. Truecolor
// sequences give the vivid electric cyan; terminals without truecolor degrade
// to their nearest cyan.
var cliWordmarkGradient = []string{
    "\x1b[1;38;2;140;246;255m",
    "\x1b[1;38;2;78;234;255m",
    "\x1b[1;38;2;42;223;255m",
    "\x1b[1;38;2;32;212;255m",
    "\x1b[1;38;2;22;200;252m",
    "\x1b[1;38;2;16;190;248m",
}

// cliWordmarkColor returns the gradient colour for a given wordmark row, clamped
// to the last shade for rows beyond the gradient.
func cliWordmarkColor(row int) string {
    if row < 0 { row = 0 }
    if row >= len(cliWordmarkGradient) { row = len(cliWordmarkGradient) - 1 }
    return cliWordmarkGradient[row]
}

// cliWordmarkSettle is a single representative shade from the gradient, used for
// intermediate single-colour animation frames that then settle on the full
// per-row gradient.
const cliWordmarkSettle = "\x1b[1;38;2;42;223;255m"

// cliAnimateWordmark plays a short launch animation for the VULNORA wordmark. A
// different animation style is chosen each launch (different from the previous
// one), and all styles settle on the static menu colour. It is TTY-only and
// writes terminal control sequences, so it must never run for redirected
// output, scripts or tests; callers gate it on an interactive terminal.
func cliAnimateWordmark(out io.Writer) {
    if !cliColorsEnabled() { return }
    rows := strings.Split(cliLogo, "\n")
    shades := []string{"\x1b[38;5;45m","\x1b[38;5;51m","\x1b[38;5;87m","\x1b[38;5;51m","\x1b[38;5;45m","\x1b[38;5;39m"}
    drawAll := func(color func(i int) string) {
        fmt.Fprint(out, "\x1b[H")
        for i, row := range rows {
            fmt.Fprint(out, color(i), row, "\x1b[0m\n")
        }
    }
    fmt.Fprint(out, "\x1b[?25l\x1b[2J\x1b[H")
    // Settle on the static menu colour, then restore the cursor and clear
    // scrollback so only the menu's single wordmark remains.
    defer func() {
        drawAll(cliWordmarkColor)
        fmt.Fprint(out, "\x1b[?25h\x1b[0m\x1b[3J")
    }()

    switch style := cliLaunchStyle(); style {
    case 0: // line-by-line reveal, then a bright band sweeps down
        for i, row := range rows {
            fmt.Fprint(out, shades[i%len(shades)], row, "\x1b[0m\n")
            time.Sleep(55 * time.Millisecond)
        }
        for pass := 0; pass < 2; pass++ {
            for band := 0; band < len(rows); band++ {
                drawAll(func(i int) string { if i == band { return "\x1b[1;97m" }; return shades[i%len(shades)] })
                time.Sleep(40 * time.Millisecond)
            }
        }
    case 1: // typewriter: each line types in from the left
        for i, row := range rows {
            fmt.Fprint(out, shades[i%len(shades)])
            chars := []rune(row)
            for j := 0; j < len(chars); j += 6 {
                end := j + 6; if end > len(chars) { end = len(chars) }
                fmt.Fprint(out, string(chars[j:end]))
                time.Sleep(6 * time.Millisecond)
            }
            fmt.Fprint(out, "\x1b[0m\n")
        }
    case 2: // fade-in: the whole wordmark brightens through several shades
        for _, f := range []string{"\x1b[38;5;238m","\x1b[38;5;24m","\x1b[38;5;31m","\x1b[38;5;45m",cliWordmarkSettle} {
            drawAll(func(int) string { return f })
            time.Sleep(95 * time.Millisecond)
        }
    case 3: // colour wave: a bright column sweeps left to right
        width := 0
        for _, r := range rows { if n := len([]rune(r)); n > width { width = n } }
        for c := 0; c < width+6; c += 2 {
            fmt.Fprint(out, "\x1b[H")
            for i, row := range rows {
                var b strings.Builder
                for x, ch := range []rune(row) {
                    if x >= c-3 && x <= c { b.WriteString("\x1b[1;97m") } else { b.WriteString(shades[i%len(shades)]) }
                    b.WriteRune(ch)
                }
                fmt.Fprint(out, b.String(), "\x1b[0m\n")
            }
            time.Sleep(20 * time.Millisecond)
        }
    default: // matrix rain, decrypt, doom fire, radar sweep, warp, assemble
        cliPlayWordmarkEffect(out, style-4)
    }
}

// cliLaunchStyleNames lists every launch animation in rotation order.
var cliLaunchStyleNames = []string{"sweep", "typewriter", "fade", "wave", "matrix", "decrypt", "fire", "radar", "warp", "assemble"}

// cliLaunchStyle returns the rotating launch style, unless VULNORA_ANIMATION
// names one (by name or number) to preview a specific animation.
func cliLaunchStyle() int {
    if want := strings.ToLower(strings.TrimSpace(os.Getenv("VULNORA_ANIMATION"))); want != "" {
        for i, name := range cliLaunchStyleNames {
            if want == name || want == strconv.Itoa(i) { return i }
        }
    }
    return cliRotatingStyleIndex(len(cliLaunchStyleNames), "last-animation-style")
}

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

// Interface accent colours are taken from the launch wordmark banner gradient
// (cliWordmarkGradient) so menus and the banner read as one identity:
//   #2ADFFF  banner mid/settle cyan  -> titles, section headings, accents
//   #16C8FC  banner deep cyan        -> bar behind the selected item, with
//                                       near-black bold text for contrast
// Muted text (footer hints, rules, captions) keeps the terminal's grey (90).
const (
    cliAccentSGR   = "1;38;2;42;223;255"
    cliSelectedSGR = "1;38;2;12;12;12;48;2;22;200;252"
)

// cliWriteFrame paints one full interactive screen without the visible blink a
// full clear (ESC[2J) causes on every keypress. It homes the cursor, overwrites
// the previous frame line by line (erasing each line's leftover tail with
// ESC[K), erases anything below the new frame (ESC[J), and sends it all in a
// single write with the cursor hidden while drawing.
func cliWriteFrame(out io.Writer, frame []byte) {
    var b bytes.Buffer
    b.WriteString("\x1b[?25l\x1b[H")
    b.Write(bytes.ReplaceAll(frame, []byte("\n"), []byte("\x1b[K\n")))
    b.WriteString("\x1b[K\x1b[J\x1b[?25h")
    _, _ = out.Write(b.Bytes())
}

// cliRenderThemedMenu is presentation only: the existing menu remains the sole
// owner of keyboard parsing, scan authorization and command dispatch.
// cliRenderThemedMenu renders a compact, two-column operator workspace.
// It is intentionally glyph-safe: no Unicode frames, no full-width ANSI
// background, and no terminal-width assumptions beyond a 62-column viewport.
// Selection and commands continue to be handled by cliMenu.menu.
func cliRenderThemedMenu(out io.Writer, title string, entries []string, selected int, banner, reportPath, wordmark string) {
    const width = 62
    const left = 33
    const right = width-left-3
    colored := cliColorsEnabled()
    color := func(s, code string) string {
        if !colored {return s}
        return "\x1b["+code+"m"+s+"\x1b[0m"
    }
    cyan := func(s string) string {return color(s,cliAccentSGR)}
    sel := func(s string) string {return color(s,cliSelectedSGR)}
    dim := func(s string) string {return color(s,"90")}
    strong := func(s string) string {return color(s,"1;37")}
    rule := strings.Repeat("-",width)
    home := banner != ""
    // The home screen shows the requested block wordmark when the viewport
    // fits it; narrower terminals retain the original compact heading.
    if home {
        tag := cliThemeClip(cliThemeTagline(banner),width)
        if !cliRenderBlockWordmark(out, wordmark, cliViewportWidth(), colored) {
            fmt.Fprintf(out,"%s  %s\n", cyan("VULNORA"), dim("PHP SECURITY ASSESSMENT"))
            fmt.Fprintln(out,dim(tag))
        } else {
            // Block wordmark is left-aligned at column 0; center its two caption
            // lines beneath it within the standard layout width.
            fmt.Fprintln(out,dim(cliThemeCenter("PHP Vulnerability & Exploitability Assessment",width)))
            fmt.Fprintln(out,dim(cliThemeCenter(tag,width)))
        }
    } else {
        fmt.Fprintln(out,cyan("VULNORA")+"  "+dim("SECURITY ASSESSMENT"))
    }
    fmt.Fprintln(out,dim(rule))
    if home {
        fmt.Fprintln(out,"MODE     Interactive")
        if reportPath=="" {reportPath="Unavailable"}
        fmt.Fprintln(out,"REPORTS  "+cliThemeClip(reportPath,width-9))
        fmt.Fprintln(out,dim(rule))
    }
    fmt.Fprintln(out)
    label := cliThemeSectionTitle(title)
    fmt.Fprintln(out,strong(cliThemeClip(label,width)))
    fmt.Fprintln(out)
    if home {
        // Left menu is navigable; the right pane explains the selected action.
        fmt.Fprintln(out,dim(cliThemeColumns("NAVIGATION","SELECTED OPERATION",left,right)))
        fmt.Fprintln(out,dim(cliThemeColumns(strings.Repeat("-",left),strings.Repeat("-",right),left,right)))
        detail := cliThemeDescription(title,selected)
        detailLines := cliThemeWrap(detail,right)
        // Entries are single-digit (the menu is single-keypress); Back/Exit are
        // shown only in the footer, not listed as options.
        total:=len(entries)
        if len(detailLines)>total {total=len(detailLines)}
        for i:=0;i<total;i++ {
            item:=""
            if i<len(entries) {
                item=fmt.Sprintf("  %d  %s",i+1,entries[i])
                if i==selected {item=fmt.Sprintf("> %d  %s",i+1,entries[i])}
            }
            note:=""
            if i<len(detailLines) {note=detailLines[i]}
            menuText:=cliThemeClip(item,left)
            noteText:=cliThemeClip(note,right)
            row:=cliThemeColumns(menuText,noteText,left,right)
            if i==selected {row=sel(row[:left])+row[left:]}
            fmt.Fprintln(out,row)
        }
    } else {
        fmt.Fprintln(out,dim("NAVIGATION"))
        for i,entry:=range entries {
            item:=fmt.Sprintf("  %d  %s",i+1,entry)
            if selected==i {item=fmt.Sprintf("> %d  %s",i+1,entry)}
            if selected==i {fmt.Fprintln(out,sel(cliThemeClip(item,width)))}
            if selected!=i {fmt.Fprintln(out,cliThemeClip(item,width))}
        }
    }
    fmt.Fprintln(out)
    fmt.Fprintln(out,dim(rule))
    fmt.Fprintln(out,dim("[Up/Down] Navigate  [Enter] Select  [Esc] Back  [0] Exit"))
}


// cliRenderBlockWordmark renders the complete block-font identity only when
// it fits the visible terminal. No frames or centering are added.
func cliRenderBlockWordmark(out io.Writer, wordmark string, viewport int, colored bool) bool {
    if strings.TrimSpace(wordmark) == "" { wordmark = cliLogo }
    rows := strings.Split(wordmark, "\n")
    for _, row := range rows {
        if len([]rune(row)) > viewport { return false }
    }
    for i, row := range rows {
        if colored { fmt.Fprintf(out, "%s%s\x1b[0m\n", cliWordmarkColor(i), row) } else { fmt.Fprintln(out, row) }
    }
    return true
}

// cliThemeCenter left-pads a line so it is centered within width, before any
// ANSI styling. Lines at or over width are returned unchanged.
func cliThemeCenter(s string, width int) string {
    n:=len([]rune(s))
    if n>=width {return s}
    return strings.Repeat(" ",(width-n)/2)+s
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
