//go:build !windows

package main

import (
    "os"
    "os/exec"
    "strconv"
    "strings"
)

func cliDetectedTerminalWidth() int {
    cmd:=exec.Command("stty","size")
    cmd.Stdin=os.Stdin
    output,err:=cmd.Output()
    if err!=nil{return 0}
    parts:=strings.Fields(string(output))
    if len(parts)!=2{return 0}
    cols,err:=strconv.Atoi(parts[1])
    if err!=nil{return 0}
    return cols
}
