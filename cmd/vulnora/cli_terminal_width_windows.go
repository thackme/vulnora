//go:build windows

package main

import (
    "syscall"
    "unsafe"
)

// Mirrors the Win32 CONSOLE_SCREEN_BUFFER_INFO memory layout.
type cliConsoleBufferInfo struct {
    SizeX,SizeY int16
    CursorX,CursorY int16
    Attributes uint16
    Left,Top,Right,Bottom int16
    MaximumX,MaximumY int16
}

func cliDetectedTerminalWidth() int {
    kernel:=syscall.NewLazyDLL("kernel32.dll")
    handleProc:=kernel.NewProc("GetStdHandle")
    infoProc:=kernel.NewProc("GetConsoleScreenBufferInfo")
    // STD_OUTPUT_HANDLE (-11)
    handle,_,_:=handleProc.Call(uintptr(uint32(0xfffffff5)))
    if handle==0||handle==^uintptr(0){return 0}
    var info cliConsoleBufferInfo
    ok,_,_:=infoProc.Call(handle,uintptr(unsafe.Pointer(&info)))
    if ok==0{return 0}
    // Use the visible window, not the scrollback buffer.
    return int(info.Right-info.Left)+1
}
