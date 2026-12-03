//go:build windows

package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	cliKernel32 = syscall.NewLazyDLL("kernel32.dll")
	cliStdHandle = cliKernel32.NewProc("GetStdHandle")
	cliGetConsoleMode = cliKernel32.NewProc("GetConsoleMode")
	cliSetConsoleMode = cliKernel32.NewProc("SetConsoleMode")
	cliReadConsoleInput = cliKernel32.NewProc("ReadConsoleInputW")
)

func cliConsoleKey() (string, error) {
	const stdInputHandle = uint32(0xfffffff6)
	handle, _, err := cliStdHandle.Call(uintptr(stdInputHandle))
	if handle == 0 || handle == ^uintptr(0) {
		return "", fmt.Errorf("GetStdHandle: %w", err)
	}
	var mode uint32
	ok, _, err := cliGetConsoleMode.Call(handle, uintptr(unsafe.Pointer(&mode)))
	if ok == 0 { return "", fmt.Errorf("GetConsoleMode: %w", err) }
	// Disable line input and echo; retain processed input for Ctrl+C handling.
	newMode := mode &^ uint32(0x0001|0x0002|0x0004)
	ok, _, err = cliSetConsoleMode.Call(handle, uintptr(newMode))
	if ok == 0 { return "", fmt.Errorf("SetConsoleMode: %w", err) }
	defer cliSetConsoleMode.Call(handle, uintptr(mode))

	for {
		var rec [20]byte // INPUT_RECORD, including KEY_EVENT_RECORD
		var count uint32
		ok, _, err = cliReadConsoleInput.Call(handle,
			uintptr(unsafe.Pointer(&rec[0])), 1, uintptr(unsafe.Pointer(&count)))
		if ok == 0 { return "", fmt.Errorf("ReadConsoleInputW: %w", err) }
		if count == 0 || rec[0] != 1 || rec[4] == 0 { continue }
		vk := uint16(rec[10]) | uint16(rec[11])<<8
		ch := uint16(rec[14]) | uint16(rec[15])<<8
		switch vk {
		case 0x26: return "up", nil
		case 0x28: return "down", nil
		case 0x25: return "left", nil
		case 0x27: return "right", nil
		case 0x0d: return "enter", nil
		case 0x1b: return "esc", nil
		}
		if ch == 3 { return "esc", nil }
		if ch >= 32 && ch <= 126 {
			return string(rune(ch)), nil
		}
	}
}
