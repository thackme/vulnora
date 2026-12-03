//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func cliStty(args ...string) ([]byte, error) {
	cmd := exec.Command("stty", args...)
	cmd.Stdin = os.Stdin
	return cmd.Output()
}

// cliConsoleKey reads one character from a real POSIX terminal, temporarily
// disabling canonical input and echo. Every exit path restores the original mode.
func cliConsoleKey() (string, error) {
	original, err := cliStty("-g")
	if err != nil {
		return "", fmt.Errorf("terminal keyboard unavailable: %w", err)
	}
	saved := strings.TrimSpace(string(original))
	defer func() { _, _ = cliStty(saved) }()
	if _, err := cliStty("-echo", "-icanon", "-isig", "min", "1", "time", "0"); err != nil {
		return "", err
	}
	var bytebuf [1]byte
	if _, err := os.Stdin.Read(bytebuf[:]); err != nil {
		return "", err
	}
	switch bytebuf[0] {
	case '\r', '\n':
		return "enter", nil
	case 3:
		return "esc", nil
	case 27:
		// A lone Esc should return promptly; arrow keys arrive as ESC [ A/B.
		if _, err := cliStty("min", "0", "time", "1"); err != nil {
			return "esc", nil
		}
		n, err := os.Stdin.Read(bytebuf[:])
		if err != nil || n == 0 || bytebuf[0] != '[' {
			return "esc", nil
		}
		n, err = os.Stdin.Read(bytebuf[:])
		if err != nil || n == 0 {
			return "esc", nil
		}
		switch bytebuf[0] {
		case 'A': return "up", nil
		case 'B': return "down", nil
		case 'C': return "right", nil
		case 'D': return "left", nil
		}
		return "esc", nil
	default:
		return string(bytebuf[:]), nil
	}
}
