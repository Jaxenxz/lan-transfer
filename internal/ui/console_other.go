//go:build !windows

package ui

// InitConsole is a no-op on non-Windows platforms.
func InitConsole() {}

func enableVT() bool {
	return true
}

func terminalWidth() int {
	return 100
}
