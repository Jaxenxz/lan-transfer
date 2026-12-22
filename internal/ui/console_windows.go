//go:build windows

package ui

import (
	"os"
	"syscall"
	"unsafe"
)

const enableVirtualTerminalProcessing = 0x0004

var (
	kernel32                       = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode             = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode             = kernel32.NewProc("SetConsoleMode")
	procGetConsoleScreenBufferInfo = kernel32.NewProc("GetConsoleScreenBufferInfo")
	procSetConsoleOutputCP         = kernel32.NewProc("SetConsoleOutputCP")
	procSetConsoleCP               = kernel32.NewProc("SetConsoleCP")
)

// InitConsole configures UTF-8 code page and VT processing on Windows consoles
// so Thai prompts and flicker-free ANSI progress bars render properly.
func InitConsole() {
	const cpUTF8 = 65001
	_, _, _ = procSetConsoleOutputCP.Call(uintptr(cpUTF8))
	_, _, _ = procSetConsoleCP.Call(uintptr(cpUTF8))
	_ = enableVT()
}

type coord struct {
	X int16
	Y int16
}

type smallRect struct {
	Left   int16
	Top    int16
	Right  int16
	Bottom int16
}

type consoleScreenBufferInfo struct {
	Size              coord
	CursorPosition    coord
	Attributes        uint16
	Window            smallRect
	MaximumWindowSize coord
}

// enableVT attempts to enable ANSI escape sequences on Windows consoles.
func enableVT() bool {
	handle := syscall.Handle(os.Stdout.Fd())
	var mode uint32
	r1, _, _ := procGetConsoleMode.Call(uintptr(handle), uintptr(unsafe.Pointer(&mode)))
	if r1 == 0 {
		return false
	}
	mode |= enableVirtualTerminalProcessing
	r2, _, _ := procSetConsoleMode.Call(uintptr(handle), uintptr(mode))
	return r2 != 0
}

// terminalWidth returns the current Windows console width, or 100 as fallback.
func terminalWidth() int {
	handle := syscall.Handle(os.Stdout.Fd())
	var info consoleScreenBufferInfo
	r1, _, _ := procGetConsoleScreenBufferInfo.Call(uintptr(handle), uintptr(unsafe.Pointer(&info)))
	if r1 == 0 {
		return 100
	}
	w := int(info.Window.Right - info.Window.Left + 1)
	if w < 40 {
		return 100
	}
	return w
}
