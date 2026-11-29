//go:build !windows

// Command perfectimage-setup is the Windows installer (PerfectImage-Setup.exe).
// On Linux, use install.sh from the release archive or "perfectimage setup".
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "PerfectImage-Setup is the Windows installer. On Linux run: sudo ./install.sh (or: sudo perfectimage setup --release latest)")
	os.Exit(2)
}
