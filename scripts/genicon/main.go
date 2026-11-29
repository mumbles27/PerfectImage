// Command genicon writes the PerfectImage icon files (drawn by
// internal/brand) into a directory, by default packaging/icon:
//
//	perfectimage.ico     every size
//	perfectimage-N.png   one PNG per size, for docs and Linux desktops
//	status-*.png         the tray status variants at 64 px, for docs
//
// Run it after changing internal/brand (see packaging/README.md).
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/mumbles27/PerfectImage/internal/brand"
)

func main() {
	out := flag.String("out", filepath.Join("packaging", "icon"), "output directory")
	flag.Parse()
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fail(err)
	}
	write := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(*out, name), data, 0o644); err != nil {
			fail(err)
		}
		fmt.Println("wrote", filepath.Join(*out, name))
	}
	write("perfectimage.ico", brand.ICO(brand.StatusNone))
	for _, s := range []int{16, 32, 48, 256} {
		write(fmt.Sprintf("perfectimage-%d.png", s), brand.PNG(s, brand.StatusNone))
	}
	for name, st := range map[string]brand.Status{"ok": brand.StatusOK, "warn": brand.StatusWarn, "stopped": brand.StatusStopped} {
		write("status-"+name+".png", brand.PNG(64, st))
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "genicon:", err)
	os.Exit(1)
}
