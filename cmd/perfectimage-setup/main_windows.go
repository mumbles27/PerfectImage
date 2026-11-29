//go:build windows

// Command perfectimage-setup is PerfectImage-Setup.exe: a one-file Windows
// installer with setup windows. It carries perfectimage.exe and
// perfectimage-tray.exe (gzip-compressed in payload/, added by
// scripts/release) and can also install a newer release from GitHub.
//
// Double-click it, accept the administrator prompt and click Install.
// Command-line flags are those of "perfectimage setup" (--port, --hosts,
// --release, --repo, --uninstall, ...).
package main

import (
	"compress/gzip"
	"context"
	"embed"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime/debug"

	"github.com/mumbles27/PerfectImage/internal/setup"
)

// payload holds perfectimage.exe.gz and perfectimage-tray.exe.gz in release
// builds; a checkout only has README.md.
//
//go:embed payload
var payload embed.FS

// version is set at build time with -ldflags "-X main.version=v1.2.3".
var version = ""

func buildVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

func main() {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "setup" { // the elevated relaunch adds it
		args = args[1:]
	}
	args = append([]string{"--gui"}, args...)
	if setup.Elevated() {
		if dir, err := extract(); err == nil {
			defer os.RemoveAll(dir)
			args = append(args, "--source", dir)
		}
	}
	err := setup.Run(context.Background(), setup.Env{In: os.Stdin, Out: io.Discard, Version: buildVersion()}, args)
	if err != nil {
		os.Exit(1)
	}
}

var binaries = []string{"perfectimage.exe", "perfectimage-tray.exe"}

// extract writes the bundled binaries to a new temporary directory.
func extract() (string, error) {
	if _, err := fs.Stat(payload, "payload/"+binaries[0]+".gz"); err != nil {
		return "", errors.New("no bundled binaries")
	}
	dir, err := os.MkdirTemp("", "perfectimage-setup-")
	if err != nil {
		return "", err
	}
	for _, name := range binaries {
		if err := unpack("payload/"+name+".gz", filepath.Join(dir, name)); err != nil {
			os.RemoveAll(dir)
			return "", err
		}
	}
	return dir, nil
}

func unpack(src, dst string) error {
	f, err := payload.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, gz); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
