// Command release builds the PerfectImage release files into dist/:
//
//	PerfectImage-Setup-<version>.exe
//	    one-file Windows installer with setup windows (payload: the two exes)
//
//	perfectimage-<version>-windows-amd64.zip
//	    perfectimage.exe        the service and CLI (console)
//	    perfectimage-tray.exe   the same program built without a console, for the tray icon
//	    install.cmd             guided install/upgrade (double-click)
//	    uninstall.cmd
//	perfectimage-<version>-linux-<arch>.tar.gz
//	    perfectimage, install.sh, uninstall.sh, perfectimage.service
//
// Both also hold config.example.yaml, README.md, INSTALL.md, LICENSE and
// docs/. SHA256SUMS lists the archives.
//
//	go run ./scripts/release [-version v1.2.3] [-targets windows/amd64,linux/amd64,linux/arm64]
//
// The version defaults to `git describe --tags --always --dirty`.
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type file struct {
	name string // path inside the archive, below the top directory
	src  string // file on disk
	mode int64
}

func main() {
	version := flag.String("version", "", "version to stamp (default: git describe)")
	out := flag.String("out", "dist", "output directory")
	targets := flag.String("targets", "windows/amd64,linux/amd64,linux/arm64", "GOOS/GOARCH list")
	flag.Parse()
	if *version == "" {
		*version = gitDescribe()
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fail(err)
	}
	build := filepath.Join(*out, "build")
	_ = os.RemoveAll(build)

	docs := docFiles()
	var archives []string
	for _, t := range strings.Split(*targets, ",") {
		goos, goarch, ok := strings.Cut(strings.TrimSpace(t), "/")
		if !ok {
			fail(fmt.Errorf("bad target %q", t))
		}
		dir := filepath.Join(build, goos+"-"+goarch)
		var files []file
		if goos == "windows" {
			exe := filepath.Join(dir, "perfectimage.exe")
			tray := filepath.Join(dir, "perfectimage-tray.exe")
			goBuild(goos, goarch, *version, exe, "")
			goBuild(goos, goarch, *version, tray, "-H windowsgui")
			setupExe := filepath.Join(*out, fmt.Sprintf("PerfectImage-Setup-%s.exe", *version))
			if err := buildSetup(goarch, *version, setupExe, exe, tray); err != nil {
				fail(err)
			}
			fmt.Println("wrote", setupExe)
			archives = append(archives, setupExe)
			files = append(files,
				file{"perfectimage.exe", exe, 0o755},
				file{"perfectimage-tray.exe", tray, 0o755},
				file{"install.cmd", "packaging/windows/install.cmd", 0o755},
				file{"uninstall.cmd", "packaging/windows/uninstall.cmd", 0o755},
			)
		} else {
			bin := filepath.Join(dir, "perfectimage")
			goBuild(goos, goarch, *version, bin, "")
			files = append(files,
				file{"perfectimage", bin, 0o755},
				file{"install.sh", "packaging/linux/install.sh", 0o755},
				file{"uninstall.sh", "packaging/linux/uninstall.sh", 0o755},
				file{"perfectimage.service", "packaging/perfectimage.service", 0o644},
			)
		}
		files = append(files,
			file{"config.example.yaml", "config.example.yaml", 0o644},
			file{"README.md", "README.md", 0o644},
			file{"INSTALL.md", "docs/install.md", 0o644},
			file{"LICENSE", "LICENSE", 0o644},
		)
		files = append(files, docs...)
		top := fmt.Sprintf("perfectimage-%s-%s-%s", *version, goos, goarch)
		var name string
		var err error
		if goos == "windows" {
			name = filepath.Join(*out, top+".zip")
			err = writeZip(name, top, files)
		} else {
			name = filepath.Join(*out, top+".tar.gz")
			err = writeTarGz(name, top, files)
		}
		if err != nil {
			fail(err)
		}
		fmt.Println("wrote", name)
		archives = append(archives, name)
	}
	_ = os.RemoveAll(build)
	if err := writeSums(filepath.Join(*out, "SHA256SUMS"), archives); err != nil {
		fail(err)
	}
	fmt.Println("wrote", filepath.Join(*out, "SHA256SUMS"))
}

func gitDescribe() string {
	b, err := exec.Command("git", "describe", "--tags", "--always", "--dirty").Output()
	if err != nil {
		return "dev"
	}
	return strings.TrimSpace(string(b))
}

func goBuild(goos, goarch, version, out, extraLD string) {
	goBuildPkg(goos, goarch, version, out, extraLD, "./cmd/perfectimage")
}

func goBuildPkg(goos, goarch, version, out, extraLD, pkg string) {
	ld := "-s -w -X main.version=" + version
	if extraLD != "" {
		ld += " " + extraLD
	}
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", ld, "-o", out, pkg)
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	fmt.Printf("building %s/%s -> %s\n", goos, goarch, out)
	if err := cmd.Run(); err != nil {
		fail(fmt.Errorf("go build %s/%s: %w", goos, goarch, err))
	}
}

// setupPayload is where PerfectImage-Setup.exe embeds its binaries from.
const setupPayload = "cmd/perfectimage-setup/payload"

// buildSetup builds the one-file Windows installer with the two binaries
// gzip-compressed inside it.
func buildSetup(goarch, version, out string, binaries ...string) error {
	var written []string
	defer func() {
		for _, p := range written {
			os.Remove(p)
		}
	}()
	for _, b := range binaries {
		dst := filepath.Join(setupPayload, filepath.Base(b)+".gz")
		if err := gzipFile(b, dst); err != nil {
			return fmt.Errorf("payload %s: %w", b, err)
		}
		written = append(written, dst)
	}
	goBuildPkg("windows", goarch, version, out, "-H windowsgui", "./cmd/perfectimage-setup")
	return nil
}

func gzipFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	zw, err := gzip.NewWriterLevel(out, gzip.BestCompression)
	if err != nil {
		out.Close()
		return err
	}
	if _, err := io.Copy(zw, in); err != nil {
		out.Close()
		return err
	}
	if err := zw.Close(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func docFiles() []file {
	matches, err := filepath.Glob("docs/*.md")
	if err != nil {
		fail(err)
	}
	sort.Strings(matches)
	var out []file
	for _, m := range matches {
		out = append(out, file{"docs/" + filepath.Base(m), m, 0o644})
	}
	return out
}

func writeZip(name, top string, files []file) error {
	f, err := os.Create(name)
	if err != nil {
		return err
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	now := time.Now()
	for _, fl := range files {
		h := &zip.FileHeader{Name: path.Join(top, fl.name), Method: zip.Deflate, Modified: now}
		h.SetMode(os.FileMode(fl.mode))
		w, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		if err := copyInto(w, fl.src); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return f.Close()
}

func writeTarGz(name, top string, files []file) error {
	f, err := os.Create(name)
	if err != nil {
		return err
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	now := time.Now()
	for _, fl := range files {
		fi, err := os.Stat(fl.src)
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: path.Join(top, fl.name), Mode: fl.mode, Size: fi.Size(), ModTime: now, Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		if err := copyInto(tw, fl.src); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	return f.Close()
}

func copyInto(w io.Writer, src string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	_, err = io.Copy(w, in)
	return err
}

func writeSums(name string, files []string) error {
	var b strings.Builder
	for _, p := range files {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		f.Close()
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s  %s\n", hex.EncodeToString(h.Sum(nil)), filepath.Base(p))
	}
	return os.WriteFile(name, []byte(b.String()), 0o644)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "release:", err)
	os.Exit(1)
}
