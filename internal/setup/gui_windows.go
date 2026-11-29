//go:build windows

package setup

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/ncruces/zenity"
	"golang.org/x/sys/windows"

	"github.com/mumbles27/PerfectImage/internal/brand"
	"github.com/mumbles27/PerfectImage/internal/config"
)

// versionChoice is an installable version: the one bundled in setup.exe
// (SourceDir) or a GitHub release.
type versionChoice struct {
	Tag     string
	Label   string
	Bundled bool
	Release Release
}

// gui is one run of the setup windows.
type gui struct {
	ctx      context.Context
	env      Env
	o        Options
	explicit bool
	icon     string
	log      io.Writer
	logPath  string

	upgrade   bool
	installed string // installed version, when upgrading
	choices   []versionChoice
	sel       int
	listErr   error
	portNote  string // why the console moved to another port, for the summary
}

func (g *gui) opts(extra ...zenity.Option) []zenity.Option {
	o := []zenity.Option{zenity.Title("PerfectImage setup"), zenity.Width(560)}
	if g.icon != "" {
		o = append(o, zenity.WindowIcon(g.icon))
	}
	return append(o, extra...)
}

func (g *gui) fail(err error) error {
	msg := "Setup failed:\n\n" + err.Error()
	if g.logPath != "" {
		msg += "\n\nThe full log is in " + g.logPath
	}
	_ = zenity.Error(msg, g.opts()...)
	return err
}

// runGUI is setup with windows: a summary with Install, optional
// customizing, a progress window and a result window.
func runGUI(ctx context.Context, env Env, o Options, explicit bool, args []string) error {
	g := &gui{ctx: ctx, env: env, o: o, explicit: explicit}
	if p := filepath.Join(os.TempDir(), "perfectimage-setup.ico"); os.WriteFile(p, brand.ICO(brand.StatusNone, 16, 24, 32, 48, 64, 256), 0o644) == nil {
		g.icon = p
	}
	if !elevated() {
		_, err := relaunchElevated(env, args)
		if err != nil {
			_ = zenity.Error(err.Error(), g.opts()...)
		}
		return err
	}
	g.logPath = filepath.Join(os.TempDir(), "PerfectImage-setup.log")
	if f, err := os.Create(g.logPath); err == nil {
		defer f.Close()
		g.log = f
	} else {
		g.log, g.logPath = io.Discard, ""
	}
	fmt.Fprintf(g.log, "PerfectImage %s setup, %s\n", env.Version, time.Now().Format(time.RFC3339))

	g.upgrade = fileExists(g.o.ConfigPath)
	if g.upgrade {
		g.installed = installedVersion(g.o.InstallDir)
	}
	if g.o.Uninstall {
		return g.uninstall()
	}
	if g.upgrade {
		if cfg, err := config.Load(g.o.ConfigPath); err == nil {
			if p := listenPort(cfg.Server.Listen); p > 0 {
				g.o.Port = p
			}
		}
	}
	if len(g.o.Hosts) == 0 {
		g.o.Hosts = localHosts()
	}
	// The installer makes the same choice again; this shows it up front.
	if p, who := pickPort(g.o.Port); who != "" {
		if p == g.o.Port {
			return g.fail(fmt.Errorf("port %d is used by %s and no free port was found after it; stop that program and run setup again", p, who))
		}
		g.portNote = fmt.Sprintf("Port %d is already used by %s, so the web console will use port %d.\n\n", g.o.Port, who, p)
		g.o.Port = p
	}
	g.loadVersions()
	if len(g.choices) == 0 {
		return g.fail(fmt.Errorf("this setup has no version included and the GitHub releases of %s could not be listed: %v", g.o.Repo, g.listErr))
	}

	for {
		err := zenity.Question(g.summary(), g.opts(zenity.OKLabel(g.actionLabel()), zenity.CancelLabel("Cancel"),
			zenity.ExtraButton("Customize..."), zenity.Icon(g.iconOr(zenity.QuestionIcon)))...)
		switch {
		case err == nil:
			return g.install()
		case errors.Is(err, zenity.ErrExtraButton):
			if done, err := g.customize(); done {
				return err
			}
		default:
			return nil // canceled
		}
	}
}

func (g *gui) iconOr(def zenity.DialogIcon) any {
	if g.icon != "" {
		return g.icon
	}
	return def
}

// loadVersions lists the bundled version and the GitHub releases, and
// selects the newest (the bundled one on a tie).
func (g *gui) loadVersions() {
	if g.o.SourceDir != "" {
		g.choices = append(g.choices, versionChoice{Tag: g.env.Version, Label: g.env.Version + " (included in this setup)", Bundled: true})
	}
	rels, err := ListReleases(g.ctx, g.o.Repo)
	g.listErr = err
	if err != nil {
		fmt.Fprintf(g.log, "GitHub releases: %v\n", err)
	}
	for _, r := range rels {
		if g.o.SourceDir != "" && r.Tag == g.env.Version {
			continue
		}
		g.choices = append(g.choices, versionChoice{Tag: r.Tag, Label: r.Label() + " (download from GitHub)", Release: r})
	}
	g.sel = 0
	for i, c := range g.choices {
		// Newest wins; a pre-release only beats a stable bundled version
		// when nothing stable is newer.
		if CompareVersions(c.Tag, g.choices[g.sel].Tag) > 0 && (!c.Release.Prerelease || g.choices[g.sel].Bundled && isPre(g.choices[g.sel].Tag)) {
			g.sel = i
		}
	}
}

func isPre(tag string) bool { _, pre := splitVersion(tag); return pre != "" }

func (g *gui) actionLabel() string {
	switch {
	case !g.upgrade:
		return "Install"
	case g.installed != "" && g.installed == g.choices[g.sel].Tag:
		return "Reinstall"
	}
	return "Upgrade"
}

func (g *gui) summary() string {
	c := g.choices[g.sel]
	from := "included in this setup"
	if !c.Bundled {
		from = "downloaded from GitHub"
	}
	var b strings.Builder
	if g.upgrade {
		inst := g.installed
		if inst == "" {
			inst = "PerfectImage"
		}
		fmt.Fprintf(&b, "%s is installed. Setup will %s it with %s (%s), keeping the configuration and data.\n\n",
			inst, strings.ToLower(g.actionLabel()), c.Tag, from)
	} else {
		fmt.Fprintf(&b, "Setup will install PerfectImage %s (%s) as a Windows service.\n\n", c.Tag, from)
	}
	b.WriteString(g.portNote)
	fmt.Fprintf(&b, "Web console:  https://%s:%d/\n", firstOr(g.o.Hosts, "localhost"), g.o.Port)
	fmt.Fprintf(&b, "Program:  %s\n", g.o.InstallDir)
	fmt.Fprintf(&b, "Data:  %s\n", g.o.DataDir)
	fmt.Fprintf(&b, "Firewall:  %s\n", map[bool]string{true: "open TCP " + strconv.Itoa(g.o.Port), false: "unchanged"}[g.o.Firewall])
	fmt.Fprintf(&b, "Tray icon:  %s\n", map[bool]string{true: "at every sign-in", false: "no"}[g.o.Tray])
	if !g.upgrade {
		fmt.Fprintf(&b, "Packer:  %s\n", orText(g.o.PackerVersion, "use packer from PATH"))
	}
	if g.listErr != nil {
		b.WriteString("\n(GitHub releases could not be listed, so only the included version is offered.)\n")
	}
	fmt.Fprintf(&b, "\nClick %s, or Customize to change the version or settings.", g.actionLabel())
	return b.String()
}

// customize shows the settings as a list; picking one edits it. done is
// true when the user uninstalled from here.
func (g *gui) customize() (bool, error) {
	for {
		items := []string{"Version: " + g.choices[g.sel].Tag}
		if !g.upgrade {
			items = append(items,
				"Web console port: "+strconv.Itoa(g.o.Port),
				"Certificate names: "+strings.Join(g.o.Hosts, ", "),
				"Program folder: "+g.o.InstallDir,
				"Data folder: "+g.o.DataDir,
				"Packer version: "+orText(g.o.PackerVersion, "(use packer from PATH)"))
		}
		items = append(items, "Firewall and tray icon")
		if g.upgrade {
			items = append(items, "Uninstall PerfectImage...")
		}
		pick, err := zenity.List("Choose a setting to change, then Back to return to the summary.", items,
			g.opts(zenity.OKLabel("Change..."), zenity.CancelLabel("Back"), zenity.Height(420))...)
		if err != nil || pick == "" {
			return false, nil
		}
		key, _, _ := strings.Cut(pick, ":")
		switch {
		case key == "Version":
			g.pickVersion()
		case key == "Web console port":
			if v, ok := g.entry("HTTPS port for the web console (1-65535):", strconv.Itoa(g.o.Port)); ok {
				if n, err := strconv.Atoi(v); err == nil && n > 0 && n < 65536 {
					if who := portConflict(n); who != "" {
						_ = zenity.Error(fmt.Sprintf("Port %d is used by %s. Choose another port.", n, who), g.opts()...)
					} else {
						g.o.Port, g.portNote = n, ""
					}
				} else {
					_ = zenity.Error("Enter a number from 1 to 65535.", g.opts()...)
				}
			}
		case key == "Certificate names":
			if v, ok := g.entry("Host names and IP addresses for the HTTPS certificate, separated by commas:", strings.Join(g.o.Hosts, ", ")); ok && strings.TrimSpace(v) != "" {
				g.o.Hosts = splitList(v)
			}
		case key == "Program folder":
			if v, ok := g.entry("Folder for the program files:", g.o.InstallDir); ok && v != "" {
				g.o.InstallDir = v
			}
		case key == "Data folder":
			if v, ok := g.entry("Folder for the database, logs, keys and builds:", g.o.DataDir); ok && v != "" {
				g.o.DataDir = v
				if !g.explicit {
					g.o.ConfigPath = defaultConfigPath(v)
				}
			}
		case key == "Packer version":
			if v, ok := g.entry("Packer version to download when the server has none (leave empty to use packer from PATH):", g.o.PackerVersion); ok {
				g.o.PackerVersion = strings.TrimSpace(v)
			}
		case key == "Firewall and tray icon":
			fw := "Open the web console port in Windows Firewall"
			tray := "Show the PerfectImage tray icon at every sign-in"
			var def []string
			if g.o.Firewall {
				def = append(def, fw)
			}
			if g.o.Tray {
				def = append(def, tray)
			}
			got, err := zenity.ListMultiple("Options:", []string{fw, tray}, g.opts(zenity.CheckList(), zenity.DefaultItems(def...), zenity.Height(260))...)
			if err == nil {
				g.o.Firewall, g.o.Tray = contains(got, fw), contains(got, tray)
			}
		case strings.HasPrefix(pick, "Uninstall"):
			g.o.Uninstall = true
			return true, g.uninstall()
		}
	}
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func (g *gui) entry(text, def string) (string, bool) {
	v, err := zenity.Entry(text, g.opts(zenity.EntryText(def))...)
	return strings.TrimSpace(v), err == nil
}

func (g *gui) pickVersion() {
	labels := make([]string, len(g.choices))
	for i, c := range g.choices {
		labels[i] = c.Label
	}
	text := "Version to install:"
	if g.listErr != nil {
		text += "\n(GitHub releases could not be listed: " + g.listErr.Error() + ")"
	}
	got, err := zenity.List(text, labels, g.opts(zenity.DefaultItems(labels[g.sel]), zenity.Height(420), zenity.OKLabel("Select"))...)
	if err != nil {
		return
	}
	for i, l := range labels {
		if l == got {
			g.sel = i
		}
	}
}

// lineWriter calls fn for every complete line written to it.
type lineWriter struct {
	buf []byte
	fn  func(string)
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	for {
		i := strings.IndexByte(string(w.buf), '\n')
		if i < 0 {
			return len(p), nil
		}
		w.fn(strings.TrimRight(string(w.buf[:i]), "\r"))
		w.buf = w.buf[i+1:]
	}
}

func (g *gui) install() error {
	c := g.choices[g.sel]
	dlg, err := zenity.Progress(g.opts(zenity.MaxValue(100), zenity.NoCancel())...)
	if err != nil {
		return g.fail(err)
	}
	closeDlg := func() { _ = dlg.Complete(); _ = dlg.Close() }
	value := 0
	set := func(v int, text string) {
		if v > value {
			value = v
			_ = dlg.Value(v)
		}
		if text != "" {
			_ = dlg.Text(text)
		}
	}
	o := g.o
	o.Yes = true
	if !c.Bundled {
		set(1, "Downloading PerfectImage "+c.Tag+" from GitHub...")
		dir, err := os.MkdirTemp("", "perfectimage-release-")
		if err != nil {
			closeDlg()
			return g.fail(err)
		}
		defer os.RemoveAll(dir)
		bin, err := Download(g.ctx, c.Release, dir, func(done, total int64) {
			if total > 0 {
				set(int(done*40/total), fmt.Sprintf("Downloading PerfectImage %s from GitHub... %d of %d MB", c.Tag, done>>20, total>>20))
			}
		})
		if err != nil {
			closeDlg()
			return g.fail(err)
		}
		fmt.Fprintf(g.log, "downloaded and verified %s\n", c.Release.archiveName)
		o.SourceDir = bin
	}
	steps := 0
	out := &lineWriter{fn: func(line string) {
		fmt.Fprintln(g.log, line)
		if strings.HasPrefix(line, "  - ") {
			steps++
			set(min(40+steps*6, 97), strings.TrimPrefix(line, "  - "))
		}
	}}
	s := &installer{env: Env{In: strings.NewReader(""), Out: out, Version: g.env.Version}, o: o, in: newEmptyReader()}
	set(40, "Installing...")
	err = s.run(g.ctx, g.explicit)
	closeDlg()
	if err != nil {
		return g.fail(err)
	}
	return g.done(s)
}

// done shows the result: the console address and the first password.
func (g *gui) done(s *installer) error {
	verb := "installed"
	if s.upgraded {
		verb = "upgraded"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "PerfectImage %s is %s and running.\n\nWeb console:  %s\n", g.choices[g.sel].Tag, verb, s.url)
	if s.adminPass != "" {
		fmt.Fprintf(&b, "\nFirst sign-in\nUser:  %s\nOne-time password:  %s\n\nYou must change the password at first sign-in.\n", s.adminUser, s.adminPass)
	}
	b.WriteString("\nThe certificate is self-signed: the browser asks you to accept it once.")
	if g.o.Tray {
		b.WriteString("\nThe tray icon shows the service status and opens the console.")
	}
	for {
		opts := g.opts(zenity.OKLabel("Open console"), zenity.CancelLabel("Close"), zenity.Icon(g.iconOr(zenity.InfoIcon)))
		if s.adminPass != "" {
			opts = append(opts, zenity.ExtraButton("Copy password"))
		}
		err := zenity.Question(b.String(), opts...)
		switch {
		case err == nil:
			openURL(s.url)
			return nil
		case errors.Is(err, zenity.ErrExtraButton):
			_ = setClipboard(s.adminPass)
		default:
			return nil
		}
	}
}

func (g *gui) uninstall() error {
	inst := g.installed
	if inst == "" {
		inst = "PerfectImage"
	} else {
		inst = "PerfectImage " + inst
	}
	text := fmt.Sprintf("Uninstall %s?\n\nThis removes the service, the firewall rule, the tray icon, the Start menu entry and the program files in %s.\n\nThe data in %s (database, backups, keys and configuration) is kept.",
		inst, g.o.InstallDir, g.o.DataDir)
	if err := zenity.Question(text, g.opts(zenity.OKLabel("Uninstall"), zenity.CancelLabel("Cancel"), zenity.Icon(zenity.WarningIcon))...); err != nil {
		return nil
	}
	dlg, err := zenity.Progress(g.opts(zenity.Pulsate(), zenity.NoCancel())...)
	if err != nil {
		return g.fail(err)
	}
	_ = dlg.Text("Removing PerfectImage...")
	out := &lineWriter{fn: func(line string) {
		fmt.Fprintln(g.log, line)
		if strings.HasPrefix(line, "  - ") {
			_ = dlg.Text(strings.TrimPrefix(line, "  - "))
		}
	}}
	o := g.o
	o.Yes = true
	s := &installer{env: Env{In: strings.NewReader(""), Out: out, Version: g.env.Version}, o: o, in: newEmptyReader()}
	err = s.uninstall(g.ctx)
	_ = dlg.Complete()
	_ = dlg.Close()
	if err != nil {
		return g.fail(err)
	}
	_ = zenity.Info(fmt.Sprintf("%s is uninstalled.\n\nThe data in %s was kept. Delete it yourself when you no longer need it.", inst, g.o.DataDir),
		g.opts(zenity.Icon(zenity.InfoIcon))...)
	return nil
}

// installedVersion runs "<dir>\perfectimage.exe version".
func installedVersion(dir string) string {
	exe := filepath.Join(dir, exeName)
	if !fileExists(exe) {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "version")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func openURL(url string) {
	verb, _ := windows.UTF16PtrFromString("open")
	file, _ := windows.UTF16PtrFromString(url)
	_ = windows.ShellExecute(0, verb, file, nil, nil, windows.SW_SHOWNORMAL)
}

var (
	user32               = windows.NewLazySystemDLL("user32.dll")
	procOpenClipboard    = user32.NewProc("OpenClipboard")
	procCloseClipboard   = user32.NewProc("CloseClipboard")
	procEmptyClipboard   = user32.NewProc("EmptyClipboard")
	procSetClipboardData = user32.NewProc("SetClipboardData")
	procGlobalAlloc      = kernel32.NewProc("GlobalAlloc")
	procGlobalLock       = kernel32.NewProc("GlobalLock")
	procGlobalUnlock     = kernel32.NewProc("GlobalUnlock")
	procRtlMoveMemory    = kernel32.NewProc("RtlMoveMemory")
)

func newEmptyReader() *bufio.Reader { return bufio.NewReader(strings.NewReader("")) }

// setClipboard puts text on the clipboard (CF_UNICODETEXT).
func setClipboard(text string) error {
	const cfUnicodeText, gmemMoveable = 13, 0x0002
	u, err := windows.UTF16FromString(text)
	if err != nil {
		return err
	}
	if r, _, err := procOpenClipboard.Call(0); r == 0 {
		return err
	}
	defer procCloseClipboard.Call()
	procEmptyClipboard.Call()
	size := uintptr(len(u) * 2)
	h, _, err := procGlobalAlloc.Call(gmemMoveable, size)
	if h == 0 {
		return err
	}
	p, _, err := procGlobalLock.Call(h)
	if p == 0 {
		return err
	}
	procRtlMoveMemory.Call(p, uintptr(unsafe.Pointer(&u[0])), size)
	procGlobalUnlock.Call(h)
	if r, _, err := procSetClipboardData.Call(cfUnicodeText, h); r == 0 {
		return err
	}
	return nil
}
