// Package setup is the guided installer behind "perfectimage setup" (and a
// double-click on perfectimage.exe). It installs or upgrades PerfectImage as
// a Windows service or systemd unit:
//
//  1. asks a few questions (all have defaults; --yes accepts them)
//  2. copies the binaries to the install directory
//  3. creates the data directory, readable only by the service and
//     administrators
//  4. writes a minimal config.yaml (an existing one is kept on upgrade)
//  5. registers and starts the service, opens the firewall port and, on
//     Windows, registers the tray icon for every user's sign-in
//  6. waits for the web console and prints its URL and, on a first install,
//     the one-time admin password
//
// "perfectimage setup --uninstall" removes the service, firewall rule, tray
// registration and binaries, and keeps the data directory.
package setup

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mumbles27/PerfectImage/internal/config"
)

// DefaultPackerVersion is the Packer release setup configures for download
// when the host has no packer binary.
const DefaultPackerVersion = "1.16.3"

// Options are the installer's choices.
type Options struct {
	InstallDir    string
	DataDir       string
	ConfigPath    string
	Port          int
	Hosts         []string
	PackerVersion string
	Firewall      bool
	Tray          bool

	Yes       bool
	Pause     bool
	Uninstall bool
	// GUI runs setup with windows instead of console prompts (Windows).
	GUI bool
	// SourceDir holds perfectimage.exe and perfectimage-tray.exe to install;
	// default: the directory of the running binary.
	SourceDir string
	// Release, when set ("latest" or a tag), downloads that release from
	// GitHub and installs it instead of the local binaries.
	Release string
	// Repo is the GitHub repository releases come from (owner/name).
	Repo string

	// child is set in the elevated copy that a non-elevated setup started;
	// the parent starts the tray icon as the signed-in user.
	child bool
}

// Env is where setup reads answers and writes progress.
type Env struct {
	In      io.Reader
	Out     io.Writer
	Version string
}

// Run parses the setup flags and runs the installer.
func Run(ctx context.Context, env Env, args []string) error {
	o := defaults()
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(env.Out)
	fs.StringVar(&o.InstallDir, "install-dir", o.InstallDir, "directory for the program files")
	fs.StringVar(&o.DataDir, "data-dir", o.DataDir, "directory for the database, logs, keys and builds")
	fs.StringVar(&o.ConfigPath, "config", "", "config file (default: "+o.ConfigPath+")")
	fs.IntVar(&o.Port, "port", o.Port, "HTTPS port of the web console")
	hosts := fs.String("hosts", "", "comma-separated host names and IPs for the self-signed certificate (default: this computer's)")
	fs.StringVar(&o.PackerVersion, "packer-version", o.PackerVersion, "Packer release to download when the host has none (empty: use packer from PATH)")
	noFirewall := fs.Bool("no-firewall", false, "do not open the port in the firewall")
	noTray := fs.Bool("no-tray", false, "do not register the tray icon (Windows)")
	fs.BoolVar(&o.Yes, "yes", false, "accept the defaults and flags without asking")
	fs.BoolVar(&o.Pause, "pause", false, "wait for Enter before exiting (used when started by a double-click)")
	fs.BoolVar(&o.child, "elevated-child", false, "internal: set by a non-elevated setup that relaunched itself")
	fs.BoolVar(&o.GUI, "gui", false, "show setup windows instead of console prompts (Windows)")
	fs.StringVar(&o.SourceDir, "source", "", "directory with the binaries to install (default: this binary's directory)")
	fs.StringVar(&o.Release, "release", "", `download and install a GitHub release: "latest" or a tag such as v1.2.0`)
	fs.StringVar(&o.Repo, "repo", DefaultRepo, "GitHub repository (owner/name) for --release and the setup window's version list")
	fs.BoolVar(&o.Uninstall, "uninstall", false, "remove the service, firewall rule, tray icon and program files (the data directory is kept)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	o.Firewall, o.Tray = !*noFirewall, !*noTray
	if *hosts != "" {
		o.Hosts = splitList(*hosts)
	}
	explicitConfig := o.ConfigPath != ""
	if !explicitConfig {
		o.ConfigPath = defaultConfigPath(o.DataDir)
	}
	if o.GUI {
		return runGUI(ctx, env, o, explicitConfig, args)
	}

	in := bufio.NewReader(env.In)
	pause := func() {
		if o.Pause {
			fmt.Fprint(env.Out, "\nPress Enter to close this window.")
			_, _ = in.ReadString('\n')
		}
	}
	if !elevated() {
		handled, err := relaunchElevated(env, args)
		if !handled && err == nil {
			err = errors.New(notElevatedHelp)
		}
		if err != nil {
			fmt.Fprintf(env.Out, "\n%v\n", err)
			pause()
		}
		// On success the elevated window already showed the result.
		return err
	}
	defer pause()

	s := &installer{env: env, o: o, in: in}
	if o.Release != "" && !o.Uninstall {
		dir, cleanup, err := s.fetchRelease(ctx, o.Release)
		if err != nil {
			fmt.Fprintf(env.Out, "\nSetup failed: %v\n", err)
			return err
		}
		defer cleanup()
		s.o.SourceDir = dir
	}
	run := s.run
	if o.Uninstall {
		run = func(ctx context.Context, _ bool) error { return s.uninstall(ctx) }
	}
	if err := run(ctx, explicitConfig); err != nil {
		fmt.Fprintf(env.Out, "\nSetup failed: %v\n", err)
		return err
	}
	return nil
}

// Elevated reports whether the process runs with administrator rights
// (Windows) or as root.
func Elevated() bool { return elevated() }

type installer struct {
	env Env
	o   Options
	in  *bufio.Reader

	// Results of a successful install, for the setup windows.
	upgraded             bool
	url                  string
	adminUser, adminPass string

	// movedFrom is the port another program held, so the console moved
	// off it (to o.Port); movedBy names that program.
	movedFrom int
	movedBy   string
}

func (s *installer) printf(format string, a ...any) { fmt.Fprintf(s.env.Out, format, a...) }

func (s *installer) step(format string, a ...any) { s.printf("  - "+format+"\n", a...) }

func (s *installer) run(ctx context.Context, explicitConfig bool) error {
	o := &s.o
	s.printf("PerfectImage %s setup\n\n", s.env.Version)
	upgrade := fileExists(o.ConfigPath)
	if upgrade {
		cfg, err := config.Load(o.ConfigPath)
		if err != nil {
			return fmt.Errorf("the existing config %s is not valid: %w (fix or move it, then run setup again)", o.ConfigPath, err)
		}
		if p := listenPort(cfg.Server.Listen); p > 0 {
			o.Port = p
		}
		s.printf("Found an existing installation (config %s). Setup will upgrade the program files and keep the configuration and data.\n\n", o.ConfigPath)
		if err := s.choosePort(); err != nil {
			return err
		}
		o.InstallDir = s.ask("Install directory", o.InstallDir)
		o.Firewall = s.confirm(fmt.Sprintf("Open TCP port %d in the firewall", o.Port), o.Firewall)
	} else {
		if len(o.Hosts) == 0 {
			o.Hosts = localHosts()
		}
		o.InstallDir = s.ask("Install directory", o.InstallDir)
		dataDir := s.ask("Data directory (database, logs, keys, builds)", o.DataDir)
		if dataDir != o.DataDir && !explicitConfig {
			o.ConfigPath = defaultConfigPath(dataDir)
		}
		o.DataDir = dataDir
		if err := s.choosePort(); err != nil {
			return err
		}
		if p := s.askInt("HTTPS port for the web console", o.Port, 1, 65535); p != o.Port {
			if who := portConflict(p); who != "" {
				return fmt.Errorf("port %d is used by %s; choose another port", p, who)
			}
			o.Port, s.movedFrom = p, 0
		}
		o.Hosts = splitList(s.ask("Host names and IPs for the HTTPS certificate", strings.Join(o.Hosts, ", ")))
		o.PackerVersion = s.ask("Packer version to download if the host has none (- for none)", o.PackerVersion)
		if o.PackerVersion == "-" {
			o.PackerVersion = ""
		}
		o.Firewall = s.confirm(fmt.Sprintf("Open TCP port %d in the firewall", o.Port), o.Firewall)
	}
	if trayAvailable {
		o.Tray = s.confirm("Show the PerfectImage tray icon when users sign in", o.Tray)
	}

	s.printf("\nSummary:\n")
	s.printf("  Program files : %s\n", o.InstallDir)
	s.printf("  Data          : %s\n", o.DataDir)
	s.printf("  Config        : %s%s\n", o.ConfigPath, map[bool]string{true: " (kept)"}[upgrade])
	s.printf("  Web console   : https://%s:%d/\n", firstOr(o.Hosts, "localhost"), o.Port)
	if !upgrade {
		s.printf("  Packer        : %s\n", orText(o.PackerVersion, "from PATH"))
	}
	s.printf("  Firewall      : %s\n", map[bool]string{true: "open the port", false: "leave unchanged"}[o.Firewall])
	if trayAvailable {
		s.printf("  Tray icon     : %s\n", map[bool]string{true: "at every sign-in", false: "no"}[o.Tray])
	}
	if !s.confirm("\nInstall now", true) {
		return errors.New("canceled")
	}
	s.printf("\n")

	if err := stopService(ctx, s); err != nil {
		return err
	}
	exe, err := installBinaries(s)
	if err != nil {
		return err
	}
	if err := prepareDataDir(s); err != nil {
		return err
	}
	if !upgrade {
		if err := s.writeConfig(); err != nil {
			return err
		}
	} else if s.movedFrom != 0 {
		if err := s.moveConfigPort(); err != nil {
			return err
		}
	}
	if err := registerService(ctx, s, exe); err != nil {
		return err
	}
	if o.Firewall {
		if err := openFirewall(s); err != nil {
			s.step("WARNING: could not open the firewall port: %v", err)
		}
	}
	url := fmt.Sprintf("https://localhost:%d/", o.Port)
	if trayAvailable {
		if err := registerTray(s, url); err != nil {
			s.step("WARNING: could not register the tray icon: %v", err)
		}
		if err := installShortcuts(s, url); err != nil {
			s.step("WARNING: could not add the Start menu entry: %v", err)
		}
	}
	if err := startService(ctx, s); err != nil {
		return err
	}
	s.step("waiting for the web console to answer")
	if err := waitHealthy(ctx, o.Port, 2*time.Minute); err != nil {
		return fmt.Errorf("the service started but the console did not answer on port %d: %w (see the log in %s)", o.Port, err, filepath.Join(o.DataDir, "logs"))
	}
	if trayAvailable && o.Tray {
		startTray(s)
	}

	s.upgraded = upgrade
	s.url = fmt.Sprintf("https://%s:%d/", firstOr(o.Hosts, "localhost"), o.Port)
	s.printf("\nPerfectImage is installed and running.\n\n")
	s.printf("  Open: %s\n", s.url)
	s.printf("        (the certificate is self-signed: accept it in the browser, or set\n")
	s.printf("         server.tls.cert_file/key_file in %s)\n", o.ConfigPath)
	pw := filepath.Join(o.DataDir, "secrets", "initial-admin-password.txt")
	if b, err := os.ReadFile(pw); err == nil {
		if user, pass := parseBootstrap(string(b)); pass != "" {
			s.adminUser, s.adminPass = user, pass
			s.printf("\n  First sign-in: user %s, one-time password %s\n", user, pass)
			s.printf("  You must change it at first sign-in; %s\n  is deleted then.\n", pw)
		}
	}
	s.printf("\nNext: Settings > Proxmox to add a cluster, then Build to make a template.\n")
	s.printf("See docs/install.md for upgrades, backups and uninstalling.\n")
	return nil
}

// writeConfig writes a minimal config. Everything else uses the built-in
// defaults documented in config.example.yaml.
func (s *installer) writeConfig() error {
	o := s.o
	if err := os.MkdirAll(filepath.Dir(o.ConfigPath), 0o750); err != nil {
		return err
	}
	tmp := o.ConfigPath + ".new"
	if err := os.WriteFile(tmp, []byte(configText(o, time.Now())), 0o640); err != nil {
		return err
	}
	if _, err := config.Load(tmp); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("generated config is invalid: %w", err)
	}
	if err := os.Rename(tmp, o.ConfigPath); err != nil {
		return err
	}
	if err := secureConfig(o.ConfigPath); err != nil {
		return err
	}
	s.step("wrote %s", o.ConfigPath)
	return nil
}

// configText is the minimal config setup writes for o.
func configText(o Options, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# PerfectImage configuration, written by `perfectimage setup` on %s.\n", now.Format("2006-01-02"))
	b.WriteString("# Every other setting uses its default; config.example.yaml (in the release\n")
	b.WriteString("# archive) lists them all. Restart the service after editing this file.\n\n")
	fmt.Fprintf(&b, "data_dir: %s\n\n", yamlString(o.DataDir))
	b.WriteString("server:\n")
	fmt.Fprintf(&b, "  listen: %s\n", yamlString(":"+strconv.Itoa(o.Port)))
	b.WriteString("  tls:\n")
	b.WriteString("    # A self-signed certificate is generated for these names. To use your\n")
	b.WriteString("    # own, set cert_file and key_file.\n")
	b.WriteString("    cert_file: \"\"\n    key_file: \"\"\n")
	b.WriteString("    self_signed_hosts:\n")
	for _, h := range o.Hosts {
		fmt.Fprintf(&b, "      - %s\n", yamlString(h))
	}
	b.WriteString("\nlog:\n  level: info\n\n")
	b.WriteString("packer:\n")
	b.WriteString("  # Downloaded into <data_dir>/packer/bin when packer is not on PATH;\n")
	b.WriteString("  # the zip is checked against the release's SHA256SUMS.\n")
	fmt.Fprintf(&b, "  version: %s\n", yamlString(o.PackerVersion))
	return b.String()
}

func (s *installer) ask(q, def string) string {
	if s.o.Yes {
		return def
	}
	s.printf("%s [%s]: ", q, def)
	line, err := s.in.ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" || err != nil && line == "" {
		return def
	}
	return line
}

func (s *installer) askInt(q string, def, lo, hi int) int {
	for {
		v := s.ask(q, strconv.Itoa(def))
		n, err := strconv.Atoi(v)
		if err == nil && n >= lo && n <= hi {
			return n
		}
		s.printf("  enter a number from %d to %d\n", lo, hi)
		if s.o.Yes {
			return def
		}
	}
}

func (s *installer) confirm(q string, def bool) bool {
	if s.o.Yes {
		return def
	}
	hint := map[bool]string{true: "Y/n", false: "y/N"}[def]
	for {
		s.printf("%s? [%s]: ", q, hint)
		line, err := s.in.ReadString('\n')
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "":
			if err != nil && !errors.Is(err, io.EOF) {
				return def
			}
			return def
		case "y", "yes":
			return true
		case "n", "no":
			return false
		}
		if err != nil {
			return def
		}
	}
}

// waitHealthy polls https://localhost:<port>/healthz until PerfectImage
// answers "ok". An answer from another program on the port fails at once.
func waitHealthy(ctx context.Context, port int, timeout time.Duration) error {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // loopback health check of our own self-signed listener
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	url := fmt.Sprintf("https://127.0.0.1:%d/healthz", port)
	deadline := time.Now().Add(timeout)
	var last error
	for time.Now().Before(deadline) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		resp, err := c.Do(req)
		if err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK && strings.TrimSpace(string(body)) == "ok" {
				return nil
			}
			if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNotFound {
				return fmt.Errorf("another program answers on 127.0.0.1:%d instead of PerfectImage%s", port, portHolder(port))
			}
			err = fmt.Errorf("HTTP %d", resp.StatusCode)
		} else if strings.Contains(err.Error(), "HTTP response to HTTPS client") {
			return fmt.Errorf("another program answers plain HTTP on 127.0.0.1:%d instead of PerfectImage%s", port, portHolder(port))
		}
		last = err
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return last
}

// portHolder is " (<names>)" for the other programs on port, or "".
func portHolder(port int) string {
	if who := portConflict(port); who != "" {
		return " (" + who + ")"
	}
	return ""
}

// localHosts returns this computer's name, FQDN and non-loopback IPv4
// addresses, plus localhost.
func localHosts() []string {
	var out []string
	add := func(h string) {
		h = strings.TrimSuffix(strings.TrimSpace(h), ".")
		if h != "" && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	if h, err := os.Hostname(); err == nil {
		add(h)
		if cname, err := net.LookupCNAME(h); err == nil {
			add(cname)
		}
	}
	add(fqdn())
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
				add(n.IP.String())
			}
		}
	}
	add("localhost")
	return out
}

// parseBootstrap reads the user and password from the first-run message
// the service writes to <data_dir>/secrets/initial-admin-password.txt.
func parseBootstrap(msg string) (user, pass string) {
	for _, l := range strings.Split(msg, "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "Administrator account":
			user = strings.TrimSpace(v)
		case "One-time password":
			pass = strings.TrimSpace(v)
		}
	}
	return user, pass
}

func listenPort(listen string) int {
	_, p, err := net.SplitHostPort(listen)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(p)
	return n
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		if f = strings.TrimSpace(f); f != "" && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

// yamlString quotes s as a YAML double-quoted scalar.
func yamlString(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`)
	return `"` + r.Replace(s) + `"`
}

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}

func firstOr(ss []string, def string) string {
	if len(ss) > 0 {
		return ss[0]
	}
	return def
}

func orText(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// copyFile copies src to dst through a temporary file. When dst is in use
// (a running binary on Windows) it is renamed to dst.old first; Windows
// allows renaming a running executable but not overwriting it.
func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		old := dst + ".old"
		_ = os.Remove(old)
		if rerr := os.Rename(dst, old); rerr != nil {
			os.Remove(tmp)
			return fmt.Errorf("replace %s: %w", dst, err)
		}
		if err := os.Rename(tmp, dst); err != nil {
			_ = os.Rename(old, dst)
			os.Remove(tmp)
			return err
		}
	}
	return nil
}

func samePath(a, b string) bool {
	aa, err1 := filepath.Abs(a)
	bb, err2 := filepath.Abs(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return strings.EqualFold(filepath.Clean(aa), filepath.Clean(bb))
}
