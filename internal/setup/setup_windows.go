//go:build windows

package setup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/kardianos/service"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/mumbles27/PerfectImage/internal/app"
	"github.com/mumbles27/PerfectImage/internal/brand"
	"github.com/mumbles27/PerfectImage/internal/config"
)

const (
	trayAvailable   = true
	exeName         = "perfectimage.exe"
	trayExeName     = "perfectimage-tray.exe"
	firewallRule    = "PerfectImage HTTPS"
	runKey          = `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
	runValue        = "PerfectImage"
	notElevatedHelp = "setup needs administrator rights: run it from an elevated prompt, or double-click install.cmd"
)

func defaults() Options {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	return Options{
		InstallDir:    filepath.Join(pf, "PerfectImage"),
		DataDir:       config.DefaultDataDir(),
		ConfigPath:    config.DefaultConfigPath(),
		Port:          8443,
		PackerVersion: DefaultPackerVersion,
		Firewall:      true,
		Tray:          true,
	}
}

func defaultConfigPath(dataDir string) string { return filepath.Join(dataDir, "config.yaml") }

func elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// relaunchElevated starts setup again through a UAC prompt, in its own
// console window, and waits for it. After a successful install it starts
// the tray icon in this (non-elevated) session, so the icon runs as the
// signed-in user rather than as an administrator.
func relaunchElevated(env Env, args []string) (bool, error) {
	exe, err := os.Executable()
	if err != nil {
		return false, err
	}
	params := []string{"setup"}
	hasPause, gui := false, false
	for _, a := range args {
		params = append(params, a)
		hasPause = hasPause || a == "--pause" || a == "-pause"
		gui = gui || a == "--gui" || a == "-gui"
	}
	if !hasPause && !gui {
		params = append(params, "--pause") // the elevated window would close at once otherwise
	}
	params = append(params, "--elevated-child")
	if !gui {
		fmt.Fprintln(env.Out, "Setup needs administrator rights; continuing in a new window (accept the Windows prompt).")
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	cmdline, _ := windows.UTF16PtrFromString(joinArgs(params))
	info := &shellExecuteInfo{
		mask:       seeMaskNoCloseProcess,
		verb:       verb,
		file:       file,
		parameters: cmdline,
		show:       windows.SW_SHOWNORMAL,
	}
	info.size = uint32(unsafe.Sizeof(*info))
	if r, _, err := procShellExecuteExW.Call(uintptr(unsafe.Pointer(info))); r == 0 {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return true, errors.New("the administrator prompt was canceled")
		}
		return true, fmt.Errorf("start elevated setup: %w", err)
	}
	if info.process == 0 {
		return true, errors.New("start elevated setup: no process handle")
	}
	defer windows.CloseHandle(info.process)
	if _, err := windows.WaitForSingleObject(info.process, windows.INFINITE); err != nil {
		return true, err
	}
	var code uint32
	if err := windows.GetExitCodeProcess(info.process, &code); err != nil {
		return true, err
	}
	if code != 0 {
		return true, fmt.Errorf("setup in the administrator window failed (exit code %d)", code)
	}
	if cmd := registeredTray(); cmd != "" {
		startDetached(cmd)
	}
	fmt.Fprintln(env.Out, "Setup finished.")
	return true, nil
}

func joinArgs(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = syscall.EscapeArg(a)
	}
	return strings.Join(q, " ")
}

func newService(cfgPath string) (service.Service, error) { return app.NewService(cfgPath, nil, 0) }

func stopService(ctx context.Context, s *installer) error {
	svc, err := newService(s.o.ConfigPath)
	if err != nil {
		return err
	}
	st, err := svc.Status()
	if errors.Is(err, service.ErrNotInstalled) || err == nil && st != service.StatusRunning {
		return nil
	}
	if err != nil {
		return err
	}
	s.step("stopping the running service")
	if err := svc.Stop(); err != nil {
		return fmt.Errorf("stop the service: %w", err)
	}
	return waitStatus(ctx, svc, service.StatusStopped, time.Minute)
}

func waitStatus(ctx context.Context, svc service.Service, want service.Status, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if st, err := svc.Status(); err == nil && st == want {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return fmt.Errorf("the service did not reach the %s state within %s", map[service.Status]string{service.StatusStopped: "stopped", service.StatusRunning: "running"}[want], timeout)
}

// installBinaries copies perfectimage.exe and, when it sits beside it,
// perfectimage-tray.exe (the windowless build for the tray icon).
func installBinaries(s *installer) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(s.o.InstallDir, 0o755); err != nil {
		return "", err
	}
	dst := filepath.Join(s.o.InstallDir, exeName)
	srcDir, main := filepath.Dir(self), self
	if s.o.SourceDir != "" { // setup.exe's payload or a downloaded release
		srcDir = s.o.SourceDir
		main = filepath.Join(srcDir, exeName)
		if !fileExists(main) {
			return "", fmt.Errorf("%s not found in %s", exeName, srcDir)
		}
	}
	for _, name := range []string{exeName, trayExeName} {
		src := filepath.Join(srcDir, name)
		if name == exeName {
			src = main
		}
		if !fileExists(src) {
			continue
		}
		target := filepath.Join(s.o.InstallDir, name)
		if samePath(src, target) {
			s.step("%s is already in place", target)
			continue
		}
		if err := copyFile(src, target, 0o755); err != nil {
			return "", fmt.Errorf("copy %s: %w", name, err)
		}
		_ = os.Remove(target + ".old") // left by a previous upgrade; fails while still running
		s.step("installed %s", target)
	}
	return dst, nil
}

// prepareDataDir creates the data directory with access for SYSTEM and
// Administrators only: it holds the database, the TLS key and the
// DPAPI-protected master key.
func prepareDataDir(s *installer) error {
	if err := os.MkdirAll(s.o.DataDir, 0o700); err != nil {
		return err
	}
	out, err := exec.Command("icacls", s.o.DataDir, "/inheritance:r",
		"/grant:r", "*S-1-5-18:(OI)(CI)F", "/grant:r", "*S-1-5-32-544:(OI)(CI)F").CombinedOutput()
	if err != nil {
		return fmt.Errorf("restrict %s: %v: %s", s.o.DataDir, err, strings.TrimSpace(string(out)))
	}
	s.step("data directory %s (SYSTEM and Administrators only)", s.o.DataDir)
	return nil
}

func secureConfig(string) error { return nil } // inherits the data directory ACL

func registerService(_ context.Context, s *installer, exe string) error {
	svc, err := newService(s.o.ConfigPath)
	if err != nil {
		return err
	}
	if _, err := svc.Status(); err == nil {
		if err := repairService(exe, s.o.ConfigPath); err != nil {
			return fmt.Errorf("update the service registration: %w", err)
		}
		s.step("service %q is already registered (registration updated)", app.ServiceName)
		return nil
	} else if !errors.Is(err, service.ErrNotInstalled) {
		return err
	}
	// The service runs the installed binary, so register it from there.
	out, err := exec.Command(exe, "install", "--config", s.o.ConfigPath).CombinedOutput()
	if err != nil {
		return fmt.Errorf("register the service: %v: %s", err, strings.TrimSpace(string(out)))
	}
	s.step("registered service %q (automatic, delayed start; restarts on failure)", app.ServiceName)
	return nil
}

// repairService makes an existing registration match this version: the
// installed binary and config, and no dependencies. v0.9.0-rc.1 registered
// systemd unit lines as Windows service dependencies, which keeps the
// service from starting ("The dependency service does not exist").
func repairService(exe, cfgPath string) error {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(m)
	name, _ := windows.UTF16PtrFromString(app.ServiceName)
	h, err := windows.OpenService(m, name, windows.SERVICE_CHANGE_CONFIG)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(h)
	bin, err := windows.UTF16PtrFromString(joinArgs([]string{exe, "serve", "--config", cfgPath}))
	if err != nil {
		return err
	}
	noDeps := []uint16{0, 0} // an empty list: no dependencies (nil would mean "unchanged")
	return windows.ChangeServiceConfig(h, windows.SERVICE_NO_CHANGE, windows.SERVICE_NO_CHANGE, windows.SERVICE_NO_CHANGE,
		bin, nil, nil, &noDeps[0], nil, nil, nil)
}

func startService(ctx context.Context, s *installer) error {
	svc, err := newService(s.o.ConfigPath)
	if err != nil {
		return err
	}
	s.step("starting the service")
	if err := svc.Start(); err != nil {
		if st, serr := svc.Status(); serr != nil || st != service.StatusRunning {
			return fmt.Errorf("start the service: %w", err)
		}
	}
	return waitStatus(ctx, svc, service.StatusRunning, time.Minute)
}

func openFirewall(s *installer) error {
	_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+firewallRule).Run()
	out, err := exec.Command("netsh", "advfirewall", "firewall", "add", "rule", "name="+firewallRule,
		"dir=in", "action=allow", "protocol=TCP", "localport="+strconv.Itoa(s.o.Port), "profile=any").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	s.step("firewall rule %q allows TCP %d", firewallRule, s.o.Port)
	return nil
}

// registerTray adds (or removes) the tray icon to every user's sign-in.
func registerTray(s *installer, url string) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, runKey, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if !s.o.Tray {
		if err := k.DeleteValue(runValue); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return err
		}
		return nil
	}
	exe := filepath.Join(s.o.InstallDir, trayExeName)
	if !fileExists(exe) {
		exe = filepath.Join(s.o.InstallDir, exeName)
	}
	cmd := joinArgs([]string{exe, "tray", "--url", url})
	if err := k.SetStringValue(runValue, cmd); err != nil {
		return err
	}
	s.step("tray icon starts at every sign-in")
	return nil
}

const uninstallKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PerfectImage`

// addUninstallEntry lists PerfectImage in Settings > Apps > Installed apps
// (and Programs and Features), with setup --uninstall as its uninstaller.
func addUninstallEntry(s *installer) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, uninstallKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	exe := filepath.Join(s.o.InstallDir, exeName)
	set := func(name, v string) {
		if err == nil {
			err = k.SetStringValue(name, v)
		}
	}
	set("DisplayName", "PerfectImage")
	set("DisplayVersion", s.env.Version)
	set("Publisher", "PerfectImage")
	set("DisplayIcon", filepath.Join(s.o.InstallDir, "perfectimage.ico"))
	set("InstallLocation", s.o.InstallDir)
	uninstall := []string{exe, "setup", "--uninstall", "--pause"}
	if tray := filepath.Join(s.o.InstallDir, trayExeName); fileExists(tray) {
		// The windowless binary: uninstall with setup windows, no console.
		uninstall = []string{tray, "setup", "--uninstall", "--gui"}
	}
	set("UninstallString", joinArgs(uninstall))
	set("QuietUninstallString", joinArgs([]string{exe, "setup", "--uninstall", "--yes"}))
	set("HelpLink", "https://github.com/mumbles27/PerfectImage")
	if err == nil {
		err = k.SetDWordValue("NoModify", 1)
	}
	if err == nil {
		err = k.SetDWordValue("NoRepair", 1)
	}
	return err
}

func removeUninstallEntry() {
	_ = registry.DeleteKey(registry.LOCAL_MACHINE, uninstallKey)
}

// startMenuDir is the all-users Start menu folder for PerfectImage.
func startMenuDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, `Microsoft\Windows\Start Menu\Programs\PerfectImage`)
}

// installShortcuts writes the icon next to the binaries and a Start menu
// entry that opens the web console with it.
func installShortcuts(s *installer, url string) error {
	ico := filepath.Join(s.o.InstallDir, "perfectimage.ico")
	if err := os.WriteFile(ico, brand.ICO(brand.StatusNone), 0o644); err != nil {
		return err
	}
	dir := startMenuDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	lnk := "[InternetShortcut]\r\nURL=" + url + "\r\nIconFile=" + ico + "\r\nIconIndex=0\r\n"
	if err := os.WriteFile(filepath.Join(dir, "PerfectImage console.url"), []byte(lnk), 0o644); err != nil {
		return err
	}
	s.step("Start menu: PerfectImage > PerfectImage console")
	if err := addUninstallEntry(s); err != nil {
		return fmt.Errorf("Installed apps entry: %w", err)
	}
	s.step("listed in Settings > Apps > Installed apps (uninstall from there)")
	return nil
}

func registeredTray() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, runKey, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, err := k.GetStringValue(runValue)
	if err != nil {
		return ""
	}
	return v
}

// startTray starts the tray icon now, when setup was started from an
// elevated prompt (a non-elevated parent starts it after a UAC relaunch).
func startTray(s *installer) {
	if s.o.child {
		return
	}
	if cmd := registeredTray(); cmd != "" {
		startDetached(cmd)
	}
}

// startDetached runs a command line without a console window.
func startDetached(cmdline string) {
	argv, err := windows.DecomposeCommandLine(cmdline)
	if err != nil || len(argv) == 0 {
		return
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP}
	if cmd.Start() == nil {
		_ = cmd.Process.Release()
	}
}

func (s *installer) uninstall(ctx context.Context) error {
	o := s.o
	s.printf("PerfectImage %s: uninstall\n\n", s.env.Version)
	if !s.confirm(fmt.Sprintf("Remove the service, firewall rule, tray icon and %s (the data in %s is kept)", o.InstallDir, o.DataDir), true) {
		return errors.New("canceled")
	}
	if svc, err := newService(o.ConfigPath); err == nil {
		if _, err := svc.Status(); err == nil {
			_ = svc.Stop()
			_ = waitStatus(ctx, svc, service.StatusStopped, time.Minute)
			if err := svc.Uninstall(); err != nil {
				return fmt.Errorf("remove the service: %w", err)
			}
			s.step("removed service %q", app.ServiceName)
		}
	}
	_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+firewallRule).Run()
	s.step("removed firewall rule %q", firewallRule)
	s.o.Tray = false
	_ = registerTray(s, "")
	// Not this process or its parent: uninstall may itself run from
	// perfectimage-tray.exe (Installed apps > Uninstall).
	_ = exec.Command("taskkill", "/F", "/IM", trayExeName,
		"/FI", fmt.Sprintf("PID ne %d", os.Getpid()), "/FI", fmt.Sprintf("PID ne %d", os.Getppid())).Run()
	s.step("removed the tray icon")
	_ = os.RemoveAll(startMenuDir())
	s.step("removed the Start menu entry")
	time.Sleep(time.Second)
	var left []string
	for _, name := range []string{exeName, trayExeName, exeName + ".old", trayExeName + ".old", "perfectimage.ico"} {
		p := filepath.Join(o.InstallDir, name)
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			// In use (this uninstaller, or a tray icon in another session):
			// delete it at the next reboot.
			from, _ := windows.UTF16PtrFromString(p)
			if windows.MoveFileEx(from, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT) == nil {
				left = append(left, p)
			} else {
				s.step("could not delete %s; delete it yourself", p)
			}
		}
	}
	removeUninstallEntry()
	if len(left) > 0 {
		dir, _ := windows.UTF16PtrFromString(o.InstallDir)
		_ = windows.MoveFileEx(dir, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT) // once empty
		s.step("%s will be deleted at the next restart (in use now)", strings.Join(left, ", "))
	} else {
		_ = os.Remove(o.InstallDir) // only when empty
		s.step("removed %s", o.InstallDir)
	}
	s.printf("\nPerfectImage is uninstalled. The data directory %s was kept:\n", o.DataDir)
	s.printf("it holds the database, backups and keys. Delete it yourself if you no longer need it.\n")
	return nil
}

// fqdn returns the DNS name of the computer, including its domain.
func fqdn() string {
	n := uint32(256)
	buf := make([]uint16, n)
	if err := windows.GetComputerNameEx(windows.ComputerNameDnsFullyQualified, &buf[0], &n); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// shellExecuteInfo is SHELLEXECUTEINFOW (golang.org/x/sys has no
// ShellExecuteEx); field order and natural alignment match the C struct.
type shellExecuteInfo struct {
	size        uint32
	mask        uint32
	hwnd        uintptr
	verb        *uint16
	file        *uint16
	parameters  *uint16
	directory   *uint16
	show        int32
	instApp     uintptr
	idList      uintptr
	class       *uint16
	keyClass    uintptr
	hotKey      uint32
	iconMonitor uintptr
	process     windows.Handle
}

const seeMaskNoCloseProcess = 0x40

var (
	procShellExecuteExW       = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")
	kernel32                  = windows.NewLazySystemDLL("kernel32.dll")
	procGetConsoleProcessList = kernel32.NewProc("GetConsoleProcessList")
	procGetConsoleWindow      = kernel32.NewProc("GetConsoleWindow")
)

// DefaultArgs returns the command to run when perfectimage.exe is started
// without arguments: "setup --pause" after a double-click in Explorer (the
// console belongs to this process alone), "tray" for the windowless
// perfectimage-tray.exe, and nil otherwise (print the usage).
func DefaultArgs() []string {
	if exe, err := os.Executable(); err == nil && strings.HasSuffix(strings.ToLower(filepath.Base(exe)), "-tray.exe") {
		return []string{"tray"}
	}
	if hwnd, _, _ := procGetConsoleWindow.Call(); hwnd == 0 {
		return nil // no console (e.g. a service or remote session): print the usage
	}
	var pids [4]uint32
	n, _, _ := procGetConsoleProcessList.Call(uintptr(unsafe.Pointer(&pids[0])), uintptr(len(pids)))
	if n == 1 {
		return []string{"setup", "--pause"}
	}
	return nil
}
