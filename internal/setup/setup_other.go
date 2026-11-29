//go:build !windows

package setup

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	trayAvailable   = false
	unitPath        = "/etc/systemd/system/perfectimage.service"
	serviceUser     = "perfectimage"
	notElevatedHelp = "setup needs root: run it with sudo (sudo ./perfectimage setup)"
)

// systemdUnit is packaging/perfectimage.service (a test keeps the copies equal).
//
//go:embed perfectimage.service
var systemdUnit string

func defaults() Options {
	return Options{
		InstallDir:    "/usr/local/bin",
		DataDir:       "/var/lib/perfectimage",
		ConfigPath:    "/etc/perfectimage/config.yaml",
		Port:          8443,
		PackerVersion: DefaultPackerVersion,
		Firewall:      true,
	}
}

func defaultConfigPath(string) string { return "/etc/perfectimage/config.yaml" }

func elevated() bool { return os.Geteuid() == 0 }

func relaunchElevated(Env, []string) (bool, error) { return false, nil }

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func systemctl(args ...string) error { return run("systemctl", args...) }

func unitInstalled() bool { return fileExists(unitPath) }

func stopService(_ context.Context, s *installer) error {
	if !unitInstalled() {
		return nil
	}
	if exec.Command("systemctl", "is-active", "--quiet", "perfectimage").Run() == nil {
		s.step("stopping the running service")
		return systemctl("stop", "perfectimage")
	}
	return nil
}

func installBinaries(s *installer) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	dst := filepath.Join(s.o.InstallDir, "perfectimage")
	if s.o.SourceDir != "" { // a downloaded release
		self = filepath.Join(s.o.SourceDir, "perfectimage")
	}
	if samePath(self, dst) {
		s.step("%s is already in place", dst)
		return dst, nil
	}
	if err := os.MkdirAll(s.o.InstallDir, 0o755); err != nil {
		return "", err
	}
	if err := copyFile(self, dst, 0o755); err != nil {
		return "", err
	}
	s.step("installed %s", dst)
	return dst, nil
}

func prepareDataDir(s *installer) error {
	if exec.Command("id", "-u", serviceUser).Run() != nil {
		shell := "/usr/sbin/nologin"
		if !fileExists(shell) {
			shell = "/sbin/nologin"
		}
		if err := run("useradd", "--system", "--home-dir", s.o.DataDir, "--shell", shell, serviceUser); err != nil {
			return err
		}
		s.step("created system user %s", serviceUser)
	}
	if err := os.MkdirAll(s.o.DataDir, 0o700); err != nil {
		return err
	}
	if err := run("chown", "-R", serviceUser+":"+serviceUser, s.o.DataDir); err != nil {
		return err
	}
	if err := os.Chmod(s.o.DataDir, 0o700); err != nil {
		return err
	}
	cfgDir := filepath.Dir(s.o.ConfigPath)
	if err := os.MkdirAll(cfgDir, 0o750); err != nil {
		return err
	}
	if err := run("chown", "root:"+serviceUser, cfgDir); err != nil {
		return err
	}
	s.step("data directory %s (user %s only)", s.o.DataDir, serviceUser)
	return nil
}

func secureConfig(p string) error {
	if err := run("chown", "root:"+serviceUser, p); err != nil {
		return err
	}
	return os.Chmod(p, 0o640)
}

// registerService writes the hardened unit with the chosen paths.
func registerService(_ context.Context, s *installer, exe string) error {
	unit := strings.NewReplacer(
		"/usr/local/bin/perfectimage", exe,
		"/etc/perfectimage/config.yaml", s.o.ConfigPath,
		"ReadWritePaths=/var/lib/perfectimage", "ReadWritePaths="+s.o.DataDir,
	).Replace(systemdUnit)
	if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
		return err
	}
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	if err := systemctl("enable", "perfectimage"); err != nil {
		return err
	}
	s.step("installed %s (enabled at boot, restarts on failure)", unitPath)
	return nil
}

func startService(ctx context.Context, s *installer) error {
	s.step("starting the service")
	if err := systemctl("restart", "perfectimage"); err != nil {
		return err
	}
	deadline := time.Now().Add(time.Minute)
	for time.Now().Before(deadline) {
		if exec.Command("systemctl", "is-active", "--quiet", "perfectimage").Run() == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return errors.New("the service did not start; see: journalctl -u perfectimage")
}

// openFirewall opens the port in firewalld or ufw, when one is active.
func openFirewall(s *installer) error {
	port := strconv.Itoa(s.o.Port) + "/tcp"
	switch {
	case exec.Command("firewall-cmd", "--state").Run() == nil:
		if err := run("firewall-cmd", "--permanent", "--add-port="+port); err != nil {
			return err
		}
		if err := run("firewall-cmd", "--reload"); err != nil {
			return err
		}
		s.step("firewalld allows %s", port)
	case ufwActive():
		if err := run("ufw", "allow", port); err != nil {
			return err
		}
		s.step("ufw allows %s", port)
	default:
		s.step("no active firewalld or ufw found; open TCP %d yourself if another firewall is in use", s.o.Port)
	}
	return nil
}

func ufwActive() bool {
	out, err := exec.Command("ufw", "status").Output()
	return err == nil && strings.Contains(string(out), "Status: active")
}

func registerTray(*installer, string) error { return nil }

func installShortcuts(*installer, string) error { return nil }

func startTray(*installer) {}

func (s *installer) uninstall(context.Context) error {
	o := s.o
	s.printf("PerfectImage %s: uninstall\n\n", s.env.Version)
	if !s.confirm(fmt.Sprintf("Remove the service and %s (the data in %s and %s are kept)",
		filepath.Join(o.InstallDir, "perfectimage"), o.DataDir, o.ConfigPath), true) {
		return errors.New("canceled")
	}
	if unitInstalled() {
		_ = systemctl("disable", "--now", "perfectimage")
		if err := os.Remove(unitPath); err != nil {
			return err
		}
		_ = systemctl("daemon-reload")
		s.step("removed %s", unitPath)
	}
	bin := filepath.Join(o.InstallDir, "perfectimage")
	if err := os.Remove(bin); err == nil {
		s.step("removed %s", bin)
	}
	s.printf("\nPerfectImage is uninstalled. Kept: %s (data, backups, keys) and %s.\n", o.DataDir, o.ConfigPath)
	s.printf("Firewall rules and the %s user were left in place.\n", serviceUser)
	return nil
}

func fqdn() string {
	out, err := exec.Command("hostname", "-f").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func runGUI(context.Context, Env, Options, bool, []string) error {
	return errors.New("the setup windows are only available on Windows; run setup without --gui")
}

// DefaultArgs returns nil: on Linux a bare "perfectimage" prints the usage.
func DefaultArgs() []string { return nil }
