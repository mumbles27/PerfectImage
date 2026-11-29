package setup

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mumbles27/PerfectImage/internal/config"
)

// The generated config must load with the real loader, including paths and
// names that need quoting.
func TestConfigTextLoads(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, `Perfect Image "data"`)
	o := Options{DataDir: data, Port: 9443, Hosts: []string{"pi01", "pi01.corp.example", "10.0.0.5", "localhost"}, PackerVersion: "1.16.3"}
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte(configText(o, time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC))), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatalf("load: %v\n%s", err, configText(o, time.Now()))
	}
	if cfg.DataDir != data || cfg.Server.Listen != ":9443" || cfg.Packer.Version != "1.16.3" {
		t.Errorf("DataDir=%q Listen=%q Packer=%q", cfg.DataDir, cfg.Server.Listen, cfg.Packer.Version)
	}
	if strings.Join(cfg.Server.TLS.SelfSignedHosts, ",") != "pi01,pi01.corp.example,10.0.0.5,localhost" {
		t.Errorf("hosts = %v", cfg.Server.TLS.SelfSignedHosts)
	}
	if listenPort(cfg.Server.Listen) != 9443 {
		t.Errorf("listenPort(%q)", cfg.Server.Listen)
	}
}

func TestParseBootstrap(t *testing.T) {
	msg := "\n=== PerfectImage first run ===\nAdministrator account: admin\nOne-time password:     Abc-123:xyz\nYou must change it at first sign-in. It will not be shown again.\n\n"
	u, p := parseBootstrap(msg)
	if u != "admin" || p != "Abc-123:xyz" {
		t.Errorf("got %q %q", u, p)
	}
}

func TestSplitList(t *testing.T) {
	got := splitList(" a, b;c  a ,, d ")
	if strings.Join(got, "|") != "a|b|c|d" {
		t.Errorf("got %v", got)
	}
}

// The embedded unit must stay identical to packaging/perfectimage.service.
func TestSystemdUnitInSync(t *testing.T) {
	a, err := os.ReadFile("perfectimage.service")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join("..", "..", "packaging", "perfectimage.service"))
	if err != nil {
		t.Fatal(err)
	}
	norm := func(x []byte) []byte { return bytes.ReplaceAll(x, []byte("\r\n"), []byte("\n")) }
	if !bytes.Equal(norm(a), norm(b)) {
		t.Error("internal/setup/perfectimage.service differs from packaging/perfectimage.service; copy the packaging file over it")
	}
}

func TestCopyFileReplacesTarget(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "new"), filepath.Join(dir, "target")
	os.WriteFile(src, []byte("v2"), 0o644)
	os.WriteFile(dst, []byte("v1"), 0o644)
	if err := copyFile(src, dst, 0o755); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "v2" {
		t.Errorf("target = %q", b)
	}
}

// Answers typed at the prompts override the defaults; empty lines keep them.
func TestPrompts(t *testing.T) {
	var out bytes.Buffer
	s := &installer{env: Env{Out: &out}, in: bufioReader("\n9000\nn\nmaybe\ny\n")}
	if v := s.ask("dir", `C:\PI`); v != `C:\PI` {
		t.Errorf("ask = %q", v)
	}
	if n := s.askInt("port", 8443, 1, 65535); n != 9000 {
		t.Errorf("askInt = %d", n)
	}
	if s.confirm("firewall", true) {
		t.Error("confirm n = true")
	}
	if !s.confirm("tray", false) { // "maybe" is asked again, then "y"
		t.Error("confirm y = false")
	}
	s.o.Yes = true
	if v := s.ask("dir", "def"); v != "def" {
		t.Errorf("--yes ask = %q", v)
	}
}

func bufioReader(s string) *bufio.Reader { return bufio.NewReader(strings.NewReader(s)) }
