package setup

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mumbles27/PerfectImage/internal/config"
)

func TestSetListenPort(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"setup config", configText(Options{DataDir: "/var/lib/perfectimage", Port: 8443, Hosts: []string{"h"}}, time.Unix(0, 0)), `listen: ":8444"`},
		{"host kept", "server:\n  listen: 0.0.0.0:8443 # all\nlog:\n  level: info\n", "  listen: \"0.0.0.0:8444\" # all\nlog:"},
		{"single quotes", "server:\n  listen: '127.0.0.1:8443'\n", "  listen: \"127.0.0.1:8444\"\n"},
		{"ipv6", "server:\n  listen: \"[::]:8443\"\n", `listen: "[::]:8444"`},
		{"crlf", "server:\r\n  listen: \":8443\"\r\nlog:\r\n  level: info\r\n", "  listen: \":8444\"\r\nlog:"},
		{"no listen", "server:\n  tls:\n    disable: false\nlog: {}\n", "server:\n  listen: \":8444\"\n  tls:"},
		{"no server", "log:\n  level: info\n", "log:\n  level: info\n\nserver:\n  listen: \":8444\"\n"},
		{"other listen untouched", "metrics:\n  listen: \":9000\"\nserver:\n  listen: \":8443\"\n", "metrics:\n  listen: \":9000\"\nserver:\n  listen: \":8444\"\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := setListenPort(c.in, 8444)
			if !strings.Contains(got, c.want) {
				t.Errorf("got:\n%s\nwant it to contain:\n%s", got, c.want)
			}
			if strings.Count(got, "8443") != 0 {
				t.Errorf("old port left in:\n%s", got)
			}
		})
	}
}

func TestMoveConfigPort(t *testing.T) {
	dir := t.TempDir()
	o := Options{DataDir: dir, ConfigPath: filepath.Join(dir, "config.yaml"), Port: 8443, Hosts: []string{"localhost"}}
	if err := os.WriteFile(o.ConfigPath, []byte(configText(o, time.Now())), 0o640); err != nil {
		t.Fatal(err)
	}
	o.Port = 8444
	s := &installer{o: o, env: Env{Out: &strings.Builder{}}, movedFrom: 8443, movedBy: "other.exe"}
	if err := s.moveConfigPort(); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(o.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if listenPort(cfg.Server.Listen) != 8444 {
		t.Errorf("listen = %q", cfg.Server.Listen)
	}
	if !strings.Contains(s.env.Out.(*strings.Builder).String(), "used by other.exe") {
		t.Errorf("no step reported: %q", s.env.Out)
	}
}

// A port that another program holds, even on one loopback address only,
// is reported, and pickPort moves past it.
func TestPickPortAvoidsTakenPort(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port
	if who := portConflict(port); who == "" {
		t.Fatalf("port %d held by this test is reported free", port)
	}
	p, who := pickPort(port)
	if who == "" || p == port {
		t.Fatalf("pickPort(%d) = %d, %q; want another port", port, p, who)
	}
	if portConflict(p) != "" {
		t.Errorf("picked port %d is in use", p)
	}
}

func TestIsPerfectImage(t *testing.T) {
	for name, want := range map[string]bool{"perfectimage.exe": true, "PerfectImage.EXE": true, "perfectimage": true, `C:\x\perfectimage.exe`: true, "perfectimage-tray.exe": false, "idlifecycled.exe": false} {
		if isPerfectImage(name) != want {
			t.Errorf("isPerfectImage(%q) != %v", name, want)
		}
	}
}
