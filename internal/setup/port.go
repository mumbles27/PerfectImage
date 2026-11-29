package setup

import (
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/mumbles27/PerfectImage/internal/config"
)

// portConflict names the other programs listening on TCP port, or returns
// "" when the port is free. PerfectImage itself does not count, so an
// upgrade does not move away from the port its own service holds.
func portConflict(port int) string {
	return strings.Join(portUsers(port), ", ")
}

// pickPort returns port when no other program uses it. Otherwise it returns
// the first free port after it and who holds port; p == port with who != ""
// means no free port was found nearby.
func pickPort(port int) (p int, who string) {
	who = portConflict(port)
	if who == "" {
		return port, ""
	}
	for p := port + 1; p < port+200 && p < 65536; p++ {
		if portConflict(p) == "" && canListen(p) {
			return p, who
		}
	}
	return port, who
}

// canListen reports whether this process can listen on port on every
// address (it can fail on a free port, e.g. a Windows excluded port range).
func canListen(port int) bool {
	l, err := net.Listen("tcp", ":"+strconv.Itoa(port))
	if err != nil {
		return false
	}
	l.Close()
	return true
}

func isPerfectImage(name string) bool {
	n := strings.ToLower(name[strings.LastIndexAny(name, `/\`)+1:])
	return n == "perfectimage" || n == "perfectimage.exe"
}

// choosePort moves s.o.Port to a free port when another program holds it
// and says so. It fails only when no free port is near.
func (s *installer) choosePort() error {
	p, who := pickPort(s.o.Port)
	if who == "" {
		return nil
	}
	if p == s.o.Port {
		return fmt.Errorf("port %d is used by %s and no free port was found after it; stop that program or choose a port with --port", s.o.Port, who)
	}
	s.printf("Port %d is already used by %s, so the web console will use port %d.\n\n", s.o.Port, who, p)
	s.movedFrom, s.movedBy = s.o.Port, who
	s.o.Port = p
	return nil
}

var (
	serverKeyRE  = regexp.MustCompile(`(?m)^server:[ \t]*(?:#[^\r\n]*)?\r?$`)
	topLevelRE   = regexp.MustCompile(`(?m)^[^\s#]`)
	listenLineRE = regexp.MustCompile(`(?m)^([ \t]+listen:[ \t]*)("[^"\r\n]*"|'[^'\r\n]*'|[^#\r\n]*?)([ \t]*(?:#[^\r\n]*)?\r?)$`)
)

// setListenPort returns the config text with server.listen moved to port,
// keeping its host part, comments and the rest of the file as they are.
func setListenPort(text string, port int) string {
	loc := serverKeyRE.FindStringIndex(text)
	if loc == nil {
		sep := "\n"
		if text == "" || strings.HasSuffix(text, "\n") {
			sep = ""
		}
		return text + sep + "\nserver:\n  listen: " + yamlString(":"+strconv.Itoa(port)) + "\n"
	}
	start := loc[1]
	end := len(text)
	if next := topLevelRE.FindStringIndex(text[start:]); next != nil {
		end = start + next[0]
	}
	section := text[start:end]
	m := listenLineRE.FindStringSubmatchIndex(section)
	if m == nil {
		nl := "\n"
		if strings.HasSuffix(text[:start], "\r") || strings.HasPrefix(section, "\r\n") {
			nl = "\r\n"
		}
		// Insert right after the "server:" line.
		eol := strings.IndexByte(section, '\n')
		if eol < 0 {
			return text[:end] + nl + "  listen: " + yamlString(":"+strconv.Itoa(port)) + nl + text[end:]
		}
		at := start + eol + 1
		return text[:at] + "  listen: " + yamlString(":"+strconv.Itoa(port)) + nl + text[at:]
	}
	old := section[m[4]:m[5]]
	host := ""
	if v := strings.Trim(strings.TrimSpace(old), `"'`); v != "" {
		if h, _, err := net.SplitHostPort(v); err == nil {
			host = h
		}
	}
	val := yamlString(net.JoinHostPort(host, strconv.Itoa(port)))
	return text[:start] + section[:m[4]] + val + section[m[5]:] + text[end:]
}

// rewriteListenPort sets server.listen in the config file at path to port,
// checking that the result still loads.
func rewriteListenPort(path string, port int) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(setListenPort(string(b), port)), 0o640); err != nil {
		return err
	}
	cfg, err := config.Load(tmp)
	if err == nil && listenPort(cfg.Server.Listen) != port {
		err = fmt.Errorf("server.listen is %q after the change", cfg.Server.Listen)
	}
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("could not move the web console to port %d in %s: %w", port, path, err)
	}
	return os.Rename(tmp, path)
}

// moveConfigPort rewrites server.listen in the existing config to s.o.Port.
func (s *installer) moveConfigPort() error {
	path := s.o.ConfigPath
	if err := rewriteListenPort(path, s.o.Port); err != nil {
		return err
	}
	if err := secureConfig(path); err != nil {
		return err
	}
	s.step("moved the web console from port %d to %d in %s (port %d is used by %s)", s.movedFrom, s.o.Port, path, s.movedFrom, s.movedBy)
	return nil
}
