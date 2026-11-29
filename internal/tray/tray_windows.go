//go:build windows

package tray

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"fyne.io/systray"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/mumbles27/PerfectImage/internal/brand"
)

var procFreeConsole = windows.NewLazySystemDLL("kernel32.dll").NewProc("FreeConsole")

// Run shows the tray icon until the user quits it or ctx ends. A second
// instance in the same Windows session exits at once.
func Run(ctx context.Context, opts Options) error {
	if opts.WaitForExit {
		// Restarted by an older tray after an upgrade, which passes its own
		// URL; setup's registered one has the console's current port.
		if u := registeredURL(); u != "" {
			opts.URL = u
		}
	}
	if opts.URL == "" {
		opts.URL = DefaultURL
	}
	if _, err := url.Parse(opts.URL); err != nil {
		return fmt.Errorf("tray: bad console URL: %w", err)
	}
	name, _ := windows.UTF16PtrFromString(`Local\PerfectImageTray`)
	deadline := time.Now().Add(20 * time.Second)
	var h windows.Handle
	var err error
	for {
		h, err = windows.CreateMutex(nil, false, name)
		if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			break
		}
		if h != 0 {
			windows.CloseHandle(h)
		}
		if !opts.WaitForExit || time.Now().After(deadline) {
			return nil // another tray icon is already running in this session
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		return fmt.Errorf("tray: %w", err)
	}
	defer windows.CloseHandle(h)

	// A console window would only get in the way of a tray icon.
	_, _, _ = procFreeConsole.Call()

	exe, err := os.Executable()
	if err != nil {
		return err
	}
	t := &tray{opts: opts, exe: exe, controlExe: controlExe(exe)}
	if fi, err := os.Stat(exe); err == nil {
		t.exeMod = fi.ModTime()
	}
	t.icons = map[brand.Status][]byte{}
	for _, st := range []brand.Status{brand.StatusOK, brand.StatusWarn, brand.StatusStopped} {
		t.icons[st] = brand.ICO(st, 16, 20, 24, 32, 40, 48, 64)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-ctx.Done()
		systray.Quit()
	}()
	systray.Run(func() { t.ready(ctx) }, cancel)
	return nil
}

type tray struct {
	opts       Options
	exe        string
	controlExe string
	exeMod     time.Time
	icons      map[brand.Status][]byte

	mu    sync.Mutex
	state string

	status, open, start, stop, restart, quit *systray.MenuItem
}

// controlExe returns the console binary next to the tray binary
// (perfectimage-tray.exe -> perfectimage.exe), or the tray binary itself.
func controlExe(exe string) string {
	if strings.HasSuffix(strings.ToLower(exe), "-tray.exe") {
		c := exe[:len(exe)-len("-tray.exe")] + ".exe"
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return exe
}

func (t *tray) ready(ctx context.Context) {
	systray.SetIcon(t.icons[brand.StatusWarn])
	systray.SetTitle("PerfectImage")
	systray.SetTooltip("PerfectImage: checking the service")
	title := systray.AddMenuItem("PerfectImage "+t.opts.Version, "")
	title.Disable()
	t.status = systray.AddMenuItem("Checking the service...", "")
	t.status.Disable()
	systray.AddSeparator()
	t.open = systray.AddMenuItem("Open web console", "Open "+t.opts.URL)
	systray.AddSeparator()
	t.start = systray.AddMenuItem("Start service", "Start the PerfectImage service (asks for administrator rights)")
	t.stop = systray.AddMenuItem("Stop service", "Stop the PerfectImage service (asks for administrator rights)")
	t.restart = systray.AddMenuItem("Restart service", "Restart the PerfectImage service (asks for administrator rights)")
	systray.AddSeparator()
	t.quit = systray.AddMenuItem("Hide tray icon", "Close the tray icon; the service keeps running. It returns at the next sign-in.")
	systray.SetOnTapped(t.openConsole)

	go t.watch(ctx)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.open.ClickedCh:
				t.openConsole()
			case <-t.start.ClickedCh:
				t.control("start")
			case <-t.stop.ClickedCh:
				t.control("stop")
			case <-t.restart.ClickedCh:
				t.control("restart")
			case <-t.quit.ClickedCh:
				systray.Quit()
				return
			}
		}
	}()
}

func (t *tray) openConsole() {
	_ = shellExecute("open", t.opts.URL, "", windows.SW_SHOWNORMAL)
}

// control runs "perfectimage start|stop|restart" elevated (UAC prompt).
func (t *tray) control(action string) {
	if err := shellExecute("runas", t.controlExe, action, windows.SW_HIDE); err != nil {
		// Canceled UAC prompt: nothing to do.
		return
	}
	t.status.SetTitle("Service: " + map[string]string{"start": "starting", "stop": "stopping", "restart": "restarting"}[action] + "...")
}

func shellExecute(verb, file, args string, show int32) error {
	v, _ := windows.UTF16PtrFromString(verb)
	f, _ := windows.UTF16PtrFromString(file)
	var a *uint16
	if args != "" {
		a, _ = windows.UTF16PtrFromString(args)
	}
	return windows.ShellExecute(0, v, f, a, nil, show)
}

// watch refreshes the status every few seconds, and restarts the tray when
// setup replaced its binary (an upgrade).
func (t *tray) watch(ctx context.Context) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		t.refresh(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if fi, err := os.Stat(t.exe); err == nil && !t.exeMod.IsZero() && !fi.ModTime().Equal(t.exeMod) {
			// Upgraded: start the new binary (this instance's mutex is
			// released when it exits; the new one retries until then).
			cmd := exec.Command(t.exe, append([]string{"tray", "--wait-for-exit"}, t.opts.Args()...)...)
			if cmd.Start() == nil {
				systray.Quit()
				return
			}
		}
	}
}

// registeredURL is the --url of the tray's sign-in command (HKLM Run).
func registeredURL() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, err := k.GetStringValue("PerfectImage")
	if err != nil {
		return ""
	}
	argv, err := windows.DecomposeCommandLine(v)
	if err != nil {
		return ""
	}
	for i, a := range argv {
		if a == "--url" && i+1 < len(argv) {
			return argv[i+1]
		} else if u, ok := strings.CutPrefix(a, "--url="); ok {
			return u
		}
	}
	return ""
}

func (t *tray) refresh(ctx context.Context) {
	state, err := serviceState()
	var st brand.Status
	var text string
	switch {
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
		st, text = brand.StatusStopped, "Service: not installed"
	case err != nil:
		st, text = brand.StatusWarn, "Service: unknown ("+err.Error()+")"
	case state == windows.SERVICE_RUNNING:
		if healthy(ctx, t.opts.URL) {
			st, text = brand.StatusOK, "Service: running"
		} else {
			st, text = brand.StatusWarn, "Service: running, console not answering yet"
		}
	case state == windows.SERVICE_STOPPED:
		st, text = brand.StatusStopped, "Service: stopped"
	case state == windows.SERVICE_START_PENDING:
		st, text = brand.StatusWarn, "Service: starting..."
	case state == windows.SERVICE_STOP_PENDING:
		st, text = brand.StatusWarn, "Service: stopping..."
	default:
		st, text = brand.StatusWarn, fmt.Sprintf("Service: state %d", state)
	}
	t.mu.Lock()
	changed := text != t.state
	t.state = text
	t.mu.Unlock()
	if !changed {
		return
	}
	systray.SetIcon(t.icons[st])
	systray.SetTooltip("PerfectImage - " + strings.TrimPrefix(text, "Service: "))
	t.status.SetTitle(text)
	running := err == nil && state == windows.SERVICE_RUNNING
	stopped := err == nil && state == windows.SERVICE_STOPPED
	setEnabled(t.start, stopped)
	setEnabled(t.stop, running)
	setEnabled(t.restart, running)
	setEnabled(t.open, running)
}

func setEnabled(m *systray.MenuItem, on bool) {
	if on {
		m.Enable()
	} else {
		m.Disable()
	}
}

// serviceState queries the service with the least privilege a standard
// user has (connect + query status).
func serviceState() (uint32, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(m)
	name, _ := windows.UTF16PtrFromString(ServiceName)
	s, err := windows.OpenService(m, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(s)
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(s, &st); err != nil {
		return 0, err
	}
	return st.CurrentState, nil
}

// healthy reports whether GET <url>/healthz answers 200. The certificate
// is only skipped for loopback URLs: the generated self-signed certificate
// is not trusted by Windows, and the tray only reads the health status.
func healthy(ctx context.Context, console string) bool {
	u, err := url.Parse(console)
	if err != nil {
		return false
	}
	host := u.Hostname()
	loopback := host == "localhost"
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		loopback = true
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: loopback}} //nolint:gosec // loopback health check only
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.JoinPath("healthz").String(), nil)
	if err != nil {
		return false
	}
	resp, err := c.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
