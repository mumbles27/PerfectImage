package deploy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func (h *recHistory) Verified(_ context.Context, _ string, rep *VerifyReport) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.events = append(h.events, "verified:"+rep.Summary())
	return nil
}

// guestChecks makes the fake guest answer the verification script with
// lines and every other script (installs, app verify commands) with exit 0.
func guestChecks(f *fakePVE, lines ...string) {
	f.exitCode = func(cmd []string, input string, files map[string]string) (int, string) {
		script := input
		if len(cmd) > 0 {
			script += files[cmd[len(cmd)-1]]
		}
		if strings.Contains(script, "PerfectImage deployment verification") {
			return 0, strings.Join(lines, "\n") + "\n"
		}
		return 0, "/usr/bin/tool\n"
	}
}

type dialResult struct{ err error }

func fakeDial(results map[string]dialResult, dialed *[]string) func(context.Context, string, string) (net.Conn, error) {
	return func(_ context.Context, _, addr string) (net.Conn, error) {
		*dialed = append(*dialed, addr)
		r, ok := results[addr]
		if !ok {
			return nil, errors.New("i/o timeout")
		}
		if r.err != nil {
			return nil, r.err
		}
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
}

func verifyRequest() Request {
	req := linuxRequest()
	req.Verify = &VerifyOptions{TemplateApps: true, DNSNames: []string{"example.com"}, URLs: []string{"https://example.com/"},
		TCP: []string{"10.0.0.53:53"}, HostPorts: []int{22}}
	return req
}

var okLines = []string{
	"PICHECK|os|release|info|Ubuntu 24.04.3 LTS (kernel 6.8.0)",
	"PICHECK|os|hostname|ok|web01",
	"PICHECK|network|ipv4|ok|10.0.10.25/24",
	"PICHECK|network|static-ip|ok|10.0.10.25/24",
	"PICHECK|network|resolve example.com|ok|93.184.215.14",
	"noise that is not a check",
}

func TestDeployVerification(t *testing.T) {
	f := newFakePVE()
	f.vms[9000]["description"] = "Ubuntu built by PerfectImage on 2026-11-28 (build b-1); apps: curl, nginx"
	guestChecks(f, okLines...)
	r, h, a := newRunner(t, f)
	var dialed []string
	r.Dial = fakeDial(map[string]dialResult{"10.0.10.25:22": {}}, &dialed)
	r.Resolver = func() AppResolver {
		return StaticResolver{OSLinux: {
			"nginx": testResolver[OSLinux]["nginx"],
			"curl":  {Info: AppInfo{ID: "curl"}, Steps: []InstallStep{{Name: "curl", Shell: ShellBash, Script: "true", VerifyScript: "command -v curl"}}},
		}}
	}
	log := &memLog{}
	res, err := r.Deploy(context.Background(), "job1", "alice", verifyRequest(), log)
	if err != nil {
		t.Fatalf("Deploy: %v\n%s", err, log)
	}
	rep := res.Verification
	if rep == nil {
		t.Fatal("no verification report")
	}
	// 4 ok guest checks + 1 info, apps nginx (deployed) + curl (template), 1 reachability probe.
	if rep.Passed != 7 || rep.Failed != 0 || rep.Warnings != 0 || len(rep.Checks) != 8 {
		t.Errorf("report = %s, checks %+v", rep.Summary(), rep.Checks)
	}
	var apps []string
	for _, c := range rep.Checks {
		if c.Category == CategoryApps {
			apps = append(apps, c.Name+"="+c.Status)
		}
	}
	if strings.Join(apps, ",") != "nginx=ok,curl=ok" {
		t.Errorf("app checks = %v", apps)
	}
	if strings.Join(dialed, ",") != "10.0.10.25:22" {
		t.Errorf("dialed %v", dialed)
	}
	out := log.String()
	for _, want := range []string{"[0] Preflight passed", "[9] Verification: 7 passed, 0 warnings, 0 failed",
		"OK    network/resolve example.com", "INFO  os/release"} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "PICHECK|") || strings.Contains(out, "noise that is not a check") {
		t.Errorf("raw verification output leaked into the log:\n%s", out)
	}
	if f.has("DeleteVM") || res.Destroyed {
		t.Error("a normal deployment must keep its VM")
	}
	if !strings.Contains(strings.Join(h.events, " "), "verified:7 passed") {
		t.Errorf("history events = %v", h.events)
	}
	if got := a.events[len(a.events)-1].Details["verification"]; got != "7 passed, 0 warnings, 0 failed" {
		t.Errorf("audit verification = %v", got)
	}
}

func TestDeployVerificationFailure(t *testing.T) {
	for _, warnOnly := range []bool{false, true} {
		t.Run(fmt.Sprintf("warn_only=%v", warnOnly), func(t *testing.T) {
			f := newFakePVE()
			guestChecks(f, append(okLines, "PICHECK|network|default-route|fail|no IPv4 default route")...)
			r, h, _ := newRunner(t, f)
			var dialed []string
			r.Dial = fakeDial(map[string]dialResult{"10.0.10.25:22": {err: fmt.Errorf("dial: %w", syscall.ECONNREFUSED)}}, &dialed)
			req := verifyRequest()
			req.Verify.WarnOnly = warnOnly
			log := &memLog{}
			res, err := r.Deploy(context.Background(), "job1", "alice", req, log)
			if warnOnly {
				if err != nil {
					t.Fatalf("warn-only verification failed the deployment: %v\n%s", err, log)
				}
				if res.Verification.Failed != 2 {
					t.Errorf("failed = %d, want 2 (route + refused probe)", res.Verification.Failed)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "network/default-route") ||
				!strings.Contains(err.Error(), "reachability/tcp 10.0.10.25:22") {
				t.Fatalf("err = %v", err)
			}
			if !strings.Contains(log.String(), "connection refused: the VM is reachable") {
				t.Errorf("refused probe not explained:\n%s", log)
			}
			if !f.has("DeleteVM 120") {
				t.Error("failed verification with cleanup-on-failure must delete the VM")
			}
			if ev := strings.Join(h.events, " "); !strings.Contains(ev, "failed:10.0.10.25:cleaned") || !strings.Contains(ev, "verified:") {
				t.Errorf("history events = %v", h.events)
			}
		})
	}
}

func TestDeployTestRun(t *testing.T) {
	f := newFakePVE()
	guestChecks(f, okLines...)
	r, h, _ := newRunner(t, f)
	var dialed []string
	r.Dial = fakeDial(map[string]dialResult{"10.0.10.25:22": {}}, &dialed)
	req := verifyRequest()
	req.Verify.DestroyAfter = true
	log := &memLog{}
	res, err := r.Deploy(context.Background(), "job1", "alice", req, log)
	if err != nil {
		t.Fatalf("Deploy: %v\n%s", err, log)
	}
	if !res.Destroyed || !f.has("Stop 120") || !f.has("DeleteVM 120") {
		t.Errorf("test run did not delete the VM: destroyed=%v calls=%v", res.Destroyed, f.calls)
	}
	if !strings.Contains(log.String(), "Test run of \"web01\" on lab/pve2 passed") {
		t.Errorf("log:\n%s", log)
	}
	if ev := strings.Join(h.events, " "); !strings.Contains(ev, "succeeded:10.0.10.25:cleaned") {
		t.Errorf("history events = %v", h.events)
	}
}

func TestPreflightTargets(t *testing.T) {
	f := newFakePVE()
	r, _, _ := newRunner(t, f)
	req := linuxRequest()
	req.Storage, req.Bridge, req.Pool = "nvme", "vmbr7", "nopool"
	_, err := r.Deploy(context.Background(), "job1", "alice", req, &memLog{})
	if err == nil {
		t.Fatal("preflight passed for a bad target")
	}
	for _, want := range []string{"storage nvme is not available for VM disks on node pve2 (available: local-lvm, ceph)",
		"bridge vmbr7 does not exist on node pve2", "pool nopool does not exist"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}

	// A wrong node is reported once; its storage and bridges are not queried.
	req = linuxRequest()
	req.Node = "pve9"
	_, err = r.Deploy(context.Background(), "job2", "alice", req, &memLog{})
	if err == nil || !strings.Contains(err.Error(), "node pve9 is not an online node of cluster lab (online: pve1, pve2)") ||
		strings.Contains(err.Error(), "storage") || f.has("Storages pve9") {
		t.Errorf("unknown node: %v", err)
	}
	if f.has("Clone") {
		t.Error("cloned despite a failed preflight")
	}
}

func TestPreflightPrivileges(t *testing.T) {
	f := newFakePVE()
	vm := []string{"VM.Allocate", "VM.Config.CPU", "VM.Config.Memory", "VM.Config.Network", "VM.Config.Options",
		"VM.Config.Disk", "VM.Config.Cloudinit", "VM.Monitor"}
	f.perms = map[string][]string{
		"/vms/9000":                     {"VM.Audit"},
		"/vms/120":                      vm,
		"/pool/perfectimage":            {"VM.PowerMgmt"}, // granted through the pool
		"/storage/ceph":                 {"Datastore.Audit"},
		"/sdn/zones/localnetwork/vmbr1": nil,
	}
	r, _, _ := newRunner(t, f)
	log := &memLog{}
	_, err := r.Deploy(context.Background(), "job1", "alice", linuxRequest(), log)
	if err == nil {
		t.Fatal("preflight passed without VM.Clone")
	}
	msg := err.Error()
	for _, want := range []string{"VM.Clone on /vms/9000 (to clone the template)",
		"Datastore.AllocateSpace on /storage/ceph"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error lacks %q:\n%s", want, msg)
		}
	}
	for _, notWant := range []string{"VM.PowerMgmt", "VM.GuestAgent", "SDN.Use"} {
		if strings.Contains(msg, notWant) {
			t.Errorf("error wrongly lists %s:\n%s", notWant, msg)
		}
	}
	if !strings.Contains(log.String(), "Preflight warning") || !strings.Contains(log.String(), "SDN.Use") {
		t.Errorf("missing SDN.Use should be a warning:\n%s", log)
	}
	if !strings.Contains(log.String(), "as root@pam!pi") {
		t.Errorf("preflight should name the token:\n%s", log)
	}
}

func TestPreflightPermissionsUnreadable(t *testing.T) {
	f := newFakePVE()
	f.failOn["Permissions"] = errors.New("403 Forbidden")
	r, _, _ := newRunner(t, f)
	log := &memLog{}
	if _, err := r.Deploy(context.Background(), "job1", "alice", linuxRequest(), log); err != nil {
		t.Fatalf("an unreadable permission list must not block the deployment: %v\n%s", err, log)
	}
	if !strings.Contains(log.String(), "could not read the token's permissions") {
		t.Errorf("log:\n%s", log)
	}
}

func TestVerifyOptionsValidate(t *testing.T) {
	good := VerifyOptions{DNSNames: []string{"example.com", "dc01", "_ldap._tcp.corp.example."},
		URLs: []string{"https://example.com/path?q=1", "http://10.0.0.5:8080/health"},
		TCP:  []string{"10.0.0.53:53", "db.corp.example:5432", "[2001:db8::1]:443"}, HostPorts: []int{22, 3389}}
	if errs := good.validate(); len(errs) > 0 {
		t.Fatalf("valid options rejected: %v", errs)
	}
	bad := []VerifyOptions{
		{DNSNames: []string{"bad name"}},
		{DNSNames: []string{"x;rm -rf /"}},
		{URLs: []string{"ftp://example.com/"}},
		{URLs: []string{"https://example.com/'; whoami"}},
		{URLs: []string{"https://user:pw@example.com/"}},
		{TCP: []string{"example.com"}},
		{TCP: []string{"example.com:99999"}},
		{TCP: []string{"$(id):80"}},
		{HostPorts: []int{0}},
		{HostPorts: []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}},
	}
	for _, o := range bad {
		if errs := o.validate(); len(errs) == 0 {
			t.Errorf("accepted %+v", o)
		}
	}
}

func TestTemplateApps(t *testing.T) {
	for desc, want := range map[string]string{
		"Ubuntu Server 24.04 LTS built by PerfectImage on 2026-11-28 (build b-1); apps: curl, htop, git": "curl,htop,git",
		"Windows Server 2025 built by PerfectImage on 2026-11-28 (build b-2); apps: 7zip\nnotes":         "7zip",
		"hand-made template":     "",
		"apps: ok, bad id, $(x)": "ok",
	} {
		if got := strings.Join(templateApps(desc), ","); got != want {
			t.Errorf("templateApps(%q) = %q, want %q", desc, got, want)
		}
	}
}

func TestParseChecks(t *testing.T) {
	out := "PICHECK|os|hostname|ok|web01\r\nhello\nPICHECK|network|http https://x/a|b|warn|HTTP 404\nPICHECK|os|odd|weird|detail\n"
	got := parseChecks(out)
	if len(got) != 3 || got[0] != (Check{"os", "hostname", "ok", "web01"}) {
		t.Fatalf("parseChecks = %+v", got)
	}
	// A "|" in a name shifts fields; the status is then unknown and becomes a warning.
	if got[2].Status != CheckWarn || got[2].Detail != "weird detail" {
		t.Errorf("unknown status: %+v", got[2])
	}
}

// The generated scripts must at least parse; values are quoted.
func TestVerifyScriptsParse(t *testing.T) {
	o := VerifyOptions{DNSNames: []string{"example.com"}, URLs: []string{"https://example.com/"},
		TCP: []string{"10.0.0.53:53", "[2001:db8::1]:443"}}
	e := verifyExpect{Hostname: "web'01", Domain: "corp.example", StaticIP: "10.0.10.25/24", Gateway: "10.0.10.1",
		DNSServers: []string{"10.0.0.53"}, DiskGB: 40}
	dir := t.TempDir()
	if bash, err := exec.LookPath("bash"); err == nil && os.Getenv("OS") != "Windows_NT" {
		p := filepath.Join(dir, "verify.sh")
		if err := os.WriteFile(p, []byte(linuxVerifyScript(o, e)), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(bash, "-n", p).CombinedOutput(); err != nil {
			t.Errorf("bash -n: %v\n%s", err, out)
		}
	}
	ps := windowsVerifyScript(o, e)
	if !strings.Contains(ps, "$wantHost = 'web''01'") {
		t.Error("hostname not quoted for PowerShell")
	}
	if !strings.Contains(linuxVerifyScript(o, e), `want_host='web'\''01'`) {
		t.Error("hostname not quoted for bash")
	}
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	p := filepath.Join(dir, "verify.ps1")
	if err := os.WriteFile(p, []byte(ps), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command",
		`$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile($env:PI_PARSE_FILE,[ref]$null,[ref]$e); if ($e) { $e | ForEach-Object { $_.ToString() }; exit 1 }`)
	cmd.Env = append(os.Environ(), "PI_PARSE_FILE="+p)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("PowerShell does not parse the script: %v\n%s", err, out)
	}
}
