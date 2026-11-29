package deploy

import (
	"context"
	"strings"
	"testing"
)

// File share credentials reach the guest on stdin only: not in the script
// file, the command line or the job log.
func TestDeployAppEnvOnStdin(t *testing.T) {
	const secret = "Sh4re-Pa55word"
	env := map[string]string{"PI_SHARE_SOFTWARE_USER": `CORP\svc-pi`, "PI_SHARE_SOFTWARE_PASSWORD": secret}
	for _, os := range []string{OSLinux, OSWindows} {
		t.Run(os, func(t *testing.T) {
			f := newFakePVE()
			r, _, _ := newRunner(t, f)
			shell := ShellBash
			if os == OSWindows {
				shell = ShellPowerShell
			}
			res := StaticResolver{os: {"agent": {Info: AppInfo{ID: "agent", Name: "Agent"}, Steps: []InstallStep{
				{Name: "agent", Shell: shell, Script: "install-agent", Env: env}}}}}
			r.Resolver = func() AppResolver { return res }
			req := linuxRequest()
			req.OS, req.Apps = os, []string{"agent"}
			if os == OSWindows {
				req.TemplateVMID, req.Linux, req.Windows = 9001, LinuxOptions{}, WindowsOptions{}
			}
			log := &memLog{}
			if _, err := r.Deploy(context.Background(), "job-env", "alice", req, log); err != nil {
				t.Fatalf("Deploy: %v\n%s", err, log)
			}
			var found bool
			for _, e := range f.execs {
				if e.Cmd[0] != "/bin/bash" && e.Cmd[0] != "powershell.exe" {
					continue // e.g. the temp file cleanup
				}
				script := f.files[e.Cmd[len(e.Cmd)-1]]
				if !strings.Contains(script, "install-agent") {
					continue
				}
				found = true
				if strings.Contains(script, secret) || strings.Contains(strings.Join(e.Cmd, " "), secret) {
					t.Error("secret in the script file or command line")
				}
				if e.Input != `CORP\svc-pi`+"\n"+secret+"\n" && e.Input != secret+"\n"+`CORP\svc-pi`+"\n" {
					t.Errorf("stdin = %q", e.Input)
				}
				if !strings.Contains(script, "PI_SHARE_SOFTWARE_PASSWORD") {
					t.Errorf("no prologue:\n%s", script)
				}
			}
			if !found {
				t.Fatalf("install script not written to a file; execs=%+v", f.execs)
			}
			if strings.Contains(log.String(), secret) {
				t.Error("secret in the job log")
			}
		})
	}
}

func TestWithEnvRejectsLineBreaks(t *testing.T) {
	if _, _, err := withEnv(ShellBash, "x", map[string]string{"A": "a\nb"}); err == nil {
		t.Error("line break accepted")
	}
	if _, _, err := withEnv(ShellBash, "x", map[string]string{"a-b": "v"}); err == nil {
		t.Error("bad name accepted")
	}
	s, in, err := withEnv(ShellPowerShell, "body", map[string]string{"B": "2", "A": "1"})
	if err != nil || in != "1\n2\n" || !strings.HasPrefix(s, "$env:A = [Console]::In.ReadLine()\n$env:B") {
		t.Errorf("got %q %q %v", s, in, err)
	}
}
