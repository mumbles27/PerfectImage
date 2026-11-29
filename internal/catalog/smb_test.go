package catalog

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const smbAppYAML = `id: corp-agent
name: Corp agent
category: security
install:
  windows:
    - smb:
        share: software
        path: agents/Corp Agent 1.2.msi
        type: msi
        sha256: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
      verify: 'if (Test-Path "$env:ProgramFiles\Corp\agent.exe") { exit 0 } else { exit 1 }'
  linux:
    - smb:
        share: software
        path: agents/corp-agent_1.2_amd64.deb
        type: deb
      verify: command -v corp-agent
    - smb:
        share: software
        path: agents/corp-agent-1.2.x86_64.rpm
        type: rpm
      verify: command -v corp-agent
`

func withShares(t *testing.T, shares map[string]ShareAccess) {
	t.Helper()
	SetShareResolver(func(name string) (ShareAccess, error) {
		if s, ok := shares[name]; ok {
			return s, nil
		}
		return ShareAccess{}, ErrUnknownShare
	})
	t.Cleanup(func() { SetShareResolver(nil) })
}

func TestSMBValidate(t *testing.T) {
	a, _, probs := ParseApp([]byte(smbAppYAML), "corp-agent.yaml")
	if a == nil || len(probs) > 0 {
		t.Fatalf("valid app rejected: %v", probs)
	}
	bad := strings.NewReplacer(
		"share: software\n        path: agents/Corp", "share: Bad_Share\n        path: agents/Corp",
		"type: deb", "type: msi",
		"path: agents/corp-agent-1.2.x86_64.rpm", "path: ../etc/shadow",
	).Replace(smbAppYAML)
	_, _, probs = ParseApp([]byte(bad), "bad.yaml")
	text := ""
	for _, p := range probs {
		text += p.Message + "\n"
	}
	for _, want := range []string{"smb.share", "smb.type must be one of deb, rpm, sh on linux", "smb.path must be a relative path"} {
		if !strings.Contains(text, want) {
			t.Errorf("problems lack %q:\n%s", want, text)
		}
	}
}

// Credentials go to Env, never into the script; the deb method applies to
// Debian only and the rpm one to RHEL only.
func TestSMBStep(t *testing.T) {
	a, _, probs := ParseApp([]byte(smbAppYAML), "corp-agent.yaml")
	if len(probs) > 0 {
		t.Fatal(probs)
	}
	withShares(t, map[string]ShareAccess{"software": {Name: "software", UNC: `\\fs01\software`, Username: `CORP\svc-pi`, Password: "s3cret-Pa55"}})

	win, err := Step(a, Windows, "")
	if err != nil {
		t.Fatal(err)
	}
	if win.Env["PI_SHARE_SOFTWARE_USER"] != `CORP\svc-pi` || win.Env["PI_SHARE_SOFTWARE_PASSWORD"] != "s3cret-Pa55" {
		t.Errorf("Env = %v", win.Env)
	}
	for _, s := range []string{win.Script, win.VerifyScript} {
		if strings.Contains(s, "s3cret-Pa55") || strings.Contains(s, "svc-pi") {
			t.Error("credentials leaked into the script")
		}
	}
	if !strings.Contains(win.Script, `Copy-PIShareFile '\\fs01\software' 'agents\Corp Agent 1.2.msi' 'PI_SHARE_SOFTWARE_USER' 'PI_SHARE_SOFTWARE_PASSWORD' '.msi'`) {
		t.Errorf("windows script:\n%s", win.Script)
	}

	deb, err := Step(a, Linux, DistroDebian)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(deb.Script, "//fs01/software") || !strings.Contains(deb.Script, "corp-agent_1.2_amd64.deb") || strings.Contains(deb.Script, ".rpm") {
		t.Errorf("debian script:\n%s", deb.Script)
	}
	if strings.Contains(deb.Script, "s3cret-Pa55") {
		t.Error("credentials leaked into the bash script")
	}
	rpm, _ := Step(a, Linux, DistroRHEL)
	if strings.Contains(rpm.Script, ".deb") || !strings.Contains(rpm.Script, "dnf -y install") {
		t.Errorf("rhel script:\n%s", rpm.Script)
	}
	if bash, err := exec.LookPath("bash"); err == nil {
		f := filepath.Join(t.TempDir(), "s.sh")
		os.WriteFile(f, []byte(deb.Script), 0o600)
		if out, err := exec.Command(bash, "-n", f).CombinedOutput(); err != nil {
			t.Errorf("bash -n: %v\n%s", err, out)
		}
	}

	// A share without an account: no Env, the guest connects as itself.
	withShares(t, map[string]ShareAccess{"software": {Name: "software", UNC: `\\fs01\software`}})
	anon, err := Step(a, Windows, "")
	if err != nil || len(anon.Env) != 0 {
		t.Errorf("anonymous share: err=%v Env=%v", err, anon.Env)
	}
}

// The Linux method runs under `bash -e`. A second umount in the EXIT trap
// (the share is already unmounted) must not fail the method: a live test
// installed the app and still reported failure.
func TestSMBBashMethodRuns(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil || os.PathSeparator != '/' {
		t.Skip("needs bash and a POSIX PATH for the fake mount tools")
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "installed")
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/bash\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("mount.cifs", "exit 0\n")
	// mount -t cifs UNC MNT -o OPTS: put the installer into MNT.
	write("mount", `mkdir -p "$4/tools" && printf '#!/bin/bash\necho "$*" > `+out+`\n' > "$4/tools/setup.sh"`+"\n")
	// The first umount succeeds, later ones fail like an unmounted share.
	write("umount", `f=`+dir+`/umounted; [ -e "$f" ] && exit 32; touch "$f"`+"\n")
	m := Method{SMB: &SMB{Share: "labsw", Path: "tools/setup.sh", Type: SMBSh, Args: "--quiet",
		access: &ShareAccess{Name: "labsw", UNC: `\\fs01\software`}}}
	cmd := exec.Command(bash, "-c", bashPrelude+"bash -eo pipefail -c "+shQuote(bashMethod(m)))
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("method failed: %v\n%s", err, b)
	}
	if b, err := os.ReadFile(out); err != nil || strings.TrimSpace(string(b)) != "--quiet" {
		t.Errorf("installer did not run with its args: %q %v", b, err)
	}
}

func TestSMBUnknownShare(t *testing.T) {
	a, _, _ := ParseApp([]byte(smbAppYAML), "corp-agent.yaml")
	withShares(t, map[string]ShareAccess{})
	c := &Catalog{Apps: map[string]*App{a.ID: a}, Bundles: map[string]*Bundle{}, Images: map[string]*Image{}}
	if _, err := c.Resolve(Windows, "", []string{"corp-agent"}); !errors.Is(err, ErrUnknownShare) {
		t.Errorf("err = %v, want ErrUnknownShare", err)
	}
}

// The generated PowerShell copies a script from a "share" (a local folder),
// checks its hash and runs it.
func TestSMBPowerShellRuns(t *testing.T) {
	ps := windowsPowerShell(t)
	share := t.TempDir()
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran.txt")
	os.MkdirAll(filepath.Join(share, "tools"), 0o755)
	script := "param([string]$Out) Set-Content -Path $Out -Value 'installed from share'\n"
	os.WriteFile(filepath.Join(share, "tools", "setup me.ps1"), []byte(script), 0o600)
	m := Method{SMB: &SMB{Share: "software", Path: "tools/setup me.ps1", Type: SMBPs1, Args: `-Out "` + marker + `"`,
		access: &ShareAccess{Name: "software", UNC: share}}}
	out := runPS(t, ps, dir, psPrelude+psMethod(m)+"\nWrite-Output 'done'\n")
	if !strings.Contains(out, "done") {
		t.Fatalf("output:\n%s", out)
	}
	if b, err := os.ReadFile(marker); err != nil || !strings.Contains(string(b), "installed from share") {
		t.Errorf("script did not run: %v %q\n%s", err, b, out)
	}

	// A wrong hash stops before anything runs.
	m.SMB.SHA256 = strings.Repeat("0", 64)
	os.Remove(marker)
	out = runPS(t, ps, dir, psPrelude+"try {\n"+psMethod(m)+"} catch { Write-Output ('ERR ' + $_.Exception.Message) }\n")
	if !strings.Contains(out, "ERR sha256 mismatch") {
		t.Errorf("hash mismatch not reported:\n%s", out)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("script ran despite the hash mismatch")
	}
}
