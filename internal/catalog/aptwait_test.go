package catalog

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The apt-get wrapper reaches child bash processes (methods run in
// `bash -c`) and waits while another process holds the apt lock.
func TestAptWaitWrapper(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX environment for the fake fuser on PATH")
	}
	dir := t.TempDir()
	// A fake fuser that reports the lock as held twice, then free; a fake
	// apt-get that records its arguments.
	writeExe := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/bash\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeExe("fuser", `c=$(cat "`+dir+`/n" 2>/dev/null || echo 0); echo $((c+1)) > "`+dir+`/n"; [ "$c" -lt 2 ]`+"\n")
	writeExe("apt-get", `echo "apt-get $*"`+"\n")
	writeExe("sleep", "true\n")
	script := bashPrelude + `
bash -c 'apt-get install -y demo'
`
	cmd := exec.Command(bash, "-c", script)
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	s := string(out)
	if !strings.Contains(s, "waiting for another apt/dpkg process") {
		t.Errorf("did not wait for the lock:\n%s", s)
	}
	if !strings.Contains(s, "apt-get -o DPkg::Lock::Timeout=600 install -y demo") {
		t.Errorf("wrapper not used in the child shell:\n%s", s)
	}
}
