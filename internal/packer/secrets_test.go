package packer

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mumbles27/PerfectImage/internal/catalog"
)

const shareSecret = "Sh4re-Secret-Value"

// smbCatalog is the embedded catalog plus one app installed from a share.
func smbCatalog(t *testing.T) *catalog.Catalog {
	t.Helper()
	c := embeddedCatalog(t)
	a, _, probs := catalog.ParseApp([]byte(`id: corp-agent
name: Corp agent
category: security
install:
  windows:
    - smb: {share: software, path: agents/agent.msi, type: msi}
      verify: exit 0
  linux:
    - smb: {share: software, path: agents/agent.deb, type: deb}
      verify: "true"
    - smb: {share: software, path: agents/agent.rpm, type: rpm}
      verify: "true"
`), "corp-agent.yaml")
	if len(probs) > 0 {
		t.Fatal(probs)
	}
	c.Apps[a.ID] = a
	catalog.SetShareResolver(func(name string) (catalog.ShareAccess, error) {
		return catalog.ShareAccess{Name: name, UNC: `\\fs01\software`, Username: `CORP\svc-pi`, Password: shareSecret}, nil
	})
	t.Cleanup(func() { catalog.SetShareResolver(nil) })
	return c
}

// Share credentials are declared as sensitive variables and referenced by
// environment_vars; no value is written to the work directory.
func TestRenderShareSecrets(t *testing.T) {
	c := smbCatalog(t)
	for _, req := range []BuildRequest{
		{ImageID: "ubuntu-24.04", Cluster: "lab", Node: "pve1", TemplateName: "smb-linux", Apps: []string{"corp-agent"}},
		{ImageID: "windows-server-2025", Cluster: "lab", Node: "pve1", TemplateName: "smb-win", Apps: []string{"corp-agent"}, ISOFile: "local:iso/ws.iso"},
	} {
		t.Run(req.ImageID, func(t *testing.T) {
			img, steps, err := req.Check(c)
			if err != nil {
				t.Fatal(err)
			}
			steps = req.Steps(img, steps)
			sec := StepSecrets(steps)
			if sec["pi_share_software_password"] != shareSecret || sec["pi_share_software_user"] != `CORP\svc-pi` {
				t.Fatalf("secrets = %v", sec)
			}
			dir := filepath.Join(t.TempDir(), "w")
			if err := Render(dir, img, steps, Vars(img, req, false, "smb")); err != nil {
				t.Fatal(err)
			}
			build, _ := os.ReadFile(filepath.Join(dir, "build.pkr.hcl"))
			if !strings.Contains(string(build), `environment_vars = ["PI_SHARE_SOFTWARE_PASSWORD=${var.pi_share_software_password}", "PI_SHARE_SOFTWARE_USER=${var.pi_share_software_user}"]`) {
				t.Errorf("no environment_vars:\n%s", build)
			}
			decl, err := os.ReadFile(filepath.Join(dir, SecretsFile))
			if err != nil || !strings.Contains(string(decl), "sensitive = true") || !strings.Contains(string(decl), `variable "pi_share_software_password"`) {
				t.Errorf("secrets file: %v\n%s", err, decl)
			}
			_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
				if err == nil && !d.IsDir() {
					if b, _ := os.ReadFile(p); strings.Contains(string(b), shareSecret) || strings.Contains(string(b), "svc-pi") {
						t.Errorf("credential written to %s", p)
					}
				}
				return nil
			})
			if os.Getenv("PERFECTIMAGE_PACKER_VALIDATE") == "1" {
				bin, err := exec.LookPath("packer")
				if err != nil {
					t.Skip("packer not in PATH")
				}
				cmd := exec.Command(bin, "validate", ".")
				cmd.Dir = dir
				cmd.Env = append(os.Environ(), "PKR_VAR_build_password=fake-password", "PKR_VAR_pi_share_software_password="+shareSecret,
					`PKR_VAR_pi_share_software_user=CORP\svc-pi`, "PKR_VAR_seed_iso_file=local:iso/seed.iso",
					"PROXMOX_URL=https://pve.example.invalid:8006/api2/json", "PROXMOX_USERNAME=fake@pve!fake", "PROXMOX_TOKEN=fake")
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("packer validate: %v\n%s", err, out)
				}
			}
		})
	}
}

func TestRedactorHidesShareSecret(t *testing.T) {
	r := newRedactor(shareSecret)
	if got := r("mount failed for " + shareSecret); strings.Contains(got, shareSecret) {
		t.Errorf("not redacted: %q", got)
	}
}
