package catalog

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// windowsPowerShell returns Windows PowerShell 5.1, which the generated
// scripts target, or skips the test.
func windowsPowerShell(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("Windows PowerShell is only on Windows")
	}
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	if _, err := os.Stat(ps); err != nil {
		t.Skip("Windows PowerShell not found")
	}
	return ps
}

func runPS(t *testing.T, ps, dir, script string) string {
	t.Helper()
	f := filepath.Join(dir, "test.ps1")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", f)
	// Started from PowerShell 7, the inherited PSModulePath points Windows
	// PowerShell at 7's modules and cmdlets such as Get-FileHash go missing.
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(kv), "PSMODULEPATH=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("powershell: %v\n%s", err, out)
	}
	return string(out)
}

// A fresh Windows install may have no winget source data yet; the prelude
// repairs the source and retries instead of failing the app.
func TestPreludeWingetSourceRepair(t *testing.T) {
	ps := windowsPowerShell(t)
	dir := t.TempDir()
	// The stub fails the first two installs with 0x8A15000F.
	stub := `$log = Join-Path $PSScriptRoot 'calls.txt'
Add-Content -Path $log -Value ($args -join ' ')
if ($args[0] -eq 'install') {
  $n = @(Get-Content $log | Where-Object { $_ -like 'install*' }).Count
  if ($n -lt 3) { exit -1978335217 }
}
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "winget.ps1"), []byte(stub), 0o600); err != nil {
		t.Fatal(err)
	}
	script := psPrelude + `
function Get-PIWinget { return (Join-Path $PSScriptRoot 'winget.ps1') }
function Add-AppxPackage { param([string]$Path, $ErrorAction) Add-Content -Path (Join-Path $PSScriptRoot 'calls.txt') -Value "appx $Path" }
` + psMethod(Method{Winget: &Winget{ID: "7zip.7zip"}}) + `
Write-Output "exit=$LASTEXITCODE"
Get-Content (Join-Path $PSScriptRoot 'calls.txt')
`
	out := runPS(t, ps, dir, script)
	for _, want := range []string{
		"source data is missing", "registering the winget source package", "exit=0",
		"source reset --force", "source update", "appx https://cdn.winget.microsoft.com/cache/source.msix",
		"install --id 7zip.7zip --exact",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "install --id"); n != 3 {
		t.Errorf("installs = %d, want 3:\n%s", n, out)
	}
}

// Get-PIChoco's result is captured, so the bootstrap's own output must not
// end up in it.
func TestPreludeChocoBootstrapReturnsPath(t *testing.T) {
	ps := windowsPowerShell(t)
	dir := t.TempDir()
	script := psPrelude + `
$env:ProgramData = $PSScriptRoot
# Stand-ins for the download and the Chocolatey installer.
function New-Object { $o = [pscustomobject]@{}; $o | Add-Member ScriptMethod DownloadString { param($u) 'installer' }; return $o }
function Invoke-Expression {
  Write-Output 'Creating ChocolateyInstall as an environment variable'
  New-Item -ItemType Directory -Force (Join-Path $env:ProgramData 'chocolatey\bin') | Out-Null
  Set-Content -Path (Join-Path $env:ProgramData 'chocolatey\bin\choco.exe') -Value ''
}
$choco = Get-PIChoco
Write-Output ("type=" + $choco.GetType().Name)
Write-Output ("path=" + $choco)
`
	out := runPS(t, ps, dir, script)
	if !strings.Contains(out, "type=String") {
		t.Errorf("Get-PIChoco returned more than the path:\n%s", out)
	}
	// TempDir may be an 8.3 short path; PowerShell reports the long one.
	if !regexp.MustCompile(`(?m)^path=\S+\\chocolatey\\bin\\choco\.exe\s*$`).MatchString(out) {
		t.Errorf("wrong path:\n%s", out)
	}
}
