package deploy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
)

// VerifyOptions controls the verification step that runs after the apps and
// the post-deploy script. A nil *VerifyOptions skips verification.
type VerifyOptions struct {
	// TemplateApps also re-checks the apps listed in the template's
	// description ("apps: a, b"), i.e. the apps baked in at build time.
	TemplateApps bool `json:"template_apps,omitempty"`
	// DNSNames must resolve inside the guest.
	DNSNames []string `json:"dns_names,omitempty"`
	// URLs must answer over HTTP(S) from inside the guest.
	URLs []string `json:"urls,omitempty"`
	// TCP lists host:port targets the guest must connect to.
	TCP []string `json:"tcp,omitempty"`
	// HostPorts are probed by PerfectImage on the guest's IPv4 addresses
	// (management-plane reachability, e.g. 22 for SSH, 3389 for RDP).
	HostPorts []int `json:"host_ports,omitempty"`
	// WarnOnly records failed checks without failing the deployment.
	WarnOnly bool `json:"warn_only,omitempty"`
	// DestroyAfter deletes the VM once verification passes: a test run.
	DestroyAfter bool `json:"destroy_after,omitempty"`
}

// Check statuses.
const (
	CheckOK   = "ok"
	CheckWarn = "warn"
	CheckFail = "fail"
	CheckInfo = "info"
)

// Check categories.
const (
	CategoryOS      = "os"
	CategoryNetwork = "network"
	CategoryApps    = "apps"
	CategoryHost    = "reachability"
)

// Check is one verification result.
type Check struct {
	Category string `json:"category"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	Detail   string `json:"detail,omitempty"`
}

// VerifyReport is the outcome of the verification step.
type VerifyReport struct {
	Checks   []Check `json:"checks"`
	Passed   int     `json:"passed"`
	Warnings int     `json:"warnings"`
	Failed   int     `json:"failed"`
}

func (r *VerifyReport) add(c Check) {
	c.Detail = truncate(strings.TrimSpace(c.Detail), 300)
	r.Checks = append(r.Checks, c)
	switch c.Status {
	case CheckOK:
		r.Passed++
	case CheckWarn:
		r.Warnings++
	case CheckFail:
		r.Failed++
	}
}

// Summary is a one-line result, e.g. "14 passed, 1 warning, 0 failed".
func (r *VerifyReport) Summary() string {
	return fmt.Sprintf("%d passed, %d warning%s, %d failed", r.Passed, r.Warnings, plural(r.Warnings), r.Failed)
}

// FailedNames lists the failed checks as "category/name".
func (r *VerifyReport) FailedNames() []string {
	var out []string
	for _, c := range r.Checks {
		if c.Status == CheckFail {
			out = append(out, c.Category+"/"+c.Name)
		}
	}
	return out
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

const (
	maxVerifyTargets = 10
	checkMarker      = "PICHECK|"
)

var (
	hostLabelRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	dnsNameRe   = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)*\.?$`)
)

// validate checks the options. Every value ends up in a guest script, so
// the rules are strict; values are also quoted when inserted.
func (o *VerifyOptions) validate() []error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	for name, n := range map[string]int{"DNS names": len(o.DNSNames), "URLs": len(o.URLs), "TCP targets": len(o.TCP),
		"reachability ports": len(o.HostPorts)} {
		if n > maxVerifyTargets {
			add("verification: at most %d %s", maxVerifyTargets, name)
		}
	}
	for _, n := range o.DNSNames {
		if len(n) > 253 || !dnsNameRe.MatchString(n) {
			add("verification: invalid DNS name %q", truncate(n, 60))
		}
	}
	for _, u := range o.URLs {
		if err := checkURL(u); err != nil {
			add("verification: URL %q: %v", truncate(u, 80), err)
		}
	}
	for _, t := range o.TCP {
		if _, _, err := splitTarget(t); err != nil {
			add("verification: TCP target %q: %v", truncate(t, 80), err)
		}
	}
	for _, p := range o.HostPorts {
		if p < 1 || p > 65535 {
			add("verification: port %d is out of range", p)
		}
	}
	return errs
}

func checkURL(s string) error {
	if len(s) > 512 {
		return errors.New("longer than 512 characters")
	}
	if strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || r == '\'' || r == '"' || r == '`'
	}) >= 0 {
		return errors.New("must not contain spaces or quotes")
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("must be an http:// or https:// URL")
	}
	if u.User != nil {
		return errors.New("must not contain credentials")
	}
	return nil
}

// splitTarget parses host:port ([v6]:port for IPv6).
func splitTarget(s string) (string, int, error) {
	h, p, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, errors.New("use host:port")
	}
	port, err := strconv.Atoi(p)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, errors.New("port must be 1-65535")
	}
	if _, err := netip.ParseAddr(h); err != nil && (len(h) > 253 || !dnsNameRe.MatchString(h)) {
		return "", 0, errors.New("invalid host")
	}
	return h, port, nil
}

// verifyExpect holds what the deployment configured, to compare against.
type verifyExpect struct {
	Hostname   string
	Domain     string
	StaticIP   string // CIDR as configured
	Gateway    string
	DNSServers []string
	DiskGB     int
}

func expectations(req Request) verifyExpect {
	e := verifyExpect{DNSServers: req.DNSServers, DiskGB: req.DiskGB}
	switch req.OS {
	case OSLinux:
		// Proxmox cloud-init uses the VM name as the hostname.
		e.Hostname, _, _ = strings.Cut(req.Name, ".")
	case OSWindows:
		e.Hostname, e.Domain = req.Windows.Hostname, req.Windows.Domain
	}
	if req.IPMode == IPStatic {
		if p, err := netip.ParsePrefix(req.IPCIDR); err == nil {
			e.StaticIP = p.String()
		}
		e.Gateway = req.Gateway
	}
	return e
}

// bashQuote quotes s for bash.
func bashQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func bashArray(vals []string) string {
	q := make([]string, len(vals))
	for i, v := range vals {
		q[i] = bashQuote(v)
	}
	return "(" + strings.Join(q, " ") + ")"
}

func psArray(vals []string) string {
	q := make([]string, len(vals))
	for i, v := range vals {
		q[i] = psQuote(v)
	}
	return "@(" + strings.Join(q, ", ") + ")"
}

// linuxVerifyScript returns a bash script that prints one PICHECK line per
// check and always exits 0. It runs as root through the guest agent.
func linuxVerifyScript(o VerifyOptions, e verifyExpect) string {
	var b strings.Builder
	b.WriteString("# PerfectImage deployment verification\n")
	fmt.Fprintf(&b, "want_host=%s\nwant_ip=%s\nwant_gw=%s\nwant_dns=%s\nwant_disk=%d\n",
		bashQuote(e.Hostname), bashQuote(e.StaticIP), bashQuote(e.Gateway), bashArray(e.DNSServers), e.DiskGB)
	fmt.Fprintf(&b, "dns_names=%s\nurls=%s\ntcp_targets=%s\n", bashArray(o.DNSNames), bashArray(o.URLs), bashArray(o.TCP))
	b.WriteString(linuxVerifyBody)
	return b.String()
}

// The body runs inside a function with stdin from /dev/null: the script
// itself arrives on bash's stdin, which a child process must not consume.
const linuxVerifyBody = `
pi_check() { printf 'PICHECK|%s|%s|%s|%s\n' "$1" "$2" "$3" "$(printf '%s' "$4" | tr '\r\n' '  ')"; }
pi_main() {
  # --- OS ---
  if [ -r /etc/os-release ]; then . /etc/os-release; fi
  pi_check os release info "${PRETTY_NAME:-unknown} (kernel $(uname -r))"
  host=$(hostname -s 2>/dev/null || hostname)
  if [ -z "$want_host" ]; then pi_check os hostname info "$host"
  elif [ "${host,,}" = "${want_host,,}" ]; then pi_check os hostname ok "$host"
  else pi_check os hostname fail "$host (expected $want_host)"; fi
  if command -v cloud-init >/dev/null 2>&1; then
    timeout 300 cloud-init status --wait >/dev/null 2>&1
    ci=$(cloud-init status 2>/dev/null | sed -n 's/^status: *//p')
    case "$ci" in
      done) pi_check os cloud-init ok done ;;
      running) pi_check os cloud-init warn "still running after 5 minutes" ;;
      "") pi_check os cloud-init info "status unknown" ;;
      *) pi_check os cloud-init fail "$ci (see /var/log/cloud-init.log)" ;;
    esac
  fi
  if command -v systemctl >/dev/null 2>&1; then
    st=$(timeout 120 systemctl is-system-running --wait 2>/dev/null)
    case "$st" in
      running) pi_check os systemd ok running ;;
      degraded) pi_check os systemd warn "degraded, failed units: $(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | paste -sd' ' -)" ;;
      *) pi_check os systemd info "${st:-unknown}" ;;
    esac
  fi
  tz=$(timedatectl show -p Timezone --value 2>/dev/null); [ -n "$tz" ] || tz=$(cat /etc/timezone 2>/dev/null)
  pi_check os timezone info "${tz:-unknown}"
  loc=$(localectl status 2>/dev/null | sed -n 's/.*LANG=\([^ ]*\).*/\1/p' | head -n1)
  [ -n "$loc" ] || loc=$(sed -n 's/^LANG=//p' /etc/default/locale /etc/locale.conf 2>/dev/null | head -n1 | tr -d '"')
  pi_check os locale info "${loc:-unknown}"
  pi_check os uptime info "$(uptime -p 2>/dev/null)"
  if [ -e /run/reboot-required ]; then pi_check os pending-reboot warn "a reboot is required (/run/reboot-required)"; fi
  size=$(df -B1 --output=size / 2>/dev/null | tail -n1 | tr -dc 0-9)
  if [ -n "$size" ]; then
    gb=$((size / 1073741824))
    if [ "$want_disk" -gt 0 ] && [ $((gb * 100)) -lt $((want_disk * 85)) ]; then
      pi_check os root-filesystem warn "/ is ${gb}G but the disk is ${want_disk}G (filesystem not grown?)"
    elif [ "$want_disk" -gt 0 ]; then pi_check os root-filesystem ok "/ is ${gb}G (disk ${want_disk}G)"
    else pi_check os root-filesystem info "/ is ${gb}G, $(df -h --output=avail / | tail -n1 | tr -d ' ') free"; fi
  fi

  # --- network ---
  v4=$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | paste -sd' ' -)
  if [ -n "$v4" ]; then pi_check network ipv4 ok "$v4"; else pi_check network ipv4 fail "no global IPv4 address"; fi
  if [ -n "$want_ip" ]; then
    case " $v4 " in *" $want_ip "*) pi_check network static-ip ok "$want_ip" ;;
      *) pi_check network static-ip fail "expected $want_ip, found ${v4:-none}" ;; esac
  fi
  gw=$(ip -4 route show default 2>/dev/null | awk '{print $3; exit}')
  if [ -n "$gw" ]; then pi_check network default-route ok "via $gw"; else pi_check network default-route fail "no IPv4 default route"; fi
  if [ -n "$want_gw" ]; then
    if [ "$gw" = "$want_gw" ]; then pi_check network gateway ok "$gw"; else pi_check network gateway fail "expected $want_gw, found ${gw:-none}"; fi
  fi
  if [ -n "$gw" ]; then
    if ! command -v ping >/dev/null 2>&1; then pi_check network gateway-ping info "ping is not installed"
    elif ping -c 2 -W 2 "$gw" >/dev/null 2>&1; then pi_check network gateway-ping ok "$gw answers"
    else pi_check network gateway-ping warn "$gw does not answer ping (ICMP may be blocked)"; fi
  fi
  ns=$( { resolvectl dns 2>/dev/null | sed 's/^[^:]*://'; awk '/^nameserver/{print $2}' /etc/resolv.conf 2>/dev/null; } \
    | tr ' ' '\n' | grep -v -e '^$' -e '^127\.0\.0\.53$' | sort -u | paste -sd' ' -)
  if [ -n "$ns" ]; then pi_check network dns-servers ok "$ns"; else pi_check network dns-servers fail "no DNS servers configured"; fi
  for d in "${want_dns[@]}"; do
    case " $ns " in *" $d "*) pi_check network "dns-server $d" ok configured ;;
      *) pi_check network "dns-server $d" fail "not configured (have ${ns:-none})" ;; esac
  done
  for n in "${dns_names[@]}"; do
    a=$(getent ahosts "$n" 2>/dev/null | awk '{print $1; exit}')
    if [ -n "$a" ]; then pi_check network "resolve $n" ok "$a"; else pi_check network "resolve $n" fail "does not resolve"; fi
  done
  for t in "${tcp_targets[@]}"; do
    h=${t%:*}; p=${t##*:}; h=${h#[}; h=${h%]}
    if timeout 6 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$h" "$p" 2>/dev/null; then pi_check network "tcp $t" ok connected
    else pi_check network "tcp $t" fail "no connection within 6s"; fi
  done
  for u in "${urls[@]}"; do
    if command -v curl >/dev/null 2>&1; then
      code=$(curl -s -o /dev/null -L --max-redirs 5 --max-time 20 -w '%{http_code}' "$u"); rc=$?
    elif command -v wget >/dev/null 2>&1; then
      code=$(wget -q -S -O /dev/null -T 20 "$u" 2>&1 | awk '/^ *HTTP\//{c=$2} END{print c+0}'); rc=$?
    else pi_check network "http $u" warn "neither curl nor wget is installed"; continue; fi
    case "$code" in
      2??|3??) pi_check network "http $u" ok "HTTP $code" ;;
      4??|5??) pi_check network "http $u" warn "HTTP $code (reachable, but the request failed)" ;;
      *) pi_check network "http $u" fail "no HTTP response (exit $rc)" ;;
    esac
  done
}
pi_main </dev/null
exit 0
`

// windowsVerifyScript returns a PowerShell 5.1 script that prints one
// PICHECK line per check and always exits 0. It runs as SYSTEM.
func windowsVerifyScript(o VerifyOptions, e verifyExpect) string {
	var b strings.Builder
	b.WriteString("# PerfectImage deployment verification\n")
	fmt.Fprintf(&b, "$wantHost = %s\n$wantDomain = %s\n$wantIP = %s\n$wantGw = %s\n$wantDns = %s\n$wantDisk = %d\n",
		psQuote(e.Hostname), psQuote(e.Domain), psQuote(e.StaticIP), psQuote(e.Gateway), psArray(e.DNSServers), e.DiskGB)
	fmt.Fprintf(&b, "$dnsNames = %s\n$urls = %s\n$tcpTargets = %s\n", psArray(o.DNSNames), psArray(o.URLs), psArray(o.TCP))
	b.WriteString(windowsVerifyBody)
	return b.String()
}

const windowsVerifyBody = `
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
function Out-Check([string]$c, [string]$n, [string]$s, [string]$d) {
  Write-Output ('PICHECK|' + $c + '|' + $n + '|' + $s + '|' + ($d -replace '[\r\n]+', ' '))
}

# --- OS ---
$os = $null
try {
  $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
  Out-Check os release info ('{0} {1} (build {2})' -f $os.Caption, $os.Version, $os.BuildNumber)
  Out-Check os uptime info ('up {0:%d}d {0:hh}h {0:mm}m' -f ((Get-Date) - $os.LastBootUpTime))
} catch { Out-Check os release fail $_.Exception.Message }
$h = $env:COMPUTERNAME
if (-not $wantHost) { Out-Check os hostname info $h }
elseif ($h -eq $wantHost) { Out-Check os hostname ok $h }
else { Out-Check os hostname fail ($h + ' (expected ' + $wantHost + ')') }
try {
  $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
  if ($wantDomain) {
    if ($cs.PartOfDomain -and $cs.Domain -eq $wantDomain) { Out-Check os domain ok $cs.Domain }
    else { Out-Check os domain fail ('member of ' + $cs.Domain + ', expected ' + $wantDomain) }
  } elseif ($cs.PartOfDomain) { Out-Check os domain info ('domain ' + $cs.Domain) }
  else { Out-Check os domain info ('workgroup ' + $cs.Workgroup) }
} catch { Out-Check os domain warn $_.Exception.Message }
try { Out-Check os timezone info (Get-TimeZone).Id } catch { Out-Check os timezone warn $_.Exception.Message }
try { Out-Check os locale info ('user ' + (Get-Culture).Name + ', system ' + (Get-WinSystemLocale).Name) } catch { Out-Check os locale warn $_.Exception.Message }
$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
  (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
if ($pending) { Out-Check os pending-reboot warn 'Windows reports a pending reboot' } else { Out-Check os pending-reboot ok 'none' }
try {
  $lic = Get-CimInstance SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL AND ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'" -ErrorAction Stop | Select-Object -First 1
  $names = @('unlicensed', 'licensed', 'OOB grace', 'OOT grace', 'non-genuine grace', 'notification', 'extended grace')
  if ($lic) { Out-Check os activation info ($names[[int]$lic.LicenseStatus] + ' (' + $lic.Name + ')') }
} catch { }
try {
  $vol = Get-Volume -DriveLetter C -ErrorAction Stop
  $gb = [math]::Floor($vol.Size / 1GB)
  if ($wantDisk -gt 0 -and ($gb * 100) -lt ($wantDisk * 85)) { Out-Check os system-volume warn ('C: is ' + $gb + 'G but the disk is ' + $wantDisk + 'G (partition not extended?)') }
  elseif ($wantDisk -gt 0) { Out-Check os system-volume ok ('C: is ' + $gb + 'G (disk ' + $wantDisk + 'G)') }
  else { Out-Check os system-volume info ('C: is ' + $gb + 'G, ' + [math]::Floor($vol.SizeRemaining / 1GB) + 'G free') }
} catch { Out-Check os system-volume warn $_.Exception.Message }
try {
  $ga = Get-Service -Name QEMU-GA -ErrorAction Stop
  Out-Check os guest-agent ok ('QEMU-GA ' + $ga.Status)
} catch { Out-Check os guest-agent info 'QEMU-GA service not found' }

# --- network ---
$ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
  Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
  ForEach-Object { $_.IPAddress + '/' + $_.PrefixLength })
if ($ips.Count -gt 0) { Out-Check network ipv4 ok ($ips -join ' ') } else { Out-Check network ipv4 fail 'no IPv4 address (only link-local)' }
if ($wantIP) {
  if ($ips -contains $wantIP) { Out-Check network static-ip ok $wantIP }
  else { Out-Check network static-ip fail ('expected ' + $wantIP + ', found ' + ($ips -join ' ')) }
}
$route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
$gw = ''
if ($route) { $gw = [string]$route.NextHop; Out-Check network default-route ok ('via ' + $gw) }
else { Out-Check network default-route fail 'no IPv4 default route' }
if ($wantGw) {
  if ($gw -eq $wantGw) { Out-Check network gateway ok $gw } else { Out-Check network gateway fail ('expected ' + $wantGw + ', found ' + $gw) }
}
if ($gw) {
  if (Test-Connection -ComputerName $gw -Count 2 -Quiet -ErrorAction SilentlyContinue) { Out-Check network gateway-ping ok ($gw + ' answers') }
  else { Out-Check network gateway-ping warn ($gw + ' does not answer ping (ICMP may be blocked)') }
}
$ns = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses } |
  Where-Object { $_ } | Sort-Object -Unique)
if ($ns.Count -gt 0) { Out-Check network dns-servers ok ($ns -join ' ') } else { Out-Check network dns-servers fail 'no DNS servers configured' }
foreach ($d in $wantDns) {
  if ($ns -contains $d) { Out-Check network ('dns-server ' + $d) ok 'configured' }
  else { Out-Check network ('dns-server ' + $d) fail ('not configured (have ' + ($ns -join ' ') + ')') }
}
foreach ($n in $dnsNames) {
  try {
    $a = Resolve-DnsName -Name $n -DnsOnly -ErrorAction Stop | Where-Object { $_.IPAddress } | Select-Object -First 1
    if ($a) { Out-Check network ('resolve ' + $n) ok $a.IPAddress } else { Out-Check network ('resolve ' + $n) fail 'no address records' }
  } catch { Out-Check network ('resolve ' + $n) fail $_.Exception.Message }
}
foreach ($t in $tcpTargets) {
  $i = $t.LastIndexOf(':'); $th = $t.Substring(0, $i).Trim('[', ']'); $tp = [int]$t.Substring($i + 1)
  $c = New-Object System.Net.Sockets.TcpClient
  try {
    $task = $c.ConnectAsync($th, $tp)
    if ($task.Wait(6000) -and $c.Connected) { Out-Check network ('tcp ' + $t) ok 'connected' }
    else { Out-Check network ('tcp ' + $t) fail 'no connection within 6s' }
  } catch { Out-Check network ('tcp ' + $t) fail $_.Exception.GetBaseException().Message }
  finally { $c.Close() }
}
if ($urls.Count -gt 0) {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}
foreach ($u in $urls) {
  try {
    $r = Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 20 -MaximumRedirection 5 -ErrorAction Stop
    Out-Check network ('http ' + $u) ok ('HTTP ' + [int]$r.StatusCode)
  } catch {
    if ($_.Exception.Response) { Out-Check network ('http ' + $u) warn ('HTTP ' + [int]$_.Exception.Response.StatusCode + ' (reachable, but the request failed)') }
    else { Out-Check network ('http ' + $u) fail $_.Exception.Message }
  }
}
exit 0
`

// parseChecks extracts PICHECK lines from guest output.
func parseChecks(out string) []Check {
	var checks []Check
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		rest, ok := strings.CutPrefix(line, checkMarker)
		if !ok {
			continue
		}
		f := strings.SplitN(rest, "|", 4)
		if len(f) < 3 {
			continue
		}
		c := Check{Category: f[0], Name: f[1], Status: f[2]}
		if len(f) == 4 {
			c.Detail = f[3]
		}
		switch c.Status {
		case CheckOK, CheckWarn, CheckFail, CheckInfo:
		default:
			c.Detail, c.Status = strings.TrimSpace(c.Status+" "+c.Detail), CheckWarn
		}
		checks = append(checks, c)
	}
	return checks
}

// templateApps returns the app ids recorded in a template description. The
// packer module writes "<image> built by PerfectImage on <date> (build
// <id>); apps: curl, htop, git".
func templateApps(desc string) []string {
	i := strings.LastIndex(strings.ToLower(desc), "apps:")
	if i < 0 {
		return nil
	}
	line, _, _ := strings.Cut(desc[i+len("apps:"):], "\n")
	var out []string
	for _, a := range strings.Split(line, ",") {
		if a = strings.TrimSpace(a); appIDRe.MatchString(a) && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

// verify runs the verification step and returns its report. It never
// returns an error for failed checks; callers decide what a failure means.
func (d *deployment) verify(ctx context.Context, n int, tplDesc string) (*VerifyReport, error) {
	o := *d.req.Verify
	rep := &VerifyReport{}
	e := expectations(d.req)

	// 1. OS and network checks inside the guest.
	d.step(n, "Verifying the guest: OS and network")
	shell, script := ShellBash, linuxVerifyScript(o, e)
	if d.req.OS == OSWindows {
		shell, script = ShellPowerShell, windowsVerifyScript(o, e)
	}
	var out strings.Builder
	d.quiet = true
	code, err := d.runScriptCapture(ctx, shell, script, "", &out)
	d.quiet = false
	switch {
	case err != nil:
		return rep, fmt.Errorf("verification script: %w", err)
	case code != 0:
		rep.add(Check{Category: CategoryOS, Name: "verification-script", Status: CheckFail, Detail: fmt.Sprintf("exited with code %d", code)})
	}
	checks := parseChecks(out.String())
	if len(checks) == 0 {
		rep.add(Check{Category: CategoryOS, Name: "verification-script", Status: CheckFail, Detail: "produced no results"})
	}
	for _, c := range checks {
		rep.add(c)
	}

	// 2. Apps: everything deployed now, plus what the template was built with.
	apps := slices.Clone(d.req.Apps)
	if o.TemplateApps {
		for _, a := range templateApps(tplDesc) {
			if !slices.Contains(apps, a) {
				apps = append(apps, a)
			}
		}
	}
	if len(apps) > 0 {
		d.step(n, "Verifying %d app(s): %s", len(apps), strings.Join(apps, ", "))
	}
	for _, id := range apps {
		rep.add(d.verifyApp(ctx, id))
	}

	// 3. Reachability from PerfectImage (the management plane).
	if len(o.HostPorts) > 0 {
		d.refreshIPs(ctx, false)
		var v4 []string
		for _, ip := range d.ips {
			if a, err := netip.ParseAddr(ip); err == nil && a.Is4() {
				v4 = append(v4, ip)
			}
		}
		if len(v4) == 0 {
			rep.add(Check{Category: CategoryHost, Name: "guest-address", Status: CheckFail,
				Detail: "the guest agent reports no IPv4 address to probe"})
		}
		for _, ip := range v4 {
			for _, p := range o.HostPorts {
				rep.add(d.probe(ctx, ip, p))
			}
		}
	}
	return rep, nil
}

// verifyApp re-runs an app's catalog verify command.
func (d *deployment) verifyApp(ctx context.Context, id string) Check {
	c := Check{Category: CategoryApps, Name: id}
	steps, err := d.r.Resolver().Resolve(ctx, d.req.OS, []string{id})
	if err != nil || len(steps) == 0 {
		c.Status, c.Detail = CheckWarn, "not in the catalog for "+d.req.OS
		if err != nil {
			c.Detail += ": " + err.Error()
		}
		return c
	}
	s := steps[len(steps)-1] // dependencies come first
	if s.VerifyScript == "" {
		c.Status, c.Detail = CheckInfo, "no verify command in the catalog"
		return c
	}
	var out strings.Builder
	d.quiet = true
	code, err := d.runScriptCapture(ctx, s.Shell, s.VerifyScript, "", &out)
	d.quiet = false
	first, _, _ := strings.Cut(strings.TrimSpace(out.String()), "\n")
	switch {
	case err != nil:
		c.Status, c.Detail = CheckFail, err.Error()
	case code != 0:
		c.Status, c.Detail = CheckFail, fmt.Sprintf("verify command exited with code %d", code)
	default:
		c.Status, c.Detail = CheckOK, first
	}
	if c.Detail == "" {
		c.Detail = "verified"
	}
	return c
}

// probe opens a TCP connection from PerfectImage to the guest.
func (d *deployment) probe(ctx context.Context, ip string, port int) Check {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	c := Check{Category: CategoryHost, Name: "tcp " + addr}
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := d.r.Dial(pctx, "tcp", addr)
	switch {
	case err == nil:
		_ = conn.Close()
		c.Status, c.Detail = CheckOK, "open (reachable from PerfectImage)"
	case errors.Is(err, syscall.ECONNREFUSED):
		c.Status, c.Detail = CheckFail, "connection refused: the VM is reachable but nothing listens (or a firewall rejects)"
	default:
		c.Status, c.Detail = CheckFail, "no answer within 5s: unreachable or filtered ("+err.Error()+")"
	}
	return c
}

// logReport writes the report to the job log as an aligned table.
func (d *deployment) logReport(n int, rep *VerifyReport) {
	d.step(n, "Verification: %s", rep.Summary())
	w := 0
	for _, c := range rep.Checks {
		w = max(w, len(c.Category)+1+len(c.Name))
	}
	w = min(w, 48)
	for _, c := range rep.Checks {
		label := c.Category + "/" + c.Name
		d.log.Printf("    %-4s  %-*s  %s", strings.ToUpper(c.Status), w, label, c.Detail)
	}
}
