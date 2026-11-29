# PerfectImage

PerfectImage is a web console for building and deploying virtual machine
images. You pick an operating system, apps, OS settings and an optional
post-install script, and PerfectImage drives HashiCorp Packer to build a
template. It can then deploy VMs from that template, with networking,
cloud-init or Windows customization, and post-deploy apps and scripts. It
ships as a single Go binary that runs as a **Windows service** or a
**systemd unit** and serves an embedded web UI over HTTPS.

> Status: **Proxmox VE is supported end to end.** VMware vSphere, Hyper-V,
> VirtualBox, AWS and Azure are planned: see
> [docs/roadmap.md](docs/roadmap.md).

## Features

**Build images** (`/build`; see [docs/packer.md](docs/packer.md))

- Starter images: Ubuntu 24.04, Debian 13, Rocky 9, Windows 11 and Windows
  Server 2022/2025 (Standard or Datacenter, Desktop Experience or Core).
- Targets come live from the chosen cluster: nodes, storages, bridges and
  ISO files, with each cluster's saved defaults filled in.
- OS settings: time zone, locale, keyboard, and an option to install all OS
  updates (apt/dnf, or Windows Update with restarts). On Windows the
  settings are carried through Sysprep to every clone.
- 30+ catalog apps and bundles, each with a verify check. Apps install
  from a **package repository** (winget, Chocolatey, apt, dnf, snap,
  flatpak), from a **file share (SMB)** for licensed or in-house
  installers, from a download (MSI, EXE, tarball) or from a script.
- An **app form** to create and edit apps and bundles without writing YAML
  (YAML editing stays available).
- An optional Bash or PowerShell **post-install script**, with an optional
  restart afterwards.
- Unattended installs, using seed ISOs or answer CDs, so the build VM
  doesn't need to reach back to the server.
- Live build logs, history and an audit trail.

**Deploy VMs** (`/deploy`; see [docs/proxmox.md](docs/proxmox.md))

- Full or linked clones with CPU, memory, disk, bridge/VLAN and DHCP or a
  static IP.
- Linux: a cloud-init user and SSH keys.
- Windows: an Administrator password, hostname and domain join.
- Post-deploy apps and an optional post-deploy script, run through the
  QEMU guest agent.
- A preflight that checks the target node, storage, bridge and pool and the
  API token's privileges before anything is created.
- Verification after every deployment: OS, network inside the guest
  (address, route, gateway, DNS, chosen names, TCP targets and URLs), every
  app's verify command including the template's apps, and port reachability
  from PerfectImage. Results go to the job log and the deployment history.
- Test runs that delete the VM once it passes: a harness for proving a
  template, node, storage, network or account end to end.

**Connect any Proxmox** (Settings → Proxmox)

- Add, test, edit and delete clusters in the UI.
- API tokens are sealed at rest. TLS can use a pinned CA or a pinned
  certificate fingerprint; insecure mode is for labs only.

**File shares** (Settings > File shares)

- SMB shares that apps install from, with an optional read-only account.
  Passwords are sealed at rest and reach build and deploy VMs only as
  environment variables, never in catalog files, scripts or logs.

**Platform**

- Local users with TOTP MFA, OIDC and LDAP sign-in, API tokens, and
  built-in and custom roles.
- A hash-chained audit log, SIEM forwarding (syslog/CEF, HTTP, Splunk HEC)
  and encrypted scheduled backups.
- A one-click Windows installer (`PerfectImage-Setup.exe`, with setup
  windows) that installs the service and a tray icon, upgrades in place
  and can install any published GitHub release; `install.cmd` /
  `install.sh` for unattended and Linux installs (a hardened systemd
  unit).
- A single static binary with pure-Go SQLite, HTTPS by default, a strict
  CSP, CSRF tokens, and AES-256-GCM secrets protected by DPAPI or a key
  file.
- A server-rendered UI (`html/template` + htmx), so no Node toolchain is
  needed.

## Quickstart (development)

You need Go (see `go.mod` for the minimum version).

```sh
git clone https://github.com/mumbles27/PerfectImage
cd PerfectImage
go run ./cmd/perfectimage serve --config config.example.yaml
# -> https://127.0.0.1:8443  (self-signed cert; data in ./data)
curl -k https://127.0.0.1:8443/healthz
```

On first start the service creates an `admin` user with a one-time password.
It prints the password to the console and writes it to
`<data_dir>/secrets/initial-admin-password.txt`; see
[docs/auth.md](docs/auth.md). For quick local UI work you can instead set
`auth.dev_allow_all: true` in a **local copy** of the config. That setting
is only accepted on loopback listeners.

To run builds, the host also needs `packer` (see
[docs/packer.md](docs/packer.md#requirements-on-the-perfectimage-host)) and
a Proxmox API token (see [docs/proxmox.md](docs/proxmox.md)).

Useful targets:

```sh
make ci             # gofmt check, go vet (linux+windows), race tests, builds
make build          # bin/perfectimage
make build-windows  # dist/perfectimage-windows-amd64.exe
make release        # PerfectImage-Setup.exe, archives, SHA256SUMS in dist/ (go run ./scripts/release)
make run            # serve with config.example.yaml
```

## Installation

Download it from the
[releases page](https://github.com/mumbles27/PerfectImage/releases):

- **Windows**: run **`PerfectImage-Setup-<version>.exe`** and click
  **Install**. PerfectImage is installed as the **PerfectImage** service,
  with a tray icon that shows its status and opens the console, a Start
  menu entry and an Installed apps entry for uninstalling. Setup can also
  install any other published version (**Customize... > Version**) and
  upgrades an existing installation. For unattended installs, use the zip
  and `install.cmd --yes`.
- **Linux**: `sudo ./install.sh`. PerfectImage is installed as a hardened
  systemd unit running as the `perfectimage` user.

Setup uses sensible defaults for the install and data directories, the
HTTPS port and the certificate names (change them under **Customize...**,
or in the console prompts), opens the firewall port, starts the service,
and shows the console's address and the one-time admin password. Running it
again upgrades in place. Pushing a `v*` tag publishes a release through
GitHub Actions. See
[docs/install.md](docs/install.md) for unattended installs, upgrades,
certificates, moving servers and uninstalling.

## CLI

```
perfectimage setup      [--uninstall]     guided install, upgrade or uninstall (docs/install.md)
perfectimage serve      [--config path]   run (foreground, or under SCM/systemd)
perfectimage install    [--config path]   register the service only (setup does this)
perfectimage uninstall | start | stop | restart | status
perfectimage tray       [--url URL]       tray icon with service status (Windows)
perfectimage version
perfectimage backup | restore             encrypted backup / restore (docs/backup.md)
perfectimage catalog validate             check catalog images, apps and bundles
perfectimage user reset-admin             recover the admin account
```

The default config path is `/etc/perfectimage/config.yaml` on Linux and
`%ProgramData%\PerfectImage\config.yaml` on Windows.

## Architecture

See [docs/architecture.md](docs/architecture.md). In short:

```
cmd/perfectimage     CLI dispatch (internal/cli registry) + plugin imports
internal/app         bootstrap, plugins (app.Plugin / app.Deps), service integration
internal/config      YAML config, defaults, validation, per-domain sections
internal/logging     slog JSON, rotating file, Sink fan-out
internal/secrets     AES-256-GCM Sealer, DPAPI / key-file master key
internal/store       SQLite + per-namespace embedded migrations
internal/jobs        persistent job queue, workers, log writer, pub/sub hub
internal/web         router, middleware, templates, htmx, Module interface, core pages
internal/auth        users, sessions, MFA, OIDC/LDAP, API tokens, CSRF
internal/rbac        permissions, built-in roles
internal/audit       Event, Recorder, hash-chained audit log + /audit UI
internal/proxmox     Proxmox VE client, cluster registry, TLS relay, /settings/proxmox
internal/deploy      VM deploy wizard + job (preflight, clone, customize, apps, post-deploy script, verification, test runs)
internal/packer      build wizard + job (render, OS settings/updates, post-install script, run packer)
internal/catalog     image/app catalog loader, validator, app/bundle forms and YAML editor
internal/shares      SMB file shares for app installs (sealed credentials), /settings/shares
internal/setup       guided install/upgrade/uninstall: console prompts or setup windows, GitHub releases
cmd/perfectimage-setup  PerfectImage-Setup.exe (one-file Windows installer)
internal/tray        Windows tray icon (service status, console, start/stop)
internal/brand       the icon, drawn in code (tray, Start menu, packaging/icon)
internal/integration wires proxmox -> packer (creds, inventory, seed ISOs) and catalog -> deploy
internal/siem        SIEM forwarders
internal/backup      backup/restore
catalog/             Packer templates and app definitions
packaging/           install.cmd/.sh, systemd unit, icons
scripts/             release builder, icon generator
```

## Roadmap

Done:

- Foundation: the service, config, secrets, store, jobs and web UI
- Auth
- Proxmox clusters and deploy
- Packer builds with the image and app catalog
- Ops: audit, SIEM and backup
- Build wizard options: live inventory, OS settings, OS updates, Windows
  editions, and post-install and post-deploy scripts
- Deployment preflight, verification and test runs
- Guided installer with a Windows tray icon; one-click
  `PerfectImage-Setup.exe`; releases published from tags through GitHub
  Actions
- File shares (SMB) as an app source; app and bundle forms

Next:

- **More build targets:** VMware vSphere, Hyper-V, VirtualBox, AWS and
  Azure, behind a common target interface. See
  [docs/roadmap.md](docs/roadmap.md) for the design and the parts that are
  Proxmox-specific today.
- A script library, product keys for more Windows editions, saved build
  presets with scheduled rebuilds, and template versioning.
- Code-signed Windows binaries (no SmartScreen warning) and an update
  check in the tray icon.

## Contributing

Read [AGENTS.md](AGENTS.md) before contributing: it covers the branch
workflow, required checks and package ownership.

## License

[MIT](LICENSE)
