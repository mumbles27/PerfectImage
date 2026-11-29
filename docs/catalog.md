# Catalog: images, apps and bundles

The catalog describes what PerfectImage can build (images) and install
(apps and bundles). Code: `internal/catalog`. Built-in content: `catalog/`.

## Sources and overrides

The catalog is built from layers, merged in order:

1. The **embedded catalog**: the repository's `catalog/` directory, compiled
   into the binary.
2. Each directory in `catalog.dirs` from the config file, in order. The
   default is `<data_dir>/catalog`.

Every layer has the same layout:

```
images/<id>/image.yaml      image metadata
images/<id>/*.pkr.hcl       Packer template (see docs/packer.md)
images/<id>/seed/ ...       seed ISO templates (Ubuntu, Rocky, Windows)
images/<id>/http/ ...       unattended-install files served over HTTP (Debian)
images/<id>/scripts/ ...    provisioning scripts
apps/<id>.yaml              one app per file
bundles/<id>.yaml           one bundle per file
```

When two layers define the same id, the later layer wins. This works for
images, apps and bundles. To change a built-in app, copy its YAML into an
override directory and edit the copy. To pin a different ISO, copy the whole
image directory.

The service polls the override directories every
`packer.catalog_reload_interval` (default 10s) and reloads them when a file's
size or modification time changes. If the new files have problems, the
service still loads them, skips the files it cannot parse, and lists every
problem at the top of `/catalog` for users with `catalog.manage`.

## Validating

```sh
perfectimage catalog validate                      # embedded + catalog.dirs from --config
perfectimage catalog validate --dir ./my-catalog   # embedded + this directory
perfectimage catalog validate --no-embedded --dir catalog
```

Each problem is printed as `file:line: message`, and the command exits 1 if
it finds any. It checks:

- YAML syntax, and unknown or misspelled keys (decoding is strict)
- required fields
- the format of every value that ends up in a generated script, including
  package names, URLs, sha256 sums and ids
- that each id matches its file or directory name
- unknown dependencies, dependency cycles and unknown bundle members
- that an image's `default_apps` are available for the image's OS
- that `build.pkr.hcl` contains the apps marker exactly once

## Images

`images/<id>/image.yaml`:

```yaml
id: ubuntu-24.04               # must equal the directory name
name: Ubuntu Server 24.04 LTS
description: Optional text.
os_family: linux               # linux | windows
os: ubuntu
version: "24.04"
distro_family: debian          # linux only: debian (apt) | rhel (dnf)
arch: amd64                    # amd64 | arm64
iso:
  url: https://releases.ubuntu.com/24.04/ubuntu-24.04.3-live-server-amd64.iso
  checksum: file:https://releases.ubuntu.com/24.04/SHA256SUMS   # or sha256:<hex>
  # iso_file: local:iso/ubuntu.iso                              # ISO already on Proxmox (instead of url)
  # virtio_iso_file: local:iso/virtio-win.iso                   # windows only, required
firmware: uefi                 # bios | uefi
tpm: false                     # requires uefi
resources: {cores: 2, memory: 4096, disk: 32G, storage: local-lvm, bridge: vmbr0}
communicator: ssh              # ssh (linux) | winrm (windows)
default_apps: [curl, htop]     # installed unless the build skips them
tags: [linux, ubuntu]          # become Proxmox tags (perfectimage is always added)
# editions:                    # windows only: install.wim edition names offered
#   - Windows Server 2025 SERVERSTANDARD       # in the build wizard (first = default)
#   - Windows Server 2025 SERVERDATACENTERCORE
```

List `editions` only when the image's answer file works for all of them.
`windows-11` leaves it out because its answer file carries the generic
Windows 11 Pro installation key, which Setup rejects for other editions.
Check the names in your ISO with
`dism /Get-WimInfo /WimFile:D:\sources\install.wim`.

Windows ISOs are licensed media, so you upload them to Proxmox storage
yourself and either set `iso.iso_file` or enter the file in the build wizard.
The virtio-win ISO comes from the Fedora virtio-win project.

The Packer files beside `image.yaml` must follow the contract in
[docs/packer.md](packer.md#image-template-contract). The easiest way to add
an image is to copy the starter image closest to what you need:

| Starter | Install media | Unattended install |
|---|---|---|
| `ubuntu-24.04` | official ISO URL + SHA256SUMS | autoinstall on a `cidata` seed ISO (`seed/user-data.tmpl`) |
| `debian-13` | official netinst URL + SHA256SUMS | preseed over HTTP (`http/preseed.pkrtpl`) |
| `rocky-9` | official boot ISO URL + CHECKSUM | kickstart on an `OEMDRV` seed ISO (`seed/ks.cfg.tmpl`) |
| `windows-server-2022`, `windows-server-2025` | user-supplied `iso_file` | `autounattend.xml` on a `PIUNATTEND` seed ISO (`seed/autounattend.xml.tmpl`) |
| `windows-11` (UEFI + TPM) | user-supplied `iso_file` | `autounattend.xml` on a `PIUNATTEND` seed ISO (`seed/autounattend.xml.tmpl`) |

Windows install notes:

- UEFI Windows media only boots from the CD after a keypress ("Press any
  key to boot from CD or DVD"), and the prompt appears 10-14 seconds after
  the VM starts. The Windows templates press Enter for 30 seconds
  (`boot_wait = "1s"` plus `<enter><wait>` keys). Enter, unlike Space, also
  picks the default entry if the Windows Boot Manager appears.
- The answer file turns off Setup's **Dynamic Update**
  (`Microsoft-Windows-Setup/DynamicUpdate`): it downloads updates during
  setup and can stall for a long time (for example at 34%). The build's
  OS updates step installs updates afterwards instead.

When a point release changes an ISO file name, update both `iso.url` in
`image.yaml` and the `iso_url` default in `image.pkr.hcl`. A build always
uses the value from `image.yaml`.

### Seed ISOs (installer answers without HTTP)

An image can declare a `seed:` block. For every build, PerfectImage renders
the listed files, packs them into a small ISO 9660 image (Rock Ridge +
Joliet, built in-process, so no `xorriso`/`oscdimg` is needed), uploads it to
the build's ISO storage as `pi-seed-<build>.iso` and passes its volume id as
the Packer variable `seed_iso_file`. The ISO is deleted when the build ends,
whether it succeeded, failed or was canceled.

```yaml
seed:
  label: cidata               # volume label the installer looks for
  files:
    - name: user-data
      template: seed/user-data.tmpl
    - name: meta-data          # no template: empty file
    - name: winrm.ps1          # copied verbatim from the image directory
      file: scripts/winrm.ps1
```

Templates are Go `text/template` files rendered with:

- `.Username` and `.Password`: the temporary build user
- `.WindowsEdition`: the edition chosen in the build wizard, or "" for the
  template's default
- the functions `json` (for YAML/JSON values) and `xml` (escapes text for
  XML answer files)

`file:` entries are copied byte for byte, which suits scripts the installer
runs from the CD (the Windows images ship `virtio.ps1` and `winrm.ps1` this
way). The image's `image.pkr.hcl` must declare `variable "seed_iso_file"` and
attach it with an `additional_iso_files` block.

Why: with HTTP the build VM must reach Packer's HTTP server on the
PerfectImage host, which host firewalls (ufw, Windows Firewall) block by
default. With a seed ISO all traffic goes from PerfectImage to the Proxmox
API. Debian's preseed cannot be read from a second CD, so `debian-13` still
uses HTTP: allow TCP 8000-9000 from the build VLAN to the PerfectImage host
for Debian builds.

The seed ISO contains the temporary build password in clear text while the
build runs (the same data the HTTP server used to serve). Restrict who can
read the ISO storage on Proxmox accordingly.

## Apps

`apps/<id>.yaml`:

```yaml
id: git                        # must equal the file name; [a-z0-9._-]
name: Git
category: dev                  # browser | dev | utility | runtime | container | security | media
description: Distributed version control system.
homepage: https://git-scm.com
depends_on: []                 # app ids installed first
reboot_required: false         # reboot after installing (windows-restart / systemctl reboot)
install:
  windows:                     # tried in order until one installs AND verifies
    - winget: {id: Git.Git}            # optional: source (winget|msstore), version, scope (machine|user)
      verify: 'if (Test-Path "$env:ProgramFiles\Git\cmd\git.exe") { exit 0 } else { exit 1 }'
    - choco: {package: git}            # optional: version; Chocolatey is bootstrapped if missing
      verify: '...'
    - smb:                             # an installer on a file share (Settings > File shares)
        share: software                # the share's name, not its path or credentials
        path: git/Git-2.47.0-64-bit.exe   # inside the share, forward slashes
        type: exe                      # windows: msi | exe | ps1
        args: /VERYSILENT /NORESTART   # optional; msi defaults to /qn /norestart
        sha256: <64 hex>               # optional for shares
      verify: '...'
    - msi:                             # or exe:
        url: https://example.com/app.msi
        sha256: <64 hex>
        args: /qn /norestart           # msi default; exe has no default
      verify: '...'
    - powershell:
        script: |
          # any PowerShell; a non-zero exit code means failure
      verify: '...'
  linux:
    - apt:
        packages: [git]
        repo:                          # optional vendor repository
          name: vendor                 # -> /etc/apt/keyrings/vendor.gpg, sources.list.d/vendor.list
          url: https://packages.example.com/apt
          key_url: https://packages.example.com/key.asc   # armored or binary
          suite: "{codename}"          # {codename} = VERSION_CODENAME of the guest
          components: main
      verify: command -v git
    - dnf:
        packages: [git]
        repo: {name: vendor, url: "https://packages.example.com/rpm/$releasever/$basearch", key_url: https://packages.example.com/key.asc}
      verify: command -v git
    - smb:                             # a package or script on a file share
        share: software
        path: agents/corp-agent_1.2_amd64.deb
        type: deb                      # linux: deb (Debian family) | rpm (RHEL family) | sh
      verify: command -v corp-agent
    - snap: {name: code, classic: true, channel: stable}
      verify: snap list code
    - flatpak: {id: org.example.App}   # remote defaults to flathub
      verify: flatpak info org.example.App
    - tarball:
        url: https://example.com/tool-1.2.3-linux-amd64.tar.gz
        sha256: <64 hex>
        dest: /opt/tool                # must be below /opt or /usr/local; replaced on install
        strip_components: 1
        bin: [bin/tool]                # symlinked into /usr/local/bin
      verify: test -x /opt/tool/bin/tool
    - shell:
        script: |
          curl -fsSL https://example.com/install.sh | sh
      distros: [rhel]                  # optional for snap/flatpak/tarball/shell: debian | rhel
      verify: command -v tool
```

Rules and tips:

- **verify is required for every method.** It runs after the method, and
  the method only counts as successful if it exits 0. Before any method
  runs, every verify command is tried once, and if one passes the app counts
  as already installed.
- **Windows verify commands run in a new `powershell.exe` process**, so
  write them to exit with a code. `Test-Path` alone always exits 0. Prefer
  checking a file path, because `PATH` is not refreshed inside the build
  session.
- `apt` methods only apply to `debian`-family images and `dnf` methods only
  to `rhel`-family images. Restrict the other Linux methods with `distros`.
- Generated scripts run as root (Linux) or Administrator (Windows).
- On a freshly installed Windows, the winget source may not be ready yet
  (`0x8A15000F`). Generated scripts then reset and update the source, and
  register its package, retrying after each step. If winget still fails,
  the next method (for example `choco`) runs.
- On Linux, `apt-get` in generated scripts waits for cloud-init and for any
  process that holds the apt/dpkg lock (up to 10 minutes). On first boot,
  cloud-init and unattended-upgrades usually hold that lock for a few minutes.
- Values are quoted when they are inserted into scripts. `shell` and
  `powershell` scripts are not changed, so anyone with `catalog.manage` can
  run arbitrary code on build VMs. Grant that permission accordingly.
- `msi`, `exe` and `tarball` downloads are checked against `sha256`.
  Use versioned URLs: a "latest" URL breaks as soon as the vendor publishes
  a new release.
- `smb` `deb` methods only apply to `debian`-family images and `rpm` ones
  to `rhel`-family images; `sh` can be restricted with `distros`.

### Installing from a file share (SMB)

For licensed or in-house software that is not in a public repository, put
the installer on an SMB share and use an `smb` method:

1. Add the share in **Settings > File shares** (`catalog.manage`): a name
   (`software`), the UNC path (`\\fileserver\software`, or a folder in it)
   and, optionally, an account (`user`, `DOMAIN\user` or `user@domain`)
   with read access. The password is sealed in the database like Proxmox
   tokens.
2. In the app, add a **File share (SMB)** method that names the share, the
   file's path in it and its type.

What happens on the VM (build or deploy):

- **Windows** maps the share as a temporary PowerShell drive (with the
  account, or as the VM itself when the share has no account: the
  computer account on a domain-joined VM), copies the file to `%TEMP%`,
  checks `sha256` when given, then runs it: `msiexec /i` for `msi`, the
  file with `args` for `exe`, `powershell -File` for `ps1`. The drive is
  removed and the copy deleted afterwards.
- **Linux** installs `cifs-utils` if needed, mounts the share read-only
  (guest access when there is no account), copies the file, unmounts, and
  installs it with `apt-get` (`deb`), `dnf` (`rpm`) or runs it with `bash`
  (`sh`, with `args`).

The VM, not the PerfectImage server, connects to the share, so the share
must be reachable from the build and deploy networks (TCP 445). Windows
Server 2025 and Windows 11 24H2 refuse guest (anonymous) SMB access by
default: give such shares an account.

Credentials never appear in the catalog, the generated scripts, the
Packer work directory or the logs. Builds pass them to Packer as
`PKR_VAR_pi_share_<name>_user/password` sensitive variables, which reach
the guest as the environment variables `PI_SHARE_<NAME>_USER` and
`PI_SHARE_<NAME>_PASSWORD`. Deployments send them on the guest agent's
stdin. Use a dedicated, read-only account.

A share used by an app cannot be deleted. Renaming is not possible either;
add a new share and change the apps instead.

## Bundles

`bundles/<id>.yaml`:

```yaml
id: developer-base
name: Developer base
description: Common developer tooling.
apps: [git, vscode, python, nodejs, go, docker, jq, curl]
```

A bundle id must not match an app id. When an image is selected, the build
wizard only offers a bundle's apps that support that image's OS.

## Editing in the UI

At `/catalog`, anyone with `catalog.view` can browse and search images,
apps and bundles. Users with `catalog.manage` can also:

- **create**, **edit** or **clone** an app with the **app form**
  (`/catalog/apps/new`). It has the app's name, ID, category, description,
  homepage, dependencies and restart flag, and up to four install methods
  per OS, tried in order. Each method's **Source** is one of:
  - **Package repository**: winget or Chocolatey (Windows); apt, dnf, snap
    or flatpak (Linux), with an optional vendor repository for apt/dnf.
  - **File share (SMB)**: a share from Settings > File shares, the file's
    path and its type.
  - **Download**: an MSI, EXE or archive URL with its SHA-256.
  - **Script**: PowerShell or Bash.

  Each method needs a check that exits 0 when the app is installed.
  **Check** validates the definition and shows the generated YAML without
  saving. Apps with more than four methods per OS open in the YAML editor.
- **create**, **edit** or **clone** a bundle with the **bundle form**: a
  name, ID, description and a list of apps to tick.
- edit either as **YAML** instead (**Edit YAML** on the item's page, or
  **Write YAML instead** on a new one). Both editors save through the same
  validator. Editing a built-in item creates an override file.
- **delete an override**, so the built-in definition applies again.

Saves go to the **last** directory in `catalog.dirs`. A definition must pass
validation in the context of the whole catalog before it is written. Files
are written atomically with mode 0640. Every save, delete or failed save
records an audit event:

- `catalog.app.create`, `catalog.app.update`, `catalog.app.clone`
- `catalog.bundle.create`, `catalog.bundle.update`, `catalog.bundle.clone`
- `catalog.app.delete`, `catalog.bundle.delete`
- `catalog.reload`
- `shares.share.create`, `shares.share.update`, `shares.share.delete`
  (File shares; the password is never recorded)

## Using the catalog from Go

```go
steps, err := catalog.Resolve(catalog.Linux, catalog.DistroDebian, []string{"developer-base", "jq"})
// []catalog.InstallStep{AppID, Name, Shell ("bash"|"powershell"), Script, VerifyScript, RebootRequired, Env}
```

`Env` holds secrets the script reads from environment variables (file share
credentials). It is never serialized; runners must pass it to the guest
without writing it into files or logs. `smb` methods are resolved through
`catalog.SetShareResolver`, which the shares plugin installs; resolving an
app whose share is missing fails with `ErrUnknownShare`.

`Resolve` expands bundle ids and adds dependencies, which come first in the
result. It returns an error wrapping `ErrUnknownApp`, `ErrCycle` or
`ErrUnsupported`. The package-level function uses the shared store that the
catalog plugin loads. Code that has its own `*catalog.Store` can call
`store.Catalog().Resolve(...)` instead.
