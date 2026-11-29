# Installing PerfectImage

PerfectImage installs as a **Windows service** or a **systemd service**.
On Windows, one file does it: download **`PerfectImage-Setup-<version>.exe`**
from the [GitHub releases](https://github.com/mumbles27/PerfectImage/releases),
run it and click **Install**. Setup prints or shows the web console's
address and the first admin password when it is done.

## Requirements

- **Windows Server 2019 or later / Windows 10 or later**, or a **64-bit
  Linux** with systemd (amd64 or arm64).
- An account with administrator rights (Windows) or `sudo` (Linux) for
  setup.
- Network access from the PerfectImage server to:
  - the Proxmox API (TCP 8006)
  - `api.github.com` and `github.com` when setup lists or downloads
    PerfectImage releases (optional: the setup file includes its own
    version)
  - `releases.hashicorp.com` and `github.com`, once, to download Packer
    and its Proxmox plugin (or install `packer` yourself and leave the
    Packer version empty in setup; see [packer.md](packer.md))
- Network access from build and deploy VMs to any file shares that apps
  install from (TCP 445), and to the internet for repository installs.

PerfectImage itself needs no other runtime: no .NET, Java, Python or web
server.

## Windows

### One-click setup

1. Download **`PerfectImage-Setup-<version>.exe`** from the
   [releases page](https://github.com/mumbles27/PerfectImage/releases) (or
   copy it to the server) and run it. It is not code-signed, so SmartScreen
   may warn: click **More info** > **Run anyway**, or first right-click the
   file > **Properties** > **Unblock**. Check it against `SHA256SUMS`
   (`Get-FileHash <file>`) if you got it from somewhere else.
2. Accept the Windows administrator prompt.
3. The summary window shows the version and the settings. Click
   **Install**. That's it.

   **Customize...** opens a list of settings to change before installing:

   | Setting | Default |
   |---|---|
   | Version | the newest: the one included in the setup file, or a newer stable release from GitHub |
   | Web console port | `8443`, or the next free port when another program already uses it |
   | Certificate names | this computer's name, FQDN and IPv4 addresses, `localhost` |
   | Program folder | `C:\Program Files\PerfectImage` |
   | Data folder (database, logs, keys, builds) | `C:\ProgramData\PerfectImage` |
   | Packer version to download | `1.16.3` (empty: use `packer` from `PATH`) |
   | Firewall and tray icon | open the port in Windows Firewall; tray icon at every sign-in |

   **Version** lists the version included in the setup file and the
   releases published on GitHub (pre-releases are marked). Downloads are
   checked against the release's `SHA256SUMS` before anything is
   installed, so setup can install any published version, including one
   newer than itself.
4. A progress window shows each step. The last window shows the web
   console's address and the **one-time admin password**, with **Open
   console** and **Copy password**. The full log is in
   `%TEMP%\PerfectImage-setup.log`.

Setup:

- installs `perfectimage.exe` (the service and command line) and
  `perfectimage-tray.exe` (the tray icon) in the program folder
- creates the data folder, readable only by SYSTEM and Administrators (it
  holds the database, TLS key and the DPAPI-protected master key)
- writes `config.yaml` in the data folder
- registers the **PerfectImage** service (automatic, delayed start,
  restarts on failure) and starts it
- adds the firewall rule **PerfectImage HTTPS**
- adds **PerfectImage** to Settings > Apps > Installed apps, and a Start
  menu entry **PerfectImage > PerfectImage console**
- starts the tray icon and registers it for every user's sign-in
- waits until the console answers

**Running setup again** shows the installed version and offers
**Upgrade** (or **Reinstall**): it stops the service, replaces the
program files, keeps the configuration and data, and starts it again.
**Customize... > Uninstall PerfectImage...** removes it.

### Unattended and command-line install

The release zip `perfectimage-<version>-windows-amd64.zip` holds the same
programs with `install.cmd` and `uninstall.cmd`, for scripts and
deployment tools:

```powershell
.\install.cmd --yes --port 8443 --hosts "pi01.corp.example,10.0.0.20"
# or: .\perfectimage.exe setup --yes --no-tray --packer-version ""
# newest release from GitHub instead of the files next to it:
.\perfectimage.exe setup --yes --release latest
```

Without `--yes`, `install.cmd` asks the same questions in the console.
`PerfectImage-Setup-<version>.exe` takes the same flags, too. Run
`perfectimage.exe setup --help` for every option. Unblock the zip before
extracting it (see above), or SmartScreen warns about each file.

### The tray icon

The service runs in the background without a window. The tray icon shows
its state:

The icon is a blue tile with three stacked layers, and a status dot:

| Dot | Meaning |
|---|---|
| green | running, the web console answers |
| amber | starting, stopping, or running but not answering yet |
| red | stopped or not installed |

Click it to open the web console. Right-click for **Open web console**,
**Start / Stop / Restart service** (these ask for administrator rights),
and **Hide tray icon**, which closes the icon until the next sign-in; the
service keeps running. The icon checks the service every 5 seconds and
restarts itself after an upgrade.

## Linux

```sh
curl -fLO https://github.com/mumbles27/PerfectImage/releases/download/<version>/perfectimage-<version>-linux-amd64.tar.gz
tar -xzf perfectimage-<version>-linux-amd64.tar.gz
cd perfectimage-<version>-linux-amd64
sudo ./install.sh            # asks a few questions
sudo ./install.sh --yes      # accepts the defaults
sudo ./install.sh --yes --release latest   # install the newest GitHub release instead
```

Setup:

- installs `/usr/local/bin/perfectimage`
- creates the system user `perfectimage` and the data directory
  `/var/lib/perfectimage` (mode 0700)
- writes `/etc/perfectimage/config.yaml` (root:perfectimage, 0640)
- installs the hardened unit `/etc/systemd/system/perfectimage.service`,
  enables and starts it
- opens the port in `firewalld` or `ufw` when one of them is active
- waits for the console and prints its address and the admin password

Check it with `systemctl status perfectimage` and
`journalctl -u perfectimage`.

## First sign-in

Open `https://<server>:8443/`. The certificate is self-signed, so the
browser warns once; accept it, or use your own certificate (see below).

Sign in as **admin** with the one-time password setup printed. It is also
in `<data dir>/secrets/initial-admin-password.txt` until you change it at
first sign-in. Lost it? Run `perfectimage user reset-admin` (see
[auth.md](auth.md)).

Then:

1. **Settings > Proxmox**: add your cluster and an API token
   ([proxmox.md](proxmox.md) explains the token's privileges).
2. **Settings > File shares** (optional): add the SMB shares that hold
   your own installers ([catalog.md](catalog.md#installing-from-a-file-share-smb)).
3. **Catalog**: review the built-in apps; add your own with **+ New app**.
4. **Build**: build a template. The first build downloads Packer and the
   Proxmox plugin.
5. **Deploy**: deploy and verify VMs from the template.

## Your own certificate

Put the certificate and key on the server (readable by the service only)
and set them in the config, then restart the service:

```yaml
server:
  tls:
    cert_file: C:\ProgramData\PerfectImage\tls\pi.corp.example.crt
    key_file: C:\ProgramData\PerfectImage\tls\pi.corp.example.key
```

## Configuration

Setup writes a short `config.yaml`: the data directory, the listen
address, certificate names, log level and Packer version. Every other
setting has a default; `config.example.yaml` in the archive lists them all
with comments. After editing, restart the service: **Restart service** in
the tray, `perfectimage restart`, or `systemctl restart perfectimage`.

| | Windows | Linux |
|---|---|---|
| Config | `C:\ProgramData\PerfectImage\config.yaml` | `/etc/perfectimage/config.yaml` |
| Data | `C:\ProgramData\PerfectImage` | `/var/lib/perfectimage` |
| Logs | `<data>\logs\perfectimage.log` | `<data>/logs/` and `journalctl -u perfectimage` |
| Program | `C:\Program Files\PerfectImage` | `/usr/local/bin/perfectimage` |

## Upgrading

Run the new `PerfectImage-Setup-<version>.exe` (or any setup file and pick
the version under **Customize...**), or extract the new release and run
`install.cmd` / `sudo ./install.sh`. Setup detects the existing installation, stops the
service, replaces the program files, keeps the configuration and data,
and starts the service again. Database migrations run on start. Take a
backup first (**Settings > Backup**, or `perfectimage backup`; see
[backup.md](backup.md)).

Setup checks whether another program listens on the web console's port,
including on a single address such as `127.0.0.1`. Windows lets two
programs share a port that way, and connections from the server itself
then reach the other program. If the port is taken, setup moves the
console to the next free port, rewrites `server.listen` in the config
(upgrades), updates the firewall rule and shortcuts, and shows the new
address in the summary.

## Moving to another server

1. On the old server, create a backup that includes the master key
   (`backup.include_master_key: true`, the default).
2. Install the same or a newer version on the new server.
3. Restore the backup there (see [backup.md](backup.md)). Proxmox tokens,
   file share passwords and SSO secrets come along, sealed with the
   restored key.

## Uninstalling

- **Windows**: Settings > Apps > Installed apps > PerfectImage >
  Uninstall (setup windows, no console), setup's **Customize... >
  Uninstall PerfectImage...**, or `uninstall.cmd` from the release zip.
- **Linux**: `sudo ./uninstall.sh` from the release archive.

This removes the service, the firewall rule (Windows), the tray icon, the
Start menu entry and the program files. **The data directory is kept**: it
holds the database, backups and keys. Delete it yourself when you no
longer need it.

## Service commands

```text
perfectimage setup [--uninstall]   guided install, upgrade or uninstall
perfectimage start | stop | restart | status
perfectimage version
perfectimage tray [--url URL]      the tray icon (Windows)
```

## Building and publishing a release

From a checkout, with Go installed:

```sh
go run ./scripts/release -version v1.2.0     # or: make release
```

This writes to `dist/`:

- `PerfectImage-Setup-<version>.exe`: the one-file Windows installer. It
  carries `perfectimage.exe` and `perfectimage-tray.exe` (compressed) and
  is built without a console window.
- `perfectimage-<version>-windows-amd64.zip`: `perfectimage.exe` (service
  and CLI), `perfectimage-tray.exe` (the same program built without a
  console window, for the tray icon), `install.cmd` and `uninstall.cmd`.
- `perfectimage-<version>-linux-amd64.tar.gz` and `-arm64.tar.gz`.
- `SHA256SUMS`.

Every archive also holds `config.example.yaml`, this guide as `INSTALL.md`,
`README.md`, `LICENSE` and `docs/`.

**Publishing:** push a tag to GitHub:

```sh
git tag v1.2.0 && git push origin v1.2.0      # v1.2.0-rc.1 makes a pre-release
```

The **Release** workflow (`.github/workflows/release.yml`) runs the checks,
builds the files above and publishes them as a GitHub release. Setup's
version list and `--release` read the releases of
`mumbles27/PerfectImage` (`--repo` points them elsewhere); a release must
carry the platform archive and `SHA256SUMS` to be offered.
