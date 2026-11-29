# Installing PerfectImage

PerfectImage installs as a **Windows service** or a **systemd service**
from a single release archive. A guided setup asks a few questions, sets
everything up and prints the web console's address and the first admin
password.

## Requirements

- **Windows Server 2019 or later / Windows 10 or later**, or a **64-bit
  Linux** with systemd (amd64 or arm64).
- An account with administrator rights (Windows) or `sudo` (Linux) for
  setup.
- Network access from the PerfectImage server to:
  - the Proxmox API (TCP 8006)
  - `releases.hashicorp.com` and `github.com`, once, to download Packer
    and its Proxmox plugin (or install `packer` yourself and leave the
    Packer version empty in setup; see [packer.md](packer.md))
- Network access from build and deploy VMs to any file shares that apps
  install from (TCP 445), and to the internet for repository installs.

PerfectImage itself needs no other runtime: no .NET, Java, Python or web
server.

## Windows

1. Copy `perfectimage-<version>-windows-amd64.zip` to the server and
   extract it. If you downloaded it, first right-click the zip >
   **Properties** > tick **Unblock** > OK (or run `Unblock-File` on it).
   Otherwise Windows SmartScreen warns that the unsigned `install.cmd` and
   `perfectimage.exe` came from the internet; you can also answer that
   warning with **More info** > **Run anyway**. Compare the zip with
   `SHA256SUMS` (`Get-FileHash <zip>`) when you got it from a share or a
   download.
2. Double-click **`install.cmd`** (or `perfectimage.exe`). Accept the
   Windows administrator prompt; setup continues in a new window.
3. Answer the questions, or press Enter to keep each default:

   | Question | Default |
   |---|---|
   | Install directory | `C:\Program Files\PerfectImage` |
   | Data directory (database, logs, keys, builds) | `C:\ProgramData\PerfectImage` |
   | HTTPS port | `8443` |
   | Host names and IPs for the HTTPS certificate | this computer's name, FQDN and IPv4 addresses, `localhost` |
   | Packer version to download | `1.16.3` (`-` to use `packer` from `PATH`) |
   | Open the port in Windows Firewall | yes |
   | Tray icon at every sign-in | yes |

4. Setup then:
   - copies `perfectimage.exe` and `perfectimage-tray.exe`
   - creates the data directory, readable only by SYSTEM and
     Administrators (it holds the database, TLS key and the
     DPAPI-protected master key)
   - writes `config.yaml` in the data directory
   - registers the **PerfectImage** service (automatic, delayed start,
     restarts on failure) and starts it
   - adds the firewall rule **PerfectImage HTTPS**
   - adds **PerfectImage** to Settings > Apps > Installed apps, and a Start
     menu entry **PerfectImage > PerfectImage console**
   - starts the tray icon and registers it for every user's sign-in
   - waits for the console to answer, then prints its address and the
     one-time admin password

Unattended install (for example from a deployment tool):

```powershell
.\install.cmd --yes --port 8443 --hosts "pi01.corp.example,10.0.0.20"
# or: .\perfectimage.exe setup --yes --no-tray --packer-version -
```

Run `perfectimage.exe setup --help` for every option.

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
tar -xzf perfectimage-<version>-linux-amd64.tar.gz
cd perfectimage-<version>-linux-amd64
sudo ./install.sh            # asks a few questions
sudo ./install.sh --yes      # accepts the defaults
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

Extract the new release and run setup again (`install.cmd` or
`sudo ./install.sh`). Setup detects the existing installation, stops the
service, replaces the program files, keeps the configuration and data,
and starts the service again. Database migrations run on start. Take a
backup first (**Settings > Backup**, or `perfectimage backup`; see
[backup.md](backup.md)).

## Moving to another server

1. On the old server, create a backup that includes the master key
   (`backup.include_master_key: true`, the default).
2. Install the same or a newer version on the new server.
3. Restore the backup there (see [backup.md](backup.md)). Proxmox tokens,
   file share passwords and SSO secrets come along, sealed with the
   restored key.

## Uninstalling

- **Windows**: Settings > Apps > Installed apps > PerfectImage >
  Uninstall, or run `uninstall.cmd` from the release archive.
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

## Building a release

From a checkout, with Go installed:

```sh
go run ./scripts/release -version v1.2.0     # or: make release
```

This writes `dist/perfectimage-<version>-windows-amd64.zip`, the Linux
`amd64` and `arm64` tarballs and `dist/SHA256SUMS`. The Windows zip holds
`perfectimage.exe` (service and CLI), `perfectimage-tray.exe` (the same
program built without a console window, for the tray icon), `install.cmd`
and `uninstall.cmd`. Every archive also holds `config.example.yaml`, this
guide as `INSTALL.md`, `README.md`, `LICENSE` and `docs/`.
