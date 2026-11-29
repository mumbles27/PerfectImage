# packaging

Files that ship in the release archives (`go run ./scripts/release`). The
one-file Windows installer `PerfectImage-Setup-<version>.exe` is built from
`cmd/perfectimage-setup` with both Windows binaries embedded.

| Path | In the archive | Purpose |
|---|---|---|
| `windows/install.cmd` | Windows zip | Guided install or upgrade (`perfectimage.exe setup`) |
| `windows/uninstall.cmd` | Windows zip | `perfectimage.exe setup --uninstall` |
| `linux/install.sh`, `linux/uninstall.sh` | Linux tarballs | The same with `sudo` |
| `perfectimage.service` | Linux tarballs | Hardened systemd unit. `internal/setup/perfectimage.service` is an embedded copy; keep them identical (a test checks). |
| `icon/` | not shipped | The icon as `.ico` and PNGs, for docs and desktops |

## Icon

The icon (a blue tile with three stacked layers: a stack of VM images) is
drawn in code by `internal/brand`, so the tray, the Start menu entry and
these files always match. After changing `internal/brand`, regenerate:

```sh
go run ./scripts/genicon      # writes packaging/icon/
```

The Windows binaries do not embed the icon yet (see the roadmap): setup
writes `perfectimage.ico` next to them for the Start menu and Installed
apps entries.
