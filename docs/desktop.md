# The desktop app

The app does the same checks as the command and shares its history and watchlist, so what you check in one shows up in the other. It runs on macOS 12 or later, Windows 10 or later (x86_64) and Linux (x86_64 and ARM64, X11 or Wayland, with a Vulkan driver).

Start it with a server to check it straight away:

```bash
ssl-toolkit example.com
```

## Keys

Use Command on a Mac and Control elsewhere.

| Key | Action |
|-----|--------|
| `⌘L` or `⌘N` | Check a server |
| `⌘R` | Check again |
| `⌘S` | Export the result |
| `⌘1` to `⌘5` | Check, Watchlist, DNS, Files, History |
| `⌘,` | Settings |
| `Tab`, `Shift+Tab` | Next and previous control |
| `Space` or `Enter` | Press it |
| `↑` `↓` `Page Up` `Page Down` | Scroll |
| `Esc` | Close a menu, or stop a check |

The export button, and `⌘S`, offer an HTML report, Markdown, JSON, calendar reminders and the certificate chain as PEM. They are the same files that `ssl-toolkit-cli -o` writes.

It keeps still when the system asks for less motion.

## Settings and updates

The gear opens Settings: how long to wait, WHOIS, the DNS servers to ask, light or dark, updates and About. Changes go into the same [`config.toml`](configuration.md) that the command reads. Only the lines that differ are written, and a file with a mistake in it is left alone.

An installed copy asks GitHub for the latest release a few seconds after it opens and once a day, unless that is switched off. It downloads nothing until asked. What happens then depends on how it was installed:

| Installed | Update |
|-----------|--------|
| On a Mac, from the disk image | Downloaded, checked and put in place. A restart opens it |
| On a Mac, with Homebrew | It gives the `brew` command |
| On Windows or Linux | It opens the release's page |

On a Mac the disk image has to match its published checksum. The app in it has to have the right version, be signed by the same team as the installed one, and be allowed by macOS. If anything is wrong, the installed app stays. `update.rs` in the core does this.

## Build it

It is not part of a plain `cargo build`, because it needs a newer compiler and, on Linux, more packages.

```bash
cargo run -p ssl-toolkit-desktop
cargo run -p ssl-toolkit-desktop -- example.com
cargo test -p ssl-toolkit-desktop
```

On Debian or Ubuntu, install these first:

```bash
sudo apt-get install pkg-config libwayland-dev libxkbcommon-dev libxkbcommon-x11-dev libx11-xcb-dev libxcb1-dev libfontconfig1-dev libfreetype6-dev
```

Packages are made by the scripts in `scripts/`. [Releasing](releasing.md) says how they are signed.

| System | Command | Makes |
|--------|---------|-------|
| macOS | `./scripts/bundle-macos.sh` | `target/bundle/ssl-toolkit.app` |
| macOS | `./scripts/package-macos.sh NAME.dmg` | A disk image of that app |
| Linux | `./scripts/package-linux.sh PROGRAM NAME` | `NAME.deb` and `NAME.tar.gz` |
| Windows | `./scripts/package-windows.ps1 -Exe PROGRAM -Out NAME.msi` | An installer |

## How it is laid out

It is built with [GPUI](https://gpui.rs) and [gpui-kit](https://gpui-kit.com), and lives in `crates/ssl-toolkit-desktop`. `Desk` in `desk.rs` holds all state. Checks run on their own threads and send back the same `Event`s that the full-screen interface uses.

| File | Holds |
|------|-------|
| `desk.rs` | State, the title bar, menus and shortcuts |
| `engine.rs` | Runs checks away from the window |
| `look.rs` | Colours, panels, buttons, switches and motion |
| `art.rs` | The backdrop, the grade ring, the certificate seal and the dials |
| `start.rs`, `live.rs` | The first screen, and a check in progress |
| `report.rs` | The grade, fixes and settings |
| `settled.rs` | What the grade shows once nothing is wrong: past grades, how to keep it, and who can connect |
| `certificate.rs`, `connection.rs`, `sections.rs` | The other tabs of a result |
| `watch.rs`, `dns.rs`, `files.rs`, `history.rs` | The other sections |

`tests.rs` draws every screen at three sizes, light and dark, and checks that nothing falls outside the window. It also presses keys and buttons.

To drive a real window from a script, build with `--features driver`. That works in debug builds only. Set `SSL_TOOLKIT_DRIVER_UPDATE` to `available`, `homebrew`, `installer`, `latest`, `downloading`, `ready`, `failed` or `offline` to see that step of an update without a release.
