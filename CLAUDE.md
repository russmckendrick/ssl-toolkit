# SSL-Toolkit - Claude Code Memory

## Project Overview

TLS checker in Rust, in three crates under `crates/`: `ssl-toolkit-core` does the checks, `ssl-toolkit-cli` is the command of that name with its full-screen ratatui interface, and `ssl-toolkit-desktop` is a GPUI app, whose program is called `ssl-toolkit`.

With a terminal and no `--json`, `--quiet`, `--output` or `--non-interactive`, it opens full screen. The commands `scan`, `dns`, `compare`, `fix`, `watch`, `history` and `cert` print.

## Before Every Commit

```bash
cargo fmt --all
cargo clippy --all-targets
cargo test
cargo clippy -p ssl-toolkit-desktop --all-targets
cargo test -p ssl-toolkit-desktop
```

Plain `cargo` commands leave the desktop app out, because it needs more packages on Linux.

## Run

```bash
cargo run                                            # full screen
cargo run -- -d example.com                          # full screen, starting with a check
cargo run -- -d example.com --non-interactive        # printed; also --json, --quiet, -o FILE
cargo run -- dns example.com
cargo run -- fix example.com --server nginx
cargo run -- cert info cert.pem
cargo run -p ssl-toolkit-desktop -- example.com      # the desktop app
```

Set `SSL_TOOLKIT_HOME` to a scratch folder when trying things out, to keep them out of the real history and watchlist.

## Architecture

See `docs/architecture.md` for the layout, `docs/desktop.md` for the desktop app and `docs/checks.md` for grading. In short:

- Checks, grading and content belong in core. The two programs only show them, so do not copy logic into either.
- `runner::run` returns a `Scan` and reports progress as `Event`s. It never prints.
- `sections.rs` turns a `Scan` into `TestResult`s. Printed output, exports and most tabs use them, so change content there.
- `assess/mod.rs` grades `Facts` with a pure function. The fix simulator depends on that, so do not grade from anything else.
- `tui/` has one file for each screen. `App` holds all state, and work reports back as `Msg`.
- Core's `brand.rs` holds the terminal's colours, the gradients, the mark and links. The desktop app's own light and dark colours are in its `look.rs`, and HTML reports use the same ones.

## Rules

1. Measure text with `unicode-width`, never `len()` or `chars().count()`, when lining things up.
2. The full-screen interface must work at 80 by 24, in 16 colours and with `NO_COLOR`. The desktop app must work at 1080 by 720, light and dark, with less motion and by keyboard. Never use colour as the only signal.
3. Green, amber and red mean good, weak and broken. Blue is the server and the selection. Do not use them for decoration. Blue to pink is the app's own colour: `draw::reduce` keeps it from turning into red or amber when there are few colours.
4. Text from servers is untrusted: pass it through `print::clean`, or let the HTML template escape it.
5. Never replace a file without being told to. The settings page changes only the lines that differ, and only the real app is given the person's own file. Write private keys with `utils::files::save` and `private` set.
6. Do not add a crate that needs CMake or a system TLS library. ring needs only a C compiler.
7. A lost connection is not a refusal. Try again, and say so when a result may be incomplete.
8. Keep old flags and JSON keys working. Scripts use them.
9. Write for people who do not know TLS well: say what to do, then why.
10. Keep `README.md` and `docs/` in step. `docs/plan.md` and `docs/tui-style-guide.md` are historical.

## Images

`assets/brand` is the mark, the name and flat versions of the app icon, and the programs embed some of them. In the website, `scripts/tile.mjs` draws the lit icon, `scripts/icons.mjs` makes every app and web icon, and `scripts/media.mjs` draws `assets/media`, which is for sharing. Change the S in all of `assets/brand` and `tile.mjs` together.

## Tests

- `tui/tests.rs` presses keys and reads the screen. Add new screens to `every_screen_draws_at_every_size`.
- The desktop app's `tests.rs` draws every screen at three sizes. Add new screens to it.
- `tests/end_to_end.rs` runs the program against servers it starts. Prefer it to tests that need the internet.
- For trying things by hand: `expired`, `wrong.host`, `self-signed`, `untrusted-root` and `revoked` at `badssl.com`. That server drops connections when asked a lot at once.

## CI/CD Pipeline

### Checks (`.github/workflows/ci.yml`)

Runs the tests on Linux (both kinds), macOS and Windows for every pull request and every push to `main`. Formatting and lints run on Linux. The desktop app is linted, tested and packaged on all three systems. Wait for it before tagging.

### Releases

`docs/releasing.md` has the steps, the secrets and how signing works. `release.yml` runs for a `v*` tag, and by hand to build without publishing. It then calls `update-tap.yml` and `update-winget.yml`.

- `cache.yml` builds the same things on `main`, so that a release has its Rust packages ready. Keep its build commands and cache keys the same as in `release.yml`.
- Do not rename release files: Homebrew, winget and the app's own updates look for them.
- Never change `UpgradeCode` in `packaging/windows/ssl-toolkit.wxs`, or updates will install a second copy.
- SimplySign codes work once, and failed logins lock the account. Do not run signing again without knowing why it failed.
