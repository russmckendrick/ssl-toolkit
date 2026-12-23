# SSL-Toolkit - Claude Code Memory

## Project Overview

TLS checker in Rust: a full-screen ratatui interface, plus commands for scripts and CI. With a terminal and no `--json`, `--quiet`, `--output` or `--non-interactive`, it opens full screen. The commands `scan`, `dns`, `compare`, `fix`, `watch`, `history` and `cert` print.

## Before Every Commit

```bash
cargo fmt
cargo clippy --all-targets
cargo test
```

## Run

```bash
cargo run                                            # full screen
cargo run -- -d example.com                          # full screen, starting with a check
cargo run -- -d example.com --non-interactive        # printed; also --json, --quiet, -o FILE
cargo run -- dns example.com
cargo run -- fix example.com --server nginx
cargo run -- cert info cert.pem
```

Set `SSL_TOOLKIT_HOME` to a scratch folder when trying things out, to keep them out of the real history and watchlist.

## Architecture

See `docs/architecture.md` for the layout and `docs/checks.md` for grading. In short:

- `runner::run` returns a `Scan` and reports progress as `Event`s. It never prints.
- `sections.rs` turns a `Scan` into `TestResult`s. Printed output, exports and most tabs use them, so change content there.
- `assess/mod.rs` grades `Facts` with a pure function. The fix simulator depends on that, so do not grade from anything else.
- `tui/` has one file for each screen. `App` holds all state, and work reports back as `Msg`.
- `brand.rs` is the only place for colours, the mark and links.

## Rules

1. Measure text with `unicode-width`, never `len()` or `chars().count()`, when lining things up.
2. The interface must work at 80 by 24, in 16 colours and with `NO_COLOR`. Never use colour as the only signal.
3. Green, amber and red mean good, weak and broken. Blue is the server and the selection. Do not use them for decoration.
4. Text from servers is untrusted: pass it through `print::clean`, or let the HTML template escape it.
5. Never replace a file without being told to. Write private keys with `utils::files::save` and `private` set.
6. Do not add a crate that needs CMake or a system TLS library. ring needs only a C compiler.
7. A lost connection is not a refusal. Try again, and say so when a result may be incomplete.
8. Keep old flags and JSON keys working. Scripts use them.
9. Write for people who do not know TLS well: say what to do, then why.
10. Keep `README.md` and `docs/` in step. `docs/plan.md` and `docs/tui-style-guide.md` are historical.

## Images

`assets/brand` is the mark, and the program embeds some of it. `assets/media` is for sharing, and is drawn by `scripts/media.mjs` in the website's repository.

## Tests

- `tui/tests.rs` presses keys and reads the screen. Add new screens to `every_screen_draws_at_every_size`.
- `tests/end_to_end.rs` runs the program against servers it starts. Prefer it to tests that need the internet.
- For trying things by hand: `expired`, `wrong.host`, `self-signed`, `untrusted-root` and `revoked` at `badssl.com`. That server drops connections when asked a lot at once.

## CI/CD Pipeline

### Checks (`.github/workflows/ci.yml`)

Runs the tests on Linux (both kinds), macOS and Windows for every pull request and every push to `main`. Formatting and lints run on Linux. Wait for it before tagging.

### Release Workflow (`.github/workflows/release.yml`)

Triggered by pushing a `v*` tag. Uses a matrix strategy to build natively on each platform:

| Target | Runner | Artifact Name |
|--------|--------|---------------|
| `x86_64-unknown-linux-gnu` | `ubuntu-latest` | `ssl-toolkit-linux-amd64` |
| `aarch64-unknown-linux-gnu` | `ubuntu-24.04-arm` | `ssl-toolkit-linux-arm64` |
| `x86_64-apple-darwin` | `macos-latest` | `ssl-toolkit-darwin-amd64` |
| `aarch64-apple-darwin` | `macos-latest` | `ssl-toolkit-darwin-arm64` |
| `x86_64-pc-windows-msvc` | `windows-latest` | `ssl-toolkit-windows-amd64.exe` |

No system TLS library is needed: everything uses rustls with ring.

Tests run on the Linux job only. SHA256 checksums are generated for all binaries. The release job collects all artifacts and creates a GitHub Release with `softprops/action-gh-release`.

### Homebrew Tap Workflow (`.github/workflows/update-tap.yml`)

Triggered when a release is published. Downloads the macOS and Linux SHA256 checksums and updates the formula in the `homebrew-tap` repository. Artifact names must match exactly for this workflow to function.

### Creating a Release

```bash
# Set the version in Cargo.toml, run cargo build so Cargo.lock follows, and merge first
git tag v1.0.0
git push origin v1.0.0
```
