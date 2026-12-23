# How the code is laid out

There are three crates in `crates/`. The checks are in one of them, and the two programs only show results.

| Crate | Makes |
|-------|-------|
| `ssl-toolkit-core` | The checks, grading, history, exports and certificate files |
| `ssl-toolkit-cli` | `ssl-toolkit-cli`: the commands and the full-screen interface |
| `ssl-toolkit-desktop` | `ssl-toolkit`: [the desktop app](desktop.md) |

```mermaid
flowchart LR
    cli[ssl-toolkit-cli] & desktop[ssl-toolkit-desktop] --> runner
    subgraph core[ssl-toolkit-core]
        runner[runner.rs] --> checks & tls & dns
        runner --> assess
        runner --> scan([Scan])
        scan --> store[store.rs] & sections[sections.rs]
        sections --> export
    end
    sections --> print[printed output] & screens[tabs in both programs]
```

`runner::run` checks one server and returns a `Scan`: everything found, the facts the grade depends on, and the assessment. It sends an `Event` as each thing is learned, which is what the live screen and the progress line show. It never prints.

`sections.rs` turns a `Scan` into titled lists and tables. The printed output, the exports and most tabs are all drawn from those, so they always agree.

In `crates/ssl-toolkit-core/`:

| Folder | Holds |
|--------|-------|
| `src/tls/` | Hand-built handshakes, the exhaustive scan, STARTTLS and cipher suite facts |
| `src/dns/` | A small DNS client, DNS security, and troubleshooting |
| `src/checks/` | Name lookup, TCP, certificates, revocation, HTTP and WHOIS |
| `src/assess/` | Grading, client simulation, and settings that fix problems. `fixes::Server::order` puts the server a site says it runs on first |
| `src/cert_ops/` | Reading, matching, verifying, converting and creating certificate files |
| `src/export/` | HTML, Markdown, JSON, calendar and PEM. The page is `templates/report.html` |
| `src/models/` | Types shared by the rest |
| `src/brand.rs` | Colours, the mark, the wordmark and links |
| `src/store.rs` | History and the watchlist |
| `src/samples.rs` | Made-up results for tests, behind the `samples` feature |

In `crates/ssl-toolkit-cli/`:

| Folder | Holds |
|--------|-------|
| `src/cli/` | Options, commands and printed output |
| `src/tui/` | The full-screen interface |
| `src/brand.rs` | The brand in a terminal's colours |

And beside them:

| Folder | Holds |
|--------|-------|
| `assets/brand/` | The logo as SVG |
| `assets/media/` | Images for sharing |
| `packaging/`, `scripts/` | What the desktop app's installers are made from, and with |

## The full-screen interface

`App` in `tui/mod.rs` holds all state. Keys and finished work arrive on one channel as `Msg`, and every message is followed by a draw. Work runs in tasks that send a `Msg` when done. Each has a job number, so an answer that comes after you moved on is ignored.

Each screen has a file with two methods on `App`: one for keys and one for drawing.

| File | Screen |
|------|--------|
| `home.rs` | Start, with recent checks |
| `live.rs` | A check in progress |
| `report.rs` | The result, in nine tabs |
| `watch.rs` | Watchlist timeline |
| `dns.rs` | DNS troubleshooting |
| `files.rs` | Certificate file forms |
| `history.rs` | Past results and comparison |
| `overlay.rs` | Command list, help, export and questions |

Screens draw on flat colours. When a terminal has full colour, `draw::sky` swaps the backgrounds for the desktop app's night sky, with panels that let it through. Otherwise `draw::reduce` turns the finished screen into 256, 16 or no colours. No screen has to think about either. Colour is never the only signal: every state also has a shape or a word.

The layout is made for 120 by 32, folds down to 80 by 24, and asks for more room below that.

## Brand

Two brackets, a client's and a server's, that lock into an S. `assets/brand` has the mark on its own, the app icon and the name beside it. The icon is the S in lit glass on dark glass, like the dial. The website's `scripts/tile.mjs` draws it, `scripts/icons.mjs` makes every size of it, and `icon.svg` and `favicon.svg` are its flat versions.

Blue to pink is the app's own colour. In the terminal the client is white and the server blue. Green, amber and red only ever mean good, weak and broken.

## Why these choices

- **rustls with ring only.** It builds on every platform with a plain C compiler, and needs no CMake or system TLS library. What ring lacks, old versions and post-quantum groups, is probed with hand-built messages.
- **Untrusted text.** Names and headers come from servers. The HTML export escapes them, and printed output drops control characters.
- **Files.** Nothing is replaced without `--force` or a second Enter. Private keys are written so that only you can read them.

## Tests

Unit tests sit beside the code. `tui/tests.rs` presses keys and draws every screen at six sizes, and the desktop app's `tests.rs` does the same for its window. `tests/end_to_end.rs` runs the real program against TLS servers it starts itself. A few tests in `tests/checks_dns.rs` and `tests/checks_tcp.rs` need the internet.
