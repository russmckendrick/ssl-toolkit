# How the code is laid out

```mermaid
flowchart LR
    main[main.rs] --> cli & tui
    cli & tui --> runner[runner.rs]
    runner --> checks & tls & dns
    runner --> assess
    runner --> scan([Scan])
    scan --> store[store.rs] & sections[sections.rs]
    sections --> print[cli/print.rs] & export & screens[TUI tabs]
```

`runner::run` checks one server and returns a `Scan`: everything found, the facts the grade depends on, and the assessment. It sends an `Event` as each thing is learned, which is what the live screen and the progress line show. It never prints.

`sections.rs` turns a `Scan` into titled lists and tables. The printed output, the exports and most tabs are all drawn from those, so they always agree.

| Folder | Holds |
|--------|-------|
| `src/tls/` | Hand-built handshakes, the exhaustive scan, STARTTLS and cipher suite facts |
| `src/dns/` | A small DNS client, DNS security, and troubleshooting |
| `src/checks/` | Name lookup, TCP, certificates, revocation, HTTP and WHOIS |
| `src/assess/` | Grading, client simulation, and settings that fix problems |
| `src/cert_ops/` | Reading, matching, verifying, converting and creating certificate files |
| `src/export/` | HTML, Markdown, JSON, calendar and PEM. The page is `templates/report.html` |
| `src/cli/` | Options, commands and printed output |
| `src/tui/` | The full-screen interface |
| `src/models/` | Types shared by the rest |
| `src/brand.rs` | Colours, the mark, the wordmark and links |
| `src/store.rs` | History and the watchlist |
| `assets/brand/` | The logo as SVG |
| `assets/media/` | Images for sharing |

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

Screens draw in full colour. `draw::reduce` then turns the finished screen into 256, 16 or no colours, so no screen has to think about it. Colour is never the only signal: every state also has a shape or a word.

The layout is made for 120 by 32, folds down to 80 by 24, and asks for more room below that.

## Brand

Two brackets, a client's and a server's, that lock into an S. The client is always paper white and the server blue: in the mark, on the handshake ladder and between certificates in a chain. Green, amber and red only ever mean good, weak and broken.

## Why these choices

- **rustls with ring only.** It builds on every platform with a plain C compiler, and needs no CMake or system TLS library. What ring lacks, old versions and post-quantum groups, is probed with hand-built messages.
- **Untrusted text.** Names and headers come from servers. The HTML export escapes them, and printed output drops control characters.
- **Files.** Nothing is replaced without `--force` or a second Enter. Private keys are written so that only you can read them.

## Tests

Unit tests sit beside the code. `tui/tests.rs` presses keys and draws every screen at six sizes. `tests/end_to_end.rs` runs the real program against TLS servers it starts itself. A few tests in `tests/checks_dns.rs` and `tests/checks_tcp.rs` need the internet.
