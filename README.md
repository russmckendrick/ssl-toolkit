<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/lockup-dark.svg">
    <img src="assets/brand/lockup-light.svg" alt="ssl-toolkit" height="48">
  </picture>
</p>

Point it at a server. It tries every version and cipher, checks the certificates, gives you a grade and tells you which lines to change. Use it as a desktop app, full screen in a terminal, or as plain commands in scripts and CI.

[![The ssl-toolkit app, listing every TLS version and cipher that example.com accepts](assets/media/x-post.png)](https://www.ssl-toolkit.dev/)

```bash
brew install russmckendrick/tap/ssl-toolkit-cli
ssl-toolkit-cli -d example.com
```

The docs are at [ssl-toolkit.dev/docs](https://www.ssl-toolkit.dev/docs/).

## What it does

**Finds what's wrong.** It tries SSLv3 to TLS 1.3, every cipher and every key exchange group, including post-quantum X25519MLKEM768. It checks the certificate chain, and whether anything in it has been revoked. It also looks at redirects, HSTS and security headers, and at CAA, DNSSEC and DANE in DNS. Mail servers, LDAP and PostgreSQL work too, through STARTTLS.

**Helps you fix it.** Switch fixes on and watch the grade move before you touch the server, then copy the settings for nginx, Apache, Caddy or HAProxy, or see what to change in Cloudflare. Before you drop a cipher, see which of 24 browsers and libraries would stop connecting. If you already have an A+, the app shows who it leaves out, and what letting them back in would cost.

**Keeps an eye on it.** Put your servers on a watchlist and see when everything expires. Results are kept, so you can see what changed since last time, or compare two servers.

**Sorts out the rest.** Look up DNS records, compare public resolvers and question each name server. Read, match, verify and convert certificate files, or create keys, signing requests and self-signed certificates. Save results as HTML, Markdown, JSON, calendar reminders or PEM.

## Install

On macOS or Linux, with Homebrew:

```bash
brew install --cask russmckendrick/tap/ssl-toolkit   # the desktop app, on macOS
brew install russmckendrick/tap/ssl-toolkit-cli       # the command
```

Or download either from the [releases page](https://github.com/russmckendrick/ssl-toolkit/releases): Linux (x86_64 and ARM64), macOS (Intel and Apple silicon) and Windows (x86_64).

Or build it, with Rust 1.88 or newer. It doesn't need a system TLS library.

```bash
cargo install --locked --git https://github.com/russmckendrick/ssl-toolkit ssl-toolkit-cli
```

## Desktop app

The app has the same checks in a window: a grade that moves as you try fixes, a timeline of when your certificates end, DNS troubleshooting and certificate files. It shares its history and watchlist with the command. The release has a disk image for macOS, an installer for Windows, and a `.deb` and an archive for Linux.

[More about the desktop app](docs/desktop.md)

## Full screen in a terminal

The keys that work on a screen are listed along its bottom. These work everywhere:

| Key | Action |
|-----|--------|
| `:` or `Ctrl+P` | Find a command, or type a host to check it |
| `?` | Every key on this screen |
| `Tab`, `Shift+Tab` | Next and previous section |
| `/` | Check another host |
| `q` or `Ctrl+C` | Quit |

On a result:

| Key | Action |
|-----|--------|
| `←` `→` or `1` to `9` | Change tab |
| `Space` | Try a fix, or try dropping a cipher |
| `a` | Tick or untick every fix |
| `s` | Settings for the next server software |
| `y` | Copy the settings |
| `Enter` | Go to the cause of a problem |
| `e` | Export |
| `r` | Check again |
| `w` | Watch, or stop watching |
| `=` | Compare with another host |
| `d` | Troubleshoot its DNS |

It uses full colour where the terminal has it, and has simpler versions for 256 and 16 colours. Set `NO_COLOR=1` for none.

## Commands

```bash
# One server
ssl-toolkit-cli -d example.com --non-interactive
ssl-toolkit-cli -d example.com --json
ssl-toolkit-cli -d example.com --quiet                 # just the grade
ssl-toolkit-cli -d example.com -i 192.0.2.10 -p 8443   # a chosen address and port
ssl-toolkit-cli -d mail.example.com -p 587             # STARTTLS, worked out from the port
ssl-toolkit-cli -d example.com -o report.html          # or .md, .json, .ics, .pem

# Several servers
ssl-toolkit-cli scan example.com example.org
ssl-toolkit-cli scan --file hosts.txt --expires-within 14d

# Settings that fix what was found
ssl-toolkit-cli fix example.com --server caddy

# DNS
ssl-toolkit-cli dns example.com
ssl-toolkit-cli dns example.com --type MX,TXT --server 9.9.9.9
ssl-toolkit-cli dns 192.0.2.10                         # reverse lookup

# Over time
ssl-toolkit-cli compare old.example.com new.example.com
ssl-toolkit-cli watch add example.com mail.example.com:993
ssl-toolkit-cli watch check
ssl-toolkit-cli history example.com

# Certificate files
ssl-toolkit-cli cert info cert.pem chain.pem
ssl-toolkit-cli cert verify --cert cert.pem --key key.pem
ssl-toolkit-cli cert verify --chain chain.pem --hostname example.com
ssl-toolkit-cli cert convert cert.pem --to der
ssl-toolkit-cli cert convert --to p12 --cert cert.pem --key key.pem
ssl-toolkit-cli cert create example.com www.example.com            # key and signing request
ssl-toolkit-cli cert create localhost --self-signed --days 30
```

`ssl-toolkit-cli help <command>` lists every option.

### Options for every check

| Option | Description |
|--------|-------------|
| `--json` | Print JSON |
| `--non-interactive` | Print instead of opening the full-screen interface |
| `-o`, `--output <FILE>` | Save the result. The extension picks the format |
| `--force` | Replace files that already exist |
| `-v`, `--verbose` | Show details |
| `--timeout <SECONDS>` | How long to wait for a connection (default 10) |
| `--starttls <PROTOCOL>` | `smtp`, `imap`, `pop3`, `ftp`, `ldap` or `postgres` |
| `--ca-file <FILE>` | Also trust these CA certificates |
| `--skip-whois` | Do not look up the domain's registration |
| `--no-history` | Do not keep the result |
| `--fail-under <GRADE>` | Exit with 2 below this grade, and ignore warnings |
| `--expires-within <TIME>` | Exit with 2 if a certificate ends within this time, such as `14d`, and ignore warnings |
| `--config <FILE>` | Use this settings file |

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Nothing to fix |
| `1` | Something could be better |
| `2` | Something is broken, a limit you set was crossed, or the check could not finish |

## What is kept, and where

Results and the watchlist stay on your computer, in the usual folder for application data: `~/Library/Application Support/ssl-toolkit` on macOS, `~/.local/share/ssl-toolkit` on Linux and `%APPDATA%\ssl-toolkit` on Windows. Set `SSL_TOOLKIT_HOME` to use another folder. `ssl-toolkit-cli history --clear` deletes the results.

## More

- [How grades work, and what is checked](docs/checks.md)
- [Settings](docs/configuration.md)
- [The desktop app](docs/desktop.md)
- [How the code is laid out](docs/architecture.md)
- [Releasing](docs/releasing.md)
- [Images for sharing](assets/media/README.md)

## Contributing

Issues and pull requests are welcome. Before you open one, run `cargo fmt --all`, `cargo clippy --all-targets` and `cargo test`. If you changed the desktop app, run the last two with `-p ssl-toolkit-desktop` as well.

## License

[MIT](LICENSE)
