# Settings

Everything has a built-in default, so no file is needed. To change something, copy [`config/default.toml`](../config/default.toml) and keep only the lines you want to change.

Settings are read from the first of these that exists:

1. The file given with `--config`
2. `config.toml` in the folder named by `SSL_TOOLKIT_HOME`
3. `ssl-toolkit/config.toml` in the usual settings folder: `~/Library/Application Support` on macOS, `~/.config` on Linux, `%APPDATA%` on Windows

## DNS resolvers

Every check asks each of these, so that different answers show up. An empty `servers` list means the resolver this computer uses. Giving any resolvers replaces the whole list.

```toml
[[dns_providers]]
name = "Google"
servers = ["8.8.8.8", "8.8.4.4"]
description = "Google Public DNS"
```

## TLS

| Setting | Default | Description |
|---------|---------|-------------|
| `connect_timeout_secs` | 10 | How long to wait for a connection. `--timeout` wins over this |
| `scan_budget_secs` | 30 | Longest a full protocol and cipher scan may take |
| `check_legacy_protocols` | true | Try SSLv3, TLS 1.0 and TLS 1.1 |
| `ocsp_timeout_secs` | 5 | How long to wait for an OCSP or CRL answer |
| `check_revocation` | true | Ask whether the certificate has been revoked |

These go under `[ssl]`.

## WHOIS

| Setting | Default | Description |
|---------|---------|-------------|
| `enabled` | true | Look up who registered the domain. `--skip-whois` wins over this |
| `timeout_secs` | 10 | How long to wait for the registry |
| `retry_count` | 2 | How often to try again |
| `backoff_base_ms` | 1000 | First wait before trying again. It doubles each time |

These go under `[whois]`.

## The desktop app

| Setting | Default | Description |
|---------|---------|-------------|
| `appearance` | system | `system`, `light` or `dark` |
| `check_for_updates` | true | Look for a new release when the app opens, and once a day |

These go under `[desktop]`. The app's Settings page writes these, and the timeout, WHOIS and resolvers, into the same file.

## Environment

| Variable | Description |
|----------|-------------|
| `SSL_TOOLKIT_HOME` | Folder for settings, history and the watchlist |
| `NO_COLOR` | Use no colour |
| `RUST_LOG` | Print what goes on inside, such as `ssl_toolkit=debug` |

The theme and message files of the first version are gone. Colours are part of the brand and live in `crates/ssl-toolkit-core/src/brand.rs`.
