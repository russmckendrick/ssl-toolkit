# Releasing

1. Set the version in `Cargo.toml` and run `cargo build`, so that `Cargo.lock` follows.
2. Merge to `main`, and wait for Checks to pass. Wait for Release caches too, or the release builds everything again and takes longer.
3. Push a tag with the same version: `git tag v1.1.0 && git push origin v1.1.0`.

The Release workflow builds everything, signs it, makes the GitHub release, updates Homebrew and winget, and has the website built again. To try the builds without releasing, run it by hand from the Actions page: it publishes nothing, and the files are on the run's page.

| File | Signed | Goes to |
|------|--------|---------|
| `ssl-toolkit-cli-darwin-arm64`, `ssl-toolkit-cli-darwin-amd64` | Developer ID, notarised | Homebrew formula `ssl-toolkit-cli` |
| `ssl-toolkit-cli-linux-amd64`, `ssl-toolkit-cli-linux-arm64` | No | Homebrew formula `ssl-toolkit-cli` |
| `ssl-toolkit-cli-windows-amd64.exe` | Certum | |
| `ssl-toolkit-macos-universal.dmg` | Developer ID, notarised | Homebrew cask `ssl-toolkit` |
| `ssl-toolkit-windows-amd64.msi` | Certum, and the app inside | winget `RussMckendrick.SSLToolkit` |
| `ssl-toolkit-linux-*.deb`, `.tar.gz` | No | |

Each has a `.sha256` file beside it. Do not rename them: Homebrew, winget and the app's own updates look for these names.

Up to 1.0.0, `ssl-toolkit` was the command. The first release with the new names also adds `formula_renames.json` to the tap, which moves people who have the old formula to `ssl-toolkit-cli` when they next upgrade. Say so in the release notes, because scripts that download or run `ssl-toolkit` have to change.

## Secrets

These are the same as in `tokenuse` and `sonibar`. GitHub never shows a secret again, so take the values from where you keep them.

| Secret | Value |
|--------|-------|
| `APPLE_CERTIFICATE` | Developer ID Application certificate with its private key: a `.p12`, in base64 |
| `APPLE_CERTIFICATE_PASSWORD` | Password of the `.p12` |
| `KEYCHAIN_PASSWORD` | Any password. It protects a keychain that lasts for one run |
| `APPLE_API_ISSUER`, `APPLE_API_KEY` | App Store Connect issuer ID and key ID, for notarising |
| `APPLE_API_PRIVATE_KEY` | The contents of the `.p8` file for that key |
| `CERTUM_USERNAME` | SimplySign account |
| `CERTUM_OTP_URI` | The `otpauth://` address behind the SimplySign QR code. Guard it like the signing key |
| `CERTUM_CERT_SHA1` | Thumbprint of the certificate |
| `WINGET_CREATE_GITHUB_TOKEN` | Classic token with `public_repo` and `workflow`, that can push to the `winget-pkgs` fork |
| `HOMEBREW_TAP_TOKEN` | Token that can push to `homebrew-tap` |
| `WEBSITE_DEPLOY_HOOK` | Address that starts a build of the website. Anyone who has it can start one |

A secret that still says `REPLACE_ME` counts as missing. A release stops at once if any of the `APPLE_*` secrets or `KEYCHAIN_PASSWORD` is missing, because macOS will not open an app that is not signed. Without all three `CERTUM_*` secrets the Windows files are made but not signed, and SmartScreen warns about them.

To make `WEBSITE_DEPLOY_HOOK`, open the website's Worker in the Cloudflare dashboard, go to **Settings > Builds > Deploy Hooks**, and create one for `main`. Without it the release works, and the website is not built again.

## Windows signing

The certificate is in Certum's cloud, so `.github/scripts/Connect-SimplySign.ps1` signs in to SimplySign on the runner with a one-time code. A code works once, and failed logins lock the account:

- Do not release while another repository is signing with the same account.
- If a login fails, find out why before running it again.

Run the "Windows signing check" workflow after changing a secret. It signs a file and throws it away.

## winget, the first time

The workflow can only update a package that winget already has. After the first release with a desktop app, send that version by hand from any computer with [komac](https://github.com/russellbanks/Komac):

```bash
komac new RussMckendrick.SSLToolkit --version 1.1.0 --urls https://github.com/russmckendrick/ssl-toolkit/releases/download/v1.1.0/ssl-toolkit-windows-amd64.msi
```

It asks for the name, licence and description, and opens a pull request. Until Microsoft accepts it, the winget step says so and does not fail the release.
