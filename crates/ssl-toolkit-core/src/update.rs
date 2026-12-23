//! Finding a newer release of the desktop app, and on a Mac putting it in place
//!
//! This works the way Russ.MD does. GitHub is asked for the latest release. A
//! Mac app that was put in place by hand replaces itself: the disk image is
//! checked against its published checksum, and the app inside against the
//! installed one's signature, before anything is moved. A copy that Homebrew
//! installed is Homebrew's to update. On Windows and Linux an installer has to
//! do it, so the app only says that there is one.

use crate::checks::http::plain_client;
use anyhow::{Context, Result, anyhow, bail};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

const LATEST: &str = "https://api.github.com/repos/russmckendrick/ssl-toolkit/releases/latest";
/// The page of the latest release
pub const RELEASES: &str = "https://github.com/russmckendrick/ssl-toolkit/releases/latest";
/// What updates a copy that Homebrew installed
pub const UPGRADE: &str = "brew upgrade --cask ssl-toolkit";

const IMAGE: &str = "ssl-toolkit-macos-universal.dmg";
const APP: &str = "ssl-toolkit.app";
const CASK: &str = "ssl-toolkit";
/// Where Homebrew lives: on Apple silicon, then on Intel
const BREW: [&str; 2] = ["/opt/homebrew", "/usr/local"];
/// Far more than the image needs
const MOST: u64 = 400 * 1024 * 1024;
/// How long to wait for an answer, or for the next part of a file
const QUIET: Duration = Duration::from_secs(30);
const WHOLE: Duration = Duration::from_secs(30 * 60);

/// A version as releases are tagged: three whole numbers. A tag with anything
/// after them is not one that is offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(u64, u64, u64);

impl Version {
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let parts: Option<Vec<u64>> = text
            .strip_prefix('v')
            .unwrap_or(text)
            .split('.')
            .map(|p| {
                p.bytes()
                    .all(|b| b.is_ascii_digit())
                    .then(|| p.parse().ok())?
            })
            .collect();
        match parts?[..] {
            [a, b, c] => Some(Self(a, b, c)),
            _ => None,
        }
    }

    /// The version of this build
    pub fn current() -> Self {
        Self::parse(env!("CARGO_PKG_VERSION")).unwrap_or(Self(0, 0, 0))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub version: Version,
    /// Its page on GitHub, with its notes
    pub page: String,
    /// The disk image and its checksum file, if the release has both
    image: Option<(String, String)>,
    /// The image's size in bytes, as GitHub has it
    pub size: u64,
}

#[cfg(any(test, feature = "samples"))]
impl Release {
    /// A made-up one, from a version that is not out yet
    pub fn sample() -> Self {
        Self {
            version: Version(9, 1, 0),
            page: RELEASES.into(),
            image: None,
            size: 50_000_000,
        }
    }
}

/// How this copy was installed, which says how it is updated
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Install {
    /// A Mac app put in place by hand. It replaces itself.
    Direct(PathBuf),
    /// A Mac app from the Homebrew cask
    Homebrew,
    /// Windows or Linux, where an installer does it
    Installer,
    /// Run from a build folder
    NotInstalled,
    /// Run by macOS from a temporary copy, as it does for an app opened from
    /// its disk image. It has to be moved to Applications first.
    Translocated,
}

impl Install {
    /// How the running program was installed
    pub fn find() -> Self {
        if cfg!(debug_assertions) {
            return Self::NotInstalled;
        }
        match std::env::current_exe() {
            Ok(_) if !cfg!(target_os = "macos") => Self::Installer,
            Ok(exe) => Self::of(&exe, &BREW.map(Path::new)),
            Err(_) => Self::NotInstalled,
        }
    }

    /// How the Mac program at `exe` was installed
    fn of(exe: &Path, brew: &[&Path]) -> Self {
        // It is at Name.app/Contents/MacOS/name.
        let bundle = exe
            .ancestors()
            .nth(3)
            .filter(|b| b.extension().is_some_and(|e| e == "app"));
        let Some(bundle) = bundle else {
            return Self::NotInstalled;
        };
        if exe
            .components()
            .any(|c| c.as_os_str() == "AppTranslocation")
        {
            return Self::Translocated;
        }
        let in_applications = bundle.parent().is_some_and(|p| p.ends_with("Applications"));
        let cask = |prefix: &&Path| {
            std::fs::read_dir(prefix.join("Caskroom").join(CASK)).is_ok_and(|entries| {
                entries
                    .flatten()
                    .any(|e| !e.file_name().to_string_lossy().starts_with('.'))
            })
        };
        if in_applications && brew.iter().any(cask) {
            Self::Homebrew
        } else {
            Self::Direct(bundle.to_path_buf())
        }
    }

    /// Whether a newer release is worth looking for
    pub fn can_check(&self) -> bool {
        !matches!(self, Self::NotInstalled | Self::Translocated)
    }
}

#[derive(Deserialize)]
struct Answer {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

/// Only ever read over HTTPS, except from this computer in tests
fn trusted(url: &str) -> bool {
    url.starts_with("https://") || (cfg!(test) && url.starts_with("http://127.0.0.1:"))
}

fn read(json: &str) -> Result<Release> {
    let answer: Answer = serde_json::from_str(json).context("GitHub's answer made no sense")?;
    if answer.draft || answer.prerelease {
        bail!("the latest release is not finished");
    }
    let version = Version::parse(&answer.tag_name)
        .ok_or_else(|| anyhow!("the latest release has no version"))?;
    // The page is opened in a browser, so it has to be the one expected.
    let page = Some(answer.html_url)
        .filter(|p| p.starts_with("https://github.com/"))
        .unwrap_or_else(|| RELEASES.into());
    let find = |name: &str| {
        answer
            .assets
            .iter()
            .find(|a| a.name == name && trusted(&a.browser_download_url))
    };
    let image = find(IMAGE);
    let sum = find(&format!("{IMAGE}.sha256"));
    Ok(Release {
        version,
        page,
        size: image.map_or(0, |a| a.size),
        image: image.zip(sum).map(|(i, s)| {
            (
                i.browser_download_url.clone(),
                s.browser_download_url.clone(),
            )
        }),
    })
}

/// Ask GitHub for the latest release. Gives it only if it is newer than this one.
pub async fn check() -> Result<Option<Release>> {
    let release = read(&text(LATEST).await?)?;
    Ok(Some(release).filter(|r| r.version > Version::current()))
}

async fn get(url: &str) -> Result<reqwest::Response> {
    let send = plain_client(WHOLE)?.get(url).send();
    let answer = tokio::time::timeout(QUIET, send)
        .await
        .map_err(|_| anyhow!("GitHub did not answer"))?
        .map_err(|_| anyhow!("GitHub could not be reached"))?;
    if !answer.status().is_success() {
        bail!("GitHub answered {}", answer.status());
    }
    Ok(answer)
}

/// The next part of a file. A server that goes quiet does not hold things up.
async fn next(answer: &mut reqwest::Response) -> Result<Option<impl AsRef<[u8]> + use<>>> {
    tokio::time::timeout(QUIET, answer.chunk())
        .await
        .map_err(|_| anyhow!("the download stopped"))?
        .context("the download was cut off")
}

async fn text(url: &str) -> Result<String> {
    let mut answer = get(url).await?;
    let mut all = Vec::new();
    while let Some(part) = next(&mut answer).await? {
        all.extend_from_slice(part.as_ref());
        if all.len() > 2 * 1024 * 1024 {
            bail!("GitHub's answer is far too long");
        }
    }
    String::from_utf8(all).context("GitHub's answer is not text")
}

/// The SHA-256 in a checksum file: a hash, then the name of the file it is for
fn sum_in(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        let hash = words.next()?;
        let named = words.next()?.trim_start_matches('*');
        let is_hash = hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit());
        (is_hash && named == name).then(|| hash.to_ascii_lowercase())
    })
}

/// Fetch the disk image into `folder` and check it against its checksum,
/// saying how many bytes have come. One that does not match is not kept.
pub async fn download(
    release: &Release,
    folder: &Path,
    progress: impl Fn(u64) + Send,
) -> Result<PathBuf> {
    let (image, sum) = release
        .image
        .as_ref()
        .ok_or_else(|| anyhow!("this release has no app for a Mac with a checksum"))?;
    let wanted =
        sum_in(&text(sum).await?, IMAGE).ok_or_else(|| anyhow!("its checksum made no sense"))?;
    std::fs::create_dir_all(folder)?;
    let path = folder.join(IMAGE);
    let result = async {
        let mut file = std::fs::File::create(&path)?;
        let mut answer = get(image).await?;
        let (mut hash, mut got) = (Sha256::new(), 0);
        while let Some(part) = next(&mut answer).await? {
            let part = part.as_ref();
            got += part.len() as u64;
            if got > MOST {
                bail!("the download is far too large");
            }
            hash.update(part);
            file.write_all(part)?;
            progress(got);
        }
        file.sync_all()?;
        let found: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
        if found != wanted {
            bail!("the download does not match its checksum, so it was not used");
        }
        Ok(())
    }
    .await;
    if let Err(e) = result {
        let _ = std::fs::remove_file(&path);
        return Err(e);
    }
    Ok(path)
}

/// Put the app in the disk image in place of the one at `bundle`. It has to be
/// the right version, signed by whoever signed the installed one, and an app
/// that macOS would open. If anything fails the installed one stays. Blocks.
pub fn install(image: &Path, bundle: &Path, version: Version) -> Result<()> {
    let mount = Mount::open(image)?;
    let new = mount.0.join(APP);
    if !new.is_dir() {
        bail!("the disk image has no app in it");
    }
    check_app(&new, bundle, version)?;
    swap(&new, bundle)
}

fn check_app(new: &Path, bundle: &Path, version: Version) -> Result<()> {
    let info = new.join("Contents/Info.plist");
    let ask = ["-extract", "CFBundleShortVersionString", "raw", "-o", "-"];
    let found = run("/usr/bin/plutil", &ask, &info)?;
    if Version::parse(&String::from_utf8_lossy(&found.stdout)) != Some(version) {
        bail!("the disk image has a different version in it");
    }
    let signed = run(
        "/usr/bin/codesign",
        &["--verify", "--deep", "--strict"],
        new,
    )?;
    if !signed.status.success() {
        bail!("the new app's signature is not valid");
    }
    let team = team_of(bundle).ok_or_else(|| {
        anyhow!("this copy is not signed, so an update cannot be checked against it")
    })?;
    if team_of(new).is_none_or(|t| t != team) {
        bail!("the new app is signed by someone else");
    }
    let allowed = run("/usr/sbin/spctl", &["--assess", "--type", "execute"], new)?;
    if !allowed.status.success() {
        bail!("macOS would not open the new app");
    }
    Ok(())
}

/// The team that signed an app, if it was signed by a developer
fn team_of(app: &Path) -> Option<String> {
    let said = run("/usr/bin/codesign", &["-dv", "--verbose=2"], app).ok()?;
    String::from_utf8_lossy(&said.stderr)
        .lines()
        .find_map(|l| l.strip_prefix("TeamIdentifier="))
        .map(str::trim)
        .filter(|t| !t.is_empty() && *t != "not set")
        .map(Into::into)
}

/// Copy the new app beside the old one, then swap them by renaming. If the new
/// one cannot be moved in, the old one is put back.
fn swap(new: &Path, bundle: &Path) -> Result<()> {
    let (Some(folder), Some(name)) = (bundle.parent(), bundle.file_name()) else {
        bail!("the app is not in a folder");
    };
    let name = name.to_string_lossy();
    let ready = folder.join(format!(".{name}.new"));
    let aside = folder.join(format!(".{name}.old"));
    let clear = |path: &Path| match std::fs::remove_dir_all(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    };
    let cannot = || format!("this account cannot change {}", folder.display());
    clear(&ready).with_context(cannot)?;
    clear(&aside).with_context(cannot)?;
    let copied = Command::new("/usr/bin/ditto").args([new, &ready]).output();
    if !copied
        .context("the new app could not be copied")?
        .status
        .success()
    {
        let _ = clear(&ready);
        bail!("{}", cannot());
    }
    if let Err(e) = std::fs::rename(bundle, &aside) {
        let _ = clear(&ready);
        return Err(e).with_context(cannot);
    }
    if let Err(e) = std::fs::rename(&ready, bundle) {
        let _ = std::fs::rename(&aside, bundle);
        let _ = clear(&ready);
        return Err(e).context("the new app could not be moved into place");
    }
    let _ = clear(&aside);
    Ok(())
}

fn run(program: &str, args: &[&str], path: &Path) -> Result<Output> {
    Command::new(program)
        .args(args)
        .arg(path)
        .output()
        .with_context(|| format!("{program} would not run"))
}

/// A disk image, closed again when this goes
struct Mount(PathBuf);

impl Mount {
    fn open(image: &Path) -> Result<Self> {
        let at = image.with_extension(format!("{}.mount", std::process::id()));
        let opened = Command::new("/usr/bin/hdiutil")
            .args([
                "attach",
                "-nobrowse",
                "-readonly",
                "-noautoopen",
                "-mountpoint",
            ])
            .args([&at, image])
            .output()
            .context("hdiutil would not run")?;
        if !opened.status.success() {
            bail!("the disk image could not be opened");
        }
        Ok(Self(at))
    }
}

impl Drop for Mount {
    fn drop(&mut self) {
        let _ = run("/usr/bin/hdiutil", &["detach", "-force", "-quiet"], &self.0);
        let _ = std::fs::remove_dir(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn answer(tag: &str, base: &str) -> String {
        format!(
            r#"{{"tag_name":"{tag}","html_url":"https://github.com/a/b","assets":[
            {{"name":"{IMAGE}","size":5,"browser_download_url":"{base}/image"}},
            {{"name":"{IMAGE}.sha256","browser_download_url":"{base}/sum"}}]}}"#
        )
    }

    #[test]
    fn versions_are_three_numbers_in_order() {
        let v = |t| Version::parse(t).unwrap();
        assert!(v("v1.10.0") > v("1.9.9"));
        assert_eq!(v("v1.2.3").to_string(), "1.2.3");
        for bad in ["", "v", "1.2", "1.2.3.4", "1.2.3-beta", "1..3", "-1.2.3"] {
            assert_eq!(Version::parse(bad), None, "{bad}");
        }
        assert!(Version::current() > v("0.0.1"));
    }

    #[test]
    fn a_release_is_read_and_only_files_over_https_are_used() {
        let r = read(&answer("v9.1.0", "https://github.com/x")).unwrap();
        assert_eq!((r.version, r.size), (Version(9, 1, 0), 5));
        assert!(r.image.is_some());
        let r = read(&answer("v9.1.0", "http://github.com/x")).unwrap();
        assert!(r.image.is_none());
        assert!(read(&answer("nightly", "https://github.com/x")).is_err());
        assert!(read("<html>").is_err());
        // 1.0.0 had no desktop app, which is not a mistake.
        let old = r#"{"tag_name":"v1.0.0","html_url":"javascript:x"}"#;
        assert_eq!(read(old).unwrap().page, RELEASES);
    }

    #[test]
    fn a_checksum_is_for_the_file_it_names() {
        let hash = "A".repeat(64);
        let text = format!("{}  other.dmg\n{hash}  {IMAGE}\n", "b".repeat(64));
        assert_eq!(sum_in(&text, IMAGE), Some("a".repeat(64)));
        assert_eq!(sum_in(&hash, IMAGE), None);
        assert_eq!(sum_in(&format!("abc  {IMAGE}"), IMAGE), None);
    }

    /// Serves an image and its checksum from this computer
    fn server(sum: String) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let mut stream = stream.unwrap();
                let mut asked = [0; 2048];
                let n = stream.read(&mut asked).unwrap();
                let body = if asked[..n].starts_with(b"GET /sum") {
                    format!("{sum}  {IMAGE}\n")
                } else {
                    "hello".into()
                };
                let head = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length:";
                write!(stream, "{head} {}\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        base
    }

    #[tokio::test]
    async fn a_download_is_kept_only_if_it_matches() {
        let dir = tempfile::tempdir().unwrap();
        let right = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        let release = read(&answer("v9.0.0", &server(right.into()))).unwrap();
        let path = download(&release, dir.path(), |_| ()).await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"hello");

        let release = read(&answer("v9.0.0", &server("0".repeat(64)))).unwrap();
        let e = download(&release, dir.path(), |_| ()).await.unwrap_err();
        assert!(e.to_string().contains("checksum"), "{e}");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_copy_homebrew_installed_is_left_to_it() {
        let dir = tempfile::tempdir().unwrap();
        let brew = dir.path().join("brew");
        let find = |exe: &str| Install::of(Path::new(exe), &[&brew]);
        let exe = "/Applications/ssl-toolkit.app/Contents/MacOS/ssl-toolkit";
        let direct = Install::Direct("/Applications/ssl-toolkit.app".into());
        assert_eq!(find(exe), direct);
        // What is left once a cask has been removed
        std::fs::create_dir_all(brew.join("Caskroom/ssl-toolkit/.metadata")).unwrap();
        assert_eq!(find(exe), direct);
        std::fs::create_dir_all(brew.join("Caskroom/ssl-toolkit/1.1.0")).unwrap();
        assert_eq!(find(exe), Install::Homebrew);
        assert_eq!(
            find("/code/target/release/ssl-toolkit"),
            Install::NotInstalled
        );
        let moved =
            "/private/var/T/AppTranslocation/1/d/ssl-toolkit.app/Contents/MacOS/ssl-toolkit";
        assert_eq!(find(moved), Install::Translocated);
        assert!(!find(moved).can_check());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_new_app_takes_the_old_ones_place() {
        let dir = tempfile::tempdir().unwrap();
        let (old, new) = (dir.path().join(APP), dir.path().join("image").join(APP));
        for (app, text) in [(&old, "old"), (&new, "new")] {
            std::fs::create_dir_all(app).unwrap();
            std::fs::write(app.join("file"), text).unwrap();
        }
        swap(&new, &old).unwrap();
        assert_eq!(std::fs::read_to_string(old.join("file")).unwrap(), "new");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
        // An app that is missing leaves the installed one as it was.
        assert!(swap(&dir.path().join("none.app"), &old).is_err());
        assert_eq!(std::fs::read_to_string(old.join("file")).unwrap(), "new");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
        // Neither has a signature, so neither is trusted.
        assert!(check_app(&new, &old, Version(1, 0, 0)).is_err());
    }
}
