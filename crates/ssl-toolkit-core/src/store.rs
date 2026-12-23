//! What the tool remembers between runs: past results and the watchlist

use crate::assess::Issue;
use crate::models::{Grade, TlsProtocol};
use crate::runner::{Scan, Target};
use crate::utils::files;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use std::path::PathBuf;

/// The parts of a result worth comparing later
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub at: DateTime<Utc>,
    /// Host, with the port when it is not 443
    pub target: String,
    pub grade: Grade,
    pub score: u32,
    pub ip: Option<std::net::IpAddr>,
    pub error: Option<String>,
    pub versions: Vec<TlsProtocol>,
    pub suites: Vec<u16>,
    pub post_quantum: bool,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    /// Easier to recognise than names such as "WE1". Older results lack it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_org: Option<String>,
    pub key: Option<String>,
    pub thumbprint: Option<String>,
    pub expires: Option<DateTime<Utc>>,
    pub hsts: bool,
    pub problems: Vec<Issue>,
}

impl From<&Scan> for Snapshot {
    fn from(s: &Scan) -> Self {
        let cert = s.certificate();
        let problems = s.assessment.iter().flat_map(|a| &a.problems);
        Self {
            at: s.started,
            target: s.target.label(),
            grade: s.grade(),
            score: s.score(),
            ip: s.ip,
            error: s.stopped.as_ref().map(|x| x.1.clone()),
            versions: s.facts.iter().flat_map(|f| f.versions.clone()).collect(),
            suites: s
                .tls
                .iter()
                .flat_map(|t| t.cipher_suites.iter().map(|c| c.id))
                .collect(),
            post_quantum: s.tls.as_ref().is_some_and(|t| t.post_quantum()),
            subject: cert.map(|c| c.subject_cn()),
            issuer: cert.map(|c| c.issuer_cn()),
            issuer_org: cert.map(|c| c.issuer_org()),
            key: cert.map(|c| c.key_label()),
            thumbprint: cert.map(|c| c.thumbprint.clone()),
            expires: cert.map(|c| c.not_after),
            hsts: s.http.as_ref().is_some_and(|h| h.hsts.is_some()),
            problems: problems.map(|p| p.issue).collect(),
        }
    }
}

impl Snapshot {
    pub fn days_left(&self) -> Option<i64> {
        self.expires.map(|e| (e - Utc::now()).num_days())
    }
}

/// A time when a server's score changed
#[derive(Debug, Clone, PartialEq)]
pub struct Step {
    pub at: DateTime<Utc>,
    pub grade: Grade,
    pub score: u32,
    /// What had been fixed since the step before
    pub fixed: Vec<Issue>,
}

/// How a server's score has changed, oldest first, in no more than `most`
/// steps. `past` is newest first, as [`Store::history`] gives it. The first and
/// last steps are always kept, and what the others fixed is not lost.
pub fn journey(past: &[Snapshot], now: &Snapshot, most: usize) -> Vec<Step> {
    let mut steps: Vec<Step> = Vec::new();
    let mut last: Option<&Snapshot> = None;
    let done = past.iter().rev().chain([now]);
    for s in done.filter(|s| s.error.is_none()) {
        if last.is_none_or(|l| l.score != s.score) {
            let gone = last.iter().flat_map(|l| &l.problems);
            steps.push(Step {
                at: s.at,
                grade: s.grade,
                score: s.score,
                fixed: gone.filter(|i| !s.problems.contains(i)).copied().collect(),
            });
        }
        last = Some(s);
    }
    while steps.len() > most.max(2) {
        let mut skipped = steps.remove(1).fixed;
        skipped.append(&mut steps[1].fixed);
        // Something fixed, broken and fixed again is said once.
        skipped.sort();
        skipped.dedup();
        steps[1].fixed = skipped;
    }
    steps
}

/// One line of a comparison between two results
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Row {
    pub label: String,
    pub left: String,
    pub right: String,
    pub same: bool,
}

/// Compare two results: the same host at two times, or two hosts
pub fn compare(a: &Snapshot, b: &Snapshot) -> Vec<Row> {
    let text = |o: &Option<String>| o.clone().unwrap_or_else(|| "-".into());
    let versions = |s: &Snapshot| {
        let v: Vec<String> = s.versions.iter().map(|v| v.to_string()).collect();
        if v.is_empty() {
            "-".into()
        } else {
            v.join(", ")
        }
    };
    let suites = |s: &Snapshot| {
        use crate::tls::suites::{Strength, describe};
        let count = |k| {
            s.suites
                .iter()
                .filter(|id| describe(**id).strength == k)
                .count()
        };
        format!(
            "{} strong, {} weak, {} insecure",
            count(Strength::Strong),
            count(Strength::Weak),
            count(Strength::Insecure)
        )
    };
    let yes = |b: bool| if b { "Yes" } else { "No" }.to_string();
    let mut rows = Vec::new();
    let mut add = |label: &str, f: &dyn Fn(&Snapshot) -> String| {
        let (left, right) = (f(a), f(b));
        rows.push(Row {
            label: label.into(),
            same: left == right,
            left,
            right,
        });
    };
    if a.error.is_some() || b.error.is_some() {
        add("Stopped by", &|s| text(&s.error));
    }
    add("Grade", &|s| format!("{} ({})", s.grade, s.score));
    add("Address", &|s| s.ip.map_or("-".into(), |i| i.to_string()));
    add("Versions", &versions);
    add("Ciphers", &suites);
    add("Post-quantum", &|s| yes(s.post_quantum));
    add("Certificate", &|s| text(&s.subject));
    add("Issuer", &|s| text(&s.issuer));
    add("Key", &|s| text(&s.key));
    add("Expires", &|s| {
        s.expires.map_or("-".into(), crate::sections::date)
    });
    add("Fingerprint", &|s| {
        s.thumbprint
            .as_ref()
            .map_or("-".into(), |t| t.chars().take(23).collect())
    });
    add("HSTS", &|s| yes(s.hsts));
    rows
}

/// The folder that holds everything. Null when nothing should be kept.
#[derive(Debug, Clone)]
pub struct Store {
    home: Option<PathBuf>,
}

impl Store {
    /// `SSL_TOOLKIT_HOME` moves it away from the usual place for user data
    pub fn open() -> Self {
        let home = std::env::var_os("SSL_TOOLKIT_HOME")
            .map(PathBuf::from)
            .or_else(|| Some(dirs::data_dir()?.join("ssl-toolkit")));
        Self { home }
    }

    pub fn at(home: PathBuf) -> Self {
        Self { home: Some(home) }
    }

    pub fn folder(&self) -> Option<&std::path::Path> {
        self.home.as_deref()
    }

    fn path(&self, name: &str) -> io::Result<PathBuf> {
        let home = self
            .home
            .as_ref()
            .ok_or_else(|| io::Error::other("no home directory"))?;
        std::fs::create_dir_all(home)?;
        Ok(home.join(name))
    }

    /// Add a result to the history
    pub fn record(&self, snapshot: &Snapshot) -> io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut line = serde_json::to_vec(snapshot)?;
        line.push(b'\n');
        // One write, so two runs at once cannot mix their lines.
        options.open(self.path(HISTORY)?)?.write_all(&line)
    }

    /// A file's lines. A missing file has none, but one that cannot be read is
    /// an error, or the next save would wipe it.
    fn lines(&self, name: &str) -> io::Result<Vec<Vec<u8>>> {
        let bytes = match std::fs::read(self.path(name)?) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            other => other?,
        };
        let lines = bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty());
        Ok(lines.map(<[u8]>::to_vec).collect())
    }

    fn save_lines(&self, name: &str, lines: &[Vec<u8>]) -> io::Result<()> {
        let mut bytes = lines.join(&b'\n');
        if !bytes.is_empty() {
            bytes.push(b'\n');
        }
        files::save(&self.path(name)?, &bytes, true, true)
    }

    /// Past results, newest first, for one target or all of them.
    /// Lines that cannot be read are skipped rather than losing the rest.
    pub fn history(&self, target: Option<&str>) -> Vec<Snapshot> {
        let lines = self.lines(HISTORY).unwrap_or_default();
        lines
            .iter()
            .rev()
            .filter_map(|l| serde_json::from_slice::<Snapshot>(l).ok())
            .filter(|s| target.is_none_or(|t| s.target == t))
            .collect()
    }

    /// Forget past results, for one target or all of them. Returns how many.
    /// Lines from a newer version stay unless everything goes.
    pub fn forget(&self, target: Option<&str>) -> io::Result<usize> {
        let mut lines = self.lines(HISTORY)?;
        let before = lines.len();
        lines.retain(|l| {
            let snap = serde_json::from_slice::<Snapshot>(l);
            target.is_some_and(|t| snap.map_or(true, |s| s.target != t))
        });
        self.save_lines(HISTORY, &lines)?;
        Ok(before - lines.len())
    }

    pub fn watchlist(&self) -> Vec<Target> {
        let lines = self.lines(WATCHLIST).unwrap_or_default();
        read_targets(&String::from_utf8_lossy(&lines.join(&b'\n'))).0
    }

    /// Returns false if it was already there
    pub fn watch(&self, target: &Target) -> io::Result<bool> {
        let mut lines = self.lines(WATCHLIST)?;
        if lines.iter().any(|l| names(l, target)) {
            return Ok(false);
        }
        if lines.is_empty() {
            lines.push(b"# Hosts for ssl-toolkit-cli watch, one on each line".to_vec());
        }
        lines.push(target.label().into_bytes());
        self.save_lines(WATCHLIST, &lines)?;
        Ok(true)
    }

    /// Returns false if it was not there
    pub fn unwatch(&self, target: &Target) -> io::Result<bool> {
        let mut lines = self.lines(WATCHLIST)?;
        let before = lines.len();
        lines.retain(|l| !names(l, target));
        if lines.len() == before {
            return Ok(false);
        }
        self.save_lines(WATCHLIST, &lines)?;
        Ok(true)
    }
}

const HISTORY: &str = "history.jsonl";
const WATCHLIST: &str = "watchlist.txt";

/// Whether a line of the watchlist is about this target
fn names(line: &[u8], target: &Target) -> bool {
    let found = read_targets(&String::from_utf8_lossy(line)).0;
    found.iter().any(|t| t.label() == target.label())
}

/// Read a list of hosts, one on each line. `#` starts a comment.
/// Also returns the lines that made no sense.
pub fn read_targets(text: &str) -> (Vec<Target>, Vec<String>) {
    let (mut good, mut bad) = (Vec::new(), Vec::new());
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        match Target::parse(line) {
            Ok(t) if !good.contains(&t) => good.push(t),
            Ok(_) => {}
            Err(_) => bad.push(line.to_string()),
        }
    }
    (good, bad)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::samples::snapshot;

    #[test]
    fn a_journey_has_a_step_for_each_change() {
        use Issue::*;
        let s = |score, problems: &[Issue]| Snapshot {
            problems: problems.to_vec(),
            ..snapshot("a.example", score)
        };
        let failed = Snapshot {
            error: Some("no answer".into()),
            ..s(0, &[])
        };
        // Newest first
        let past = [
            s(94, &[WeakSuites]),
            failed,
            s(90, &[NoHsts, WeakSuites]),
            s(68, &[OldVersions, NoHsts, WeakSuites]),
            s(68, &[OldVersions, NoHsts, WeakSuites]),
        ];
        let now = s(100, &[]);
        let all = journey(&past, &now, 9);
        let scores: Vec<u32> = all.iter().map(|s| s.score).collect();
        assert_eq!(scores, [68, 90, 94, 100]);
        assert!(all[0].fixed.is_empty());
        assert_eq!(all[1].fixed, [OldVersions]);
        assert_eq!(all[3].fixed, [WeakSuites]);

        let short = journey(&past, &now, 2);
        assert_eq!((short[0].score, short[1].score), (68, 100));
        assert_eq!(short[1].fixed, [OldVersions, WeakSuites, NoHsts]);
        assert_eq!(journey(&[], &now, 4).len(), 1);
    }

    #[test]
    fn rewriting_keeps_what_it_does_not_understand() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().to_path_buf());
        let list = dir.path().join(WATCHLIST);
        std::fs::write(&list, b"# caf\xE9\na.example\nb.example # mine\n").unwrap();
        assert!(store.watch(&Target::parse("c.example").unwrap()).unwrap());
        assert!(store.unwatch(&Target::parse("a.example").unwrap()).unwrap());
        let after = std::fs::read(&list).unwrap();
        assert_eq!(after, b"# caf\xE9\nb.example # mine\nc.example\n");

        store.record(&snapshot("a.example", 90)).unwrap();
        store.record(&snapshot("b.example", 90)).unwrap();
        let path = dir.path().join(HISTORY);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend(b"{\"target\":\"caf\xC3\n");
        std::fs::write(&path, bytes).unwrap();
        assert_eq!(store.forget(Some("a.example")).unwrap(), 1);
        assert_eq!(store.history(None).len(), 1);
        assert!(std::fs::read(&path).unwrap().ends_with(b"caf\xC3\n"));
    }

    #[test]
    fn history_survives_damage_and_forgets_on_request() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().to_path_buf());
        assert!(store.history(None).is_empty());
        store.record(&snapshot("a.example", 80)).unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(dir.path().join("history.jsonl"))
            .and_then(|mut f| f.write_all(b"half a li\n"))
            .unwrap();
        store.record(&snapshot("a.example", 95)).unwrap();
        store.record(&snapshot("b.example", 70)).unwrap();
        let a = store.history(Some("a.example"));
        assert_eq!(a.iter().map(|s| s.score).collect::<Vec<_>>(), [95, 80]);
        assert_eq!(store.forget(Some("a.example")).unwrap(), 2);
        assert_eq!(store.history(None).len(), 1);
    }

    #[test]
    fn comparison_marks_what_changed() {
        let (a, mut b) = (snapshot("a.example", 80), snapshot("a.example", 95));
        b.expires = a.expires;
        let rows = compare(&a, &b);
        let changed: Vec<&str> = rows
            .iter()
            .filter(|r| !r.same)
            .map(|r| r.label.as_str())
            .collect();
        assert_eq!(changed, ["Grade"]);
    }

    #[test]
    fn watchlist_adds_once_and_removes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("new").to_path_buf());
        let t = Target::parse("example.com:8443").unwrap();
        assert!(store.watch(&t).unwrap());
        assert!(!store.watch(&t).unwrap());
        assert_eq!(store.watchlist(), std::slice::from_ref(&t));
        assert!(store.unwatch(&t).unwrap());
        assert!(!store.unwatch(&t).unwrap());
    }

    #[test]
    fn host_lists_allow_comments_and_report_mistakes() {
        let (good, bad) =
            read_targets("# mine\na.example\nb.example:993 # mail\na.example\ntwo words\n");
        assert_eq!(good.len(), 2);
        assert_eq!(bad, ["two words"]);
    }
}
