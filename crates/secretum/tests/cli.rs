//! End-to-end tests of the CLI. They rely on insecure test mode, which only exists in
//! debug builds: tiny KDF parameters and passwords taken from environment variables.

#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use predicates::prelude::*;

const PW: &str = "tidal-orbit-velvet-quarry-lantern-spruce";
const NEW_PW: &str = "copper-meadow-glacier-thimble-orchid-nomad";

struct Env {
    tmp: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        Self {
            tmp: tempfile::tempdir().unwrap(),
        }
    }

    fn vault(&self) -> PathBuf {
        self.tmp.path().join("vault")
    }

    fn cmd(&self, pw: Option<&str>) -> Command {
        let mut c = Command::cargo_bin("secretum").unwrap();
        c.env_clear()
            .env("SECRETUM_INSECURE_TEST_MODE", "1")
            .env("SECRETUM_VAULT", self.vault())
            .env("SECRETUM_CONFIG", self.tmp.path().join("config"));
        if let Some(pw) = pw {
            c.env("SECRETUM_TEST_PASSWORD", pw);
        }
        c
    }

    fn init(&self, args: &[&str]) -> String {
        let out = self
            .cmd(Some(PW))
            .arg("init")
            .args(args)
            .assert()
            .success()
            .get_output()
            .stderr
            .clone();
        String::from_utf8(out).unwrap()
    }

    fn write(&self, text: &str) {
        self.cmd(None)
            .arg("write")
            .write_stdin(text)
            .assert()
            .success();
    }
}

fn recovery_words(init_stderr: &str) -> String {
    let mut words = vec![String::new(); 24];
    for line in init_stderr.lines().filter(|l| l.contains(". ")) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        for pair in parts.chunks(2) {
            if let [n, w] = pair
                && let Some(i) = n.strip_suffix('.').and_then(|n| n.parse::<usize>().ok())
                && (1..=24).contains(&i)
            {
                words[i - 1] = (*w).to_owned();
            }
        }
    }
    assert!(
        words.iter().all(|w| !w.is_empty()),
        "could not parse recovery words"
    );
    words.join(" ")
}

fn contains_bytes(dir: &Path, needle: &[u8]) -> bool {
    walk(dir).iter().any(|p| {
        std::fs::read(p)
            .unwrap()
            .windows(needle.len())
            .any(|w| w == needle)
    })
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walk(&p))
        } else {
            out.push(p)
        }
    }
    out
}

#[test]
fn write_then_read_with_password() {
    let env = Env::new();
    env.init(&[]);
    env.write("Bugün sunumu bitirdim. KANARYA");
    env.cmd(None)
        .args(["list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("1 entry"));
    env.cmd(Some(PW))
        .args(["read", "today", "--yes"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Bugün sunumu bitirdim."));
    assert!(
        !contains_bytes(env.tmp.path(), b"KANARYA"),
        "plaintext leaked to disk"
    );
}

/// `write` without a password leaves an unverified entry; `read` must then say
/// how to actually sign it, rather than pointing at a feature that does not exist.
#[test]
fn read_explains_how_to_sign_unverified_entries() {
    let env = Env::new();
    env.init(&[]);
    env.write("Unverified line.");

    env.cmd(Some(PW))
        .args(["read", "today", "--yes"])
        .assert()
        .success()
        .stderr(predicate::str::contains("press o"))
        .stderr(predicate::str::contains("deleted with x"))
        .stderr(predicate::str::contains("coming soon").not());
}

#[test]
fn wrong_password_exits_20() {
    let env = Env::new();
    env.init(&[]);
    env.write("secret");
    env.cmd(Some("definitely wrong"))
        .args(["read", "--yes"])
        .assert()
        .code(20);
}

#[test]
fn refuses_plaintext_to_pipe_without_yes() {
    let env = Env::new();
    env.init(&[]);
    env.write("secret");
    env.cmd(Some(PW)).args(["read"]).assert().code(2);
}

#[test]
fn strict_mode_write_needs_password() {
    let env = Env::new();
    env.init(&["--strict"]);
    env.cmd(Some("wrong"))
        .arg("write")
        .write_stdin("x")
        .assert()
        .code(20);
    env.cmd(Some(PW))
        .arg("write")
        .write_stdin("signed")
        .assert()
        .success();
    env.cmd(Some(PW))
        .args(["read", "--yes"])
        .assert()
        .success()
        .stdout(predicate::str::contains("✓ verified"));
}

#[test]
fn hidden_mode_hides_dates() {
    let env = Env::new();
    env.init(&["--hidden"]);
    env.write("x");
    let segments: Vec<PathBuf> = walk(&env.vault())
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "sdx"))
        .collect();
    assert_eq!(segments.len(), 1);
    assert!(
        segments[0]
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .ends_with("segments/x")
    );
    env.cmd(Some(PW))
        .arg("list")
        .assert()
        .success()
        .stdout(predicate::str::contains("1 entry"));
}

#[test]
fn passwd_and_recover() {
    let env = Env::new();
    let words = recovery_words(&env.init(&[]));
    env.write("survives");

    env.cmd(Some(PW))
        .env("SECRETUM_TEST_NEW_PASSWORD", NEW_PW)
        .arg("passwd")
        .assert()
        .success();
    env.cmd(Some(PW)).args(["read", "--yes"]).assert().code(20);
    env.cmd(Some(NEW_PW))
        .args(["read", "--yes"])
        .assert()
        .success();

    let final_pw = "harbor-ember-lilac-voyage-tundra-pebble";
    env.cmd(None)
        .env("SECRETUM_TEST_RECOVERY", &words)
        .env("SECRETUM_TEST_NEW_PASSWORD", final_pw)
        .arg("recover")
        .assert()
        .success();
    env.cmd(Some(final_pw))
        .args(["read", "--yes"])
        .assert()
        .success()
        .stdout(predicate::str::contains("survives"));
    env.cmd(None)
        .env(
            "SECRETUM_TEST_RECOVERY",
            "abandon ability able about above absent",
        )
        .env("SECRETUM_TEST_NEW_PASSWORD", final_pw)
        .arg("recover")
        .assert()
        .code(20);
}

#[test]
fn tampered_segment_is_reported() {
    let env = Env::new();
    env.init(&[]);
    env.write("x");
    let seg = walk(&env.vault())
        .into_iter()
        .find(|p| p.extension().is_some_and(|e| e == "sdx"))
        .unwrap();
    let mut bytes = std::fs::read(&seg).unwrap();
    bytes[400] ^= 1;
    std::fs::write(&seg, bytes).unwrap();
    env.cmd(Some(PW))
        .args(["read", "--yes"])
        .assert()
        .code(22)
        .stdout(predicate::str::contains("tampered"));
}

#[test]
fn swapped_public_key_blocks_write() {
    let env = Env::new();
    env.init(&[]);
    let path = env.vault().join("vault.json");
    let json = std::fs::read_to_string(&path).unwrap();
    // Replace the public key. The header then fails to parse (its displayed fingerprint no
    // longer matches) or, if an attacker also fixes that, the pin blocks the write
    // (covered in secretum-core). Either way no segment may be written.
    let pk_line = json
        .lines()
        .find(|l| l.contains("\"public_key\""))
        .unwrap()
        .to_owned();
    let tampered = json.replace(
        &pk_line,
        "      \"public_key\": \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\",",
    );
    std::fs::write(&path, tampered).unwrap();
    env.cmd(None)
        .arg("write")
        .write_stdin("must not be written")
        .assert()
        .failure();
    assert!(
        !walk(&env.vault())
            .iter()
            .any(|p| p.extension().is_some_and(|e| e == "sdx"))
    );
}

#[test]
fn second_init_refused() {
    let env = Env::new();
    env.init(&[]);
    env.cmd(Some(PW))
        .arg("init")
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));
}
