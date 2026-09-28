//! Vault lifecycle: create, open, write (seal), unlock, read, change password, recover.
//!
//! Typestate: a [`LockedVault`] can write but not read. Reading requires an
//! [`UnlockedVault`], which only exists after the password (or recovery phrase) was verified,
//! and which the UI keeps solely inside a [`crate::session::Session`].

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::kdf::{self, KdfParams};
use crate::crypto::keys::{self, VAULT_ID_LEN};
use crate::crypto::recovery::RecoveryPhrase;
use crate::crypto::seal::{self, Opener};
use crate::crypto::secret::{Password, SecretKey32, SecretString};
use crate::crypto::wrap::{self, Wrapped};
use crate::crypto::{label, pad, password, push_lp, random};
use crate::day::{Day, DayStart, HIDDEN_DAY};
use crate::error::{Error, Result};
use crate::format::segment::{
    EXT_SUPERSEDES, FLAG_DATE_IN_HEADER, Kind, MAX_BODY_BYTES, MAX_FILE_LEN, MAX_TAG_CHARS,
    MAX_TAGS, Meta, SegmentBody, SegmentFile, SegmentHeader,
};
use crate::format::vault_header::VaultHeader;
use crate::format::{FORMAT_VERSION, PrivacyMode, WriteMode};
use crate::pins::{PinStatus, Pins};
use crate::store::{self, FsStore, VAULT_FILE};

pub type SegmentId = [u8; 16];

/// Wall-clock inputs, injectable for tests.
#[derive(Clone, Debug)]
pub struct Clock {
    pub unix: i64,
    pub tz_offset_secs: i32,
    pub day: Day,
    pub rfc3339: String,
}

impl Clock {
    pub fn now(day_start: DayStart) -> Self {
        let now = jiff::Zoned::now();
        Self {
            unix: now.timestamp().as_second(),
            tz_offset_secs: now.offset().seconds(),
            day: Day::from_local(
                now.year(),
                now.month(),
                now.day(),
                now.hour(),
                now.minute(),
                day_start,
            ),
            rfc3339: now.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct CreateOptions {
    pub privacy_mode: PrivacyMode,
    pub write_mode: WriteMode,
    pub kdf: KdfParams,
}

/// A new piece of writing to seal.
#[derive(Default)]
pub struct NewEntry {
    pub text: SecretString,
    pub mood: Option<u8>,
    pub tags: Vec<String>,
    /// `None` means "today" according to the clock.
    pub day: Option<Day>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verification {
    /// Written with the password (attested).
    Verified,
    /// Written without the password; the owner has not confirmed it yet.
    Unverified,
    /// Carries an attestation that does not verify: tampered or forged.
    BadAttestation,
}

pub struct DecryptedSegment {
    pub id: SegmentId,
    pub path: String,
    pub day: Day,
    pub created_at: i64,
    pub tz_offset_secs: i32,
    pub seq: u16,
    pub text: SecretString,
    pub mood: Option<u8>,
    pub tags: Vec<String>,
    pub verification: Verification,
    ext: BTreeMap<u16, Vec<u8>>,
}

impl DecryptedSegment {
    fn supersedes(&self) -> Option<SegmentId> {
        self.ext
            .get(&EXT_SUPERSEDES)
            .and_then(|v| v.as_slice().try_into().ok())
    }
}

/// One day's decrypted segments, oldest first. Text is zeroized on drop.
pub struct DayView {
    pub day: Day,
    pub segments: Vec<DecryptedSegment>,
    /// Files that could not be read, with the reason. Shown to the user, never auto-deleted.
    pub problems: Vec<(String, Error)>,
}

/// Cheap to clone (a path and the parsed header), so a worker thread can derive keys.
#[derive(Clone)]
pub struct LockedVault {
    store: FsStore,
    header: VaultHeader,
    pin: PinStatus,
}

const MAX_HEADER_FILE: u64 = 64 * 1024;

const README_TXT: &str = "\
This folder is an encrypted secretum diary.
Nothing in here can be read without the owner's password.
More information: https://github.com/alitalhq/secretum
";

impl LockedVault {
    /// Creates a new vault in `dir`. Returns the recovery phrase, which must be shown
    /// to the user exactly once and never stored.
    pub fn create(
        dir: &Path,
        pins: &mut Pins,
        pw: &Password,
        opts: CreateOptions,
        clock: &Clock,
    ) -> Result<(Self, RecoveryPhrase)> {
        password::check_policy(pw)?;
        opts.kdf.validate()?;
        let store = FsStore::new(dir);
        let _lock = store.lock_exclusive()?;
        if store.exists(VAULT_FILE) {
            return Err(Error::VaultExists(dir.to_path_buf()));
        }

        let vault_id = random::<VAULT_ID_LEN>()?;
        let (sk, public_key) = seal::generate_keypair();
        let placeholder = Wrapped {
            nonce: [0; wrap::NONCE_LEN],
            ct: Vec::new(),
        };
        let mut header = VaultHeader {
            version: FORMAT_VERSION,
            vault_id,
            created_at: clock.rfc3339.clone(),
            privacy_mode: opts.privacy_mode,
            write_mode: opts.write_mode,
            kdf: opts.kdf,
            salt: random::<32>()?,
            public_key,
            wrapped_sk: placeholder.clone(),
            recovery: placeholder,
            header_mac: [0; 32],
        };

        header.wrapped_sk = wrap_with_password(&header, pw, &sk)?;
        let (phrase, r) = RecoveryPhrase::generate()?;
        let rk = keys::hkdf32(r.expose(), &vault_id, label::RECOVERY_WRAP);
        header.recovery = wrap::wrap(&rk, &sk, &header.recovery_aad())?;
        header.header_mac = compute_header_mac(&header, &sk);

        store.write_atomic(
            "VERSION",
            format!("secretum-vault {FORMAT_VERSION}\n").as_bytes(),
        )?;
        store.write_atomic("README.txt", README_TXT.as_bytes())?;
        store.write_atomic(VAULT_FILE, header.to_json().as_bytes())?;
        pins.pin(&header, &clock.rfc3339)?;

        let vault = Self {
            store,
            pin: PinStatus::Match,
            header,
        };
        Ok((vault, phrase))
    }

    pub fn open(dir: &Path, pins: &Pins) -> Result<Self> {
        let store = FsStore::new(dir);
        if !store.exists(VAULT_FILE) {
            return Err(Error::VaultNotFound(dir.to_path_buf()));
        }
        let bytes = store.read(VAULT_FILE, MAX_HEADER_FILE)?;
        let text =
            String::from_utf8(bytes).map_err(|_| Error::malformed(VAULT_FILE, "not UTF-8"))?;
        let header = VaultHeader::from_json(&text)?;
        let pin = pins.status(&header);
        Ok(Self { store, header, pin })
    }

    pub fn dir(&self) -> &Path {
        self.store.root()
    }

    pub fn header(&self) -> &VaultHeader {
        &self.header
    }

    pub fn pin_status(&self) -> &PinStatus {
        &self.pin
    }

    pub fn fingerprint(&self) -> String {
        self.header.fingerprint_display()
    }

    /// Verifies the password and returns the unlocked keys. Takes ~0.5–1 s.
    pub fn unlock(&self, pw: &Password) -> Result<UnlockedVault> {
        let h = &self.header;
        let mk = kdf::derive_master_key(pw, &h.salt, h.kdf)?;
        let wk = keys::hkdf32(mk.expose(), &h.vault_id, label::WRAP);
        let sk = wrap::unwrap(&wk, &h.wrapped_sk, &h.wrap_aad(label::WRAP))?;
        self.finish_unlock(sk)
    }

    /// Unlocks with the 24-word recovery phrase instead of the password.
    pub fn unlock_with_recovery(&self, phrase: &str) -> Result<UnlockedVault> {
        let (_, r) = RecoveryPhrase::parse(phrase)?;
        let h = &self.header;
        let rk = keys::hkdf32(r.expose(), &h.vault_id, label::RECOVERY_WRAP);
        let sk = wrap::unwrap(&rk, &h.recovery, &h.recovery_aad())
            .map_err(|_| Error::BadRecoveryPhrase)?;
        self.finish_unlock(sk)
    }

    fn finish_unlock(&self, sk: SecretKey32) -> Result<UnlockedVault> {
        let h = &self.header;
        let pk = seal::public_from_secret(&sk)?;
        if !bool::from(pk.ct_eq(&h.public_key)) {
            return Err(Error::BadPasswordOrTampered);
        }
        let hk = keys::hkdf32(sk.expose(), &h.vault_id, label::HEADER_MAC);
        keys::hmac_sha256_verify(&hk, &h.mac_input(), &h.header_mac)?;
        Ok(UnlockedVault {
            vault_id: h.vault_id,
            ak: keys::hkdf32(sk.expose(), &h.vault_id, label::ATTEST),
            hk,
            sk,
        })
    }

    /// Seals a new segment to the vault's public key.
    ///
    /// Without `keys` (easy mode) this refuses to write if the public key does not match the pin.
    /// With `keys` (strict mode, or when the caller has an open session) the segment is attested.
    pub fn seal_entry(
        &self,
        entry: &NewEntry,
        clock: &Clock,
        keys: Option<&UnlockedVault>,
    ) -> Result<SegmentId> {
        self.write_segment(entry, clock, keys, None, None)
    }

    /// Replaces an existing segment with new content.
    pub fn edit_segment(
        &self,
        old: &DecryptedSegment,
        entry: &NewEntry,
        clock: &Clock,
        keys: Option<&UnlockedVault>,
    ) -> Result<SegmentId> {
        let id = self.write_segment(entry, clock, keys, Some(old.id), None)?;
        self.delete_segment(old)?;
        Ok(id)
    }

    pub fn delete_segment(&self, seg: &DecryptedSegment) -> Result<()> {
        let _lock = self.store.lock_exclusive()?;
        self.store.remove(&seg.path)
    }

    /// Days that have entries, with segment counts. Password-free in standard mode only.
    pub fn list_days(&self) -> Result<BTreeMap<Day, usize>> {
        if self.header.privacy_mode == PrivacyMode::Hidden {
            return Err(Error::NeedsUnlock);
        }
        let mut days = BTreeMap::new();
        for rel in self.store.list_segments()? {
            if let Some(day) = store::day_from_standard_path(&rel) {
                *days.entry(day).or_insert(0) += 1;
            }
        }
        Ok(days)
    }

    /// Password-free structural check of every segment file. Returns the number of
    /// files checked and the problems found. Never modifies anything.
    pub fn verify_structure(&self) -> Result<(usize, Vec<(String, Error)>)> {
        let files = self.store.list_segments()?;
        let problems = files
            .iter()
            .filter_map(|rel| self.read_file(rel).err().map(|e| (rel.clone(), e)))
            .collect();
        Ok((files.len(), problems))
    }

    /// Removes leftovers of interrupted writes.
    pub fn cleanup_temp_files(&self) -> Result<usize> {
        let _lock = self.store.lock_exclusive()?;
        self.store.cleanup_temp_files()
    }

    fn check_can_write(&self, keys: Option<&UnlockedVault>) -> Result<()> {
        if let Some(k) = keys {
            return k.check_vault(self);
        }
        if self.header.write_mode == WriteMode::Strict {
            return Err(Error::NeedsUnlock);
        }
        match &self.pin {
            PinStatus::Match => Ok(()),
            PinStatus::Unpinned => Err(Error::NeedsUnlock),
            PinStatus::Mismatch { expected, found } => Err(Error::PinMismatch {
                expected: expected.clone(),
                found: found.clone(),
            }),
        }
    }

    fn write_segment(
        &self,
        entry: &NewEntry,
        clock: &Clock,
        keys: Option<&UnlockedVault>,
        supersedes: Option<SegmentId>,
        reuse: Option<(&str, SegmentBody)>,
    ) -> Result<SegmentId> {
        self.check_can_write(keys)?;
        let h = &self.header;
        let _lock = self.store.lock_exclusive()?;

        let (path, mut body) = match reuse {
            // Re-sealing an existing segment in place (attestation): keep id, path and fields.
            Some((path, body)) => (path.to_owned(), body),
            None => {
                validate_entry(entry)?;
                let day = entry.day.unwrap_or(clock.day);
                let (file_id, path) = self.fresh_path(day)?;
                let seq = match h.privacy_mode {
                    PrivacyMode::Standard => self.count_day(day)?,
                    PrivacyMode::Hidden => 0,
                };
                let mut ext = BTreeMap::new();
                if let Some(old) = supersedes {
                    ext.insert(EXT_SUPERSEDES, old.to_vec());
                }
                let body = SegmentBody {
                    schema: 1,
                    segment_id: file_id,
                    day: day.0,
                    created_at: clock.unix,
                    tz_offset_secs: clock.tz_offset_secs,
                    seq,
                    body: entry.text.as_str().to_owned(),
                    mood: entry.mood,
                    tags: entry.tags.clone(),
                    attestation: None,
                    ext,
                };
                (path, body)
            }
        };
        body.attestation = keys.map(|k| k.attestation(&body));

        let header = SegmentHeader {
            kind: Kind::Segment,
            flags: match h.privacy_mode {
                PrivacyMode::Standard => FLAG_DATE_IN_HEADER,
                PrivacyMode::Hidden => 0,
            },
            vault_id: h.vault_id,
            recipient_fp: h.fingerprint(),
            file_id: body.segment_id,
            day: match h.privacy_mode {
                PrivacyMode::Standard => body.day,
                PrivacyMode::Hidden => HIDDEN_DAY,
            },
        };
        let meta = Meta {
            day: body.day,
            created_at: body.created_at,
            tz_offset_secs: body.tz_offset_secs,
            seq: body.seq,
            mood: body.mood,
            attested: body.attestation.is_some(),
        };
        let encoded = Zeroizing::new(
            postcard::to_allocvec(&body).map_err(|_| Error::EntryTooLarge(body.body.len()))?,
        );
        body.body.zeroize();
        let padded = pad::pad(&encoded);
        let header_bytes = header.to_bytes();
        let sealed = seal::seal(
            &h.public_key,
            &h.vault_id,
            &header_bytes,
            &meta.to_bytes(),
            &padded,
        )?;
        let file =
            SegmentFile::encode(&header_bytes, &sealed.enc, &sealed.meta_ct, &sealed.body_ct);
        if file.len() > MAX_FILE_LEN {
            return Err(Error::EntryTooLarge(encoded.len()));
        }
        self.store.write_atomic(&path, &file)?;
        Ok(header.file_id)
    }

    fn fresh_path(&self, day: Day) -> Result<(SegmentId, String)> {
        loop {
            let id = random::<16>()?;
            let path = match self.header.privacy_mode {
                PrivacyMode::Standard => store::standard_segment_path(day, &id),
                PrivacyMode::Hidden => store::hidden_segment_path(&id),
            };
            if !self.store.exists(&path) {
                return Ok((id, path));
            }
        }
    }

    fn count_day(&self, day: Day) -> Result<u16> {
        let n = self
            .store
            .list_segments()?
            .iter()
            .filter(|p| store::day_from_standard_path(p) == Some(day))
            .count();
        Ok(u16::try_from(n).unwrap_or(u16::MAX))
    }

    fn read_file(&self, rel: &str) -> Result<SegmentFile> {
        let bytes = self.store.read(rel, MAX_FILE_LEN as u64)?;
        let file = SegmentFile::parse(&bytes, rel)?;
        if file.header.vault_id != self.header.vault_id {
            return Err(Error::ForeignVault(rel.to_owned()));
        }
        if file.header.recipient_fp != self.header.fingerprint() {
            return Err(Error::ForeignRecipient(rel.to_owned()));
        }
        let expect_date = self.header.privacy_mode == PrivacyMode::Standard;
        if file.header.date_in_header() != expect_date {
            return Err(Error::malformed(
                rel,
                "privacy mode of file does not match the vault",
            ));
        }
        if expect_date && store::day_from_standard_path(rel) != Some(Day(file.header.day)) {
            return Err(Error::Tampered(rel.to_owned()));
        }
        Ok(file)
    }
}

fn validate_entry(entry: &NewEntry) -> Result<()> {
    if entry.text.len() > MAX_BODY_BYTES {
        return Err(Error::EntryTooLarge(entry.text.len()));
    }
    if entry.mood.is_some_and(|m| !(1..=5).contains(&m)) {
        return Err(Error::malformed("entry", "mood must be 1-5"));
    }
    if entry.tags.len() > MAX_TAGS || entry.tags.iter().any(|t| t.chars().count() > MAX_TAG_CHARS) {
        return Err(Error::malformed("entry", "too many or too long tags"));
    }
    Ok(())
}

fn wrap_with_password(header: &VaultHeader, pw: &Password, sk: &SecretKey32) -> Result<Wrapped> {
    let mk = kdf::derive_master_key(pw, &header.salt, header.kdf)?;
    let wk = keys::hkdf32(mk.expose(), &header.vault_id, label::WRAP);
    wrap::wrap(&wk, sk, &header.wrap_aad(label::WRAP))
}

fn compute_header_mac(header: &VaultHeader, sk: &SecretKey32) -> [u8; 32] {
    let hk = keys::hkdf32(sk.expose(), &header.vault_id, label::HEADER_MAC);
    keys::hmac_sha256(&hk, &header.mac_input())
}

/// Unlocked key material. Not `Clone`; zeroized on drop (all fields are `SecretKey32`).
pub struct UnlockedVault {
    vault_id: [u8; VAULT_ID_LEN],
    sk: SecretKey32,
    ak: SecretKey32,
    #[allow(dead_code)] // kept for header rewrites (password change) without re-deriving
    hk: SecretKey32,
}

impl std::fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UnlockedVault([REDACTED])")
    }
}

impl UnlockedVault {
    fn check_vault(&self, v: &LockedVault) -> Result<()> {
        if self.vault_id == v.header.vault_id {
            Ok(())
        } else {
            Err(Error::ForeignVault(v.dir().display().to_string()))
        }
    }

    /// Trust-on-first-use pin, or re-pin after a legitimate change on another device. Only
    /// possible with verified keys, i.e. after the header MAC has been checked.
    pub fn pin(&self, v: &mut LockedVault, pins: &mut Pins, clock: &Clock) -> Result<()> {
        self.check_vault(v)?;
        pins.pin(&v.header, &clock.rfc3339)?;
        v.pin = PinStatus::Match;
        Ok(())
    }

    fn attestation(&self, b: &SegmentBody) -> [u8; 32] {
        let mut input = Vec::with_capacity(256);
        input.extend_from_slice(label::ATTEST);
        input.extend_from_slice(&self.vault_id);
        input.extend_from_slice(&b.segment_id);
        input.extend_from_slice(&b.day.to_le_bytes());
        input.extend_from_slice(&b.seq.to_le_bytes());
        input.extend_from_slice(&b.created_at.to_le_bytes());
        input.extend_from_slice(&b.tz_offset_secs.to_le_bytes());
        input.extend_from_slice(&keys::sha256(b.body.as_bytes()));
        input.push(b.mood.unwrap_or(0));
        push_lp(&mut input, &(b.tags.len() as u32).to_le_bytes());
        for t in &b.tags {
            push_lp(&mut input, t.as_bytes());
        }
        for (k, v) in &b.ext {
            push_lp(&mut input, &k.to_le_bytes());
            push_lp(&mut input, v);
        }
        keys::hmac_sha256(&self.ak, &input)
    }

    /// Days with entries. In hidden mode this decrypts only the 80-byte meta parts.
    pub fn list_days(&self, v: &LockedVault) -> Result<BTreeMap<Day, usize>> {
        self.check_vault(v)?;
        if v.header.privacy_mode == PrivacyMode::Standard {
            return v.list_days();
        }
        let mut days = BTreeMap::new();
        for rel in v.store.list_segments()? {
            if let Ok(file) = v.read_file(&rel)
                && let Ok(mut opener) = Opener::new(&self.sk, &v.header.vault_id, &file.enc)
                && let Some(meta) = opener
                    .open_meta(&file.header_bytes, &file.meta_ct)
                    .and_then(|pt| Meta::parse(&pt))
            {
                *days.entry(Day(meta.day)).or_insert(0) += 1;
            }
        }
        Ok(days)
    }

    /// Decrypts all segments of one day.
    pub fn read_day(&self, v: &LockedVault, day: Day) -> Result<DayView> {
        self.check_vault(v)?;
        let candidates: Vec<String> = match v.header.privacy_mode {
            PrivacyMode::Standard => v
                .store
                .list_segments()?
                .into_iter()
                .filter(|p| store::day_from_standard_path(p) == Some(day))
                .collect(),
            PrivacyMode::Hidden => v.store.list_segments()?,
        };
        let mut view = DayView {
            day,
            segments: Vec::new(),
            problems: Vec::new(),
        };
        for rel in candidates {
            match self.decrypt(v, &rel, Some(day)) {
                Ok(Some(seg)) => view.segments.push(seg),
                Ok(None) => {}
                Err(e) => view.problems.push((rel, e)),
            }
        }
        let superseded: HashSet<SegmentId> = view
            .segments
            .iter()
            .filter_map(DecryptedSegment::supersedes)
            .collect();
        view.segments.retain(|s| !superseded.contains(&s.id));
        let mut seen = HashSet::new();
        view.segments.retain(|s| seen.insert(s.id));
        view.segments.sort_by_key(|s| (s.created_at, s.seq));
        Ok(view)
    }

    /// Returns `Ok(None)` when the segment belongs to another day (hidden mode scan).
    fn decrypt(
        &self,
        v: &LockedVault,
        rel: &str,
        want: Option<Day>,
    ) -> Result<Option<DecryptedSegment>> {
        let file = v.read_file(rel)?;
        let tampered = || Error::Tampered(rel.to_owned());
        let mut opener =
            Opener::new(&self.sk, &v.header.vault_id, &file.enc).map_err(|_| tampered())?;
        let meta = opener
            .open_meta(&file.header_bytes, &file.meta_ct)
            .and_then(|pt| Meta::parse(&pt))
            .ok_or_else(tampered)?;
        if file.header.date_in_header() && meta.day != file.header.day {
            return Err(tampered());
        }
        if want.is_some_and(|d| d.0 != meta.day) {
            return Ok(None);
        }
        let padded = opener
            .open_body(&file.header_bytes, &file.body_ct)
            .ok_or_else(tampered)?;
        let payload = pad::unpad(&padded).ok_or_else(tampered)?;
        let body: SegmentBody = postcard::from_bytes(payload).map_err(|_| tampered())?;
        let consistent = body.segment_id == file.header.file_id
            && body.day == meta.day
            && body.created_at == meta.created_at
            && body.seq == meta.seq
            && body.mood == meta.mood
            && body.attestation.is_some() == meta.attested;
        if !consistent {
            return Err(tampered());
        }
        let verification = match body.attestation {
            None => Verification::Unverified,
            Some(tag) if bool::from(tag.ct_eq(&self.attestation(&body))) => Verification::Verified,
            Some(_) => Verification::BadAttestation,
        };
        let SegmentBody {
            segment_id,
            day,
            created_at,
            tz_offset_secs,
            seq,
            body: text,
            mood,
            tags,
            ext,
            ..
        } = body;
        Ok(Some(DecryptedSegment {
            id: segment_id,
            path: rel.to_owned(),
            day: Day(day),
            created_at,
            tz_offset_secs,
            seq,
            text: Zeroizing::new(text),
            mood,
            tags,
            verification,
            ext,
        }))
    }

    /// Confirms an unverified segment: re-seals it in place with an attestation.
    pub fn attest(&self, v: &LockedVault, seg: &DecryptedSegment, clock: &Clock) -> Result<()> {
        self.check_vault(v)?;
        let body = SegmentBody {
            schema: 1,
            segment_id: seg.id,
            day: seg.day.0,
            created_at: seg.created_at,
            tz_offset_secs: seg.tz_offset_secs,
            seq: seg.seq,
            body: seg.text.as_str().to_owned(),
            mood: seg.mood,
            tags: seg.tags.clone(),
            attestation: None,
            ext: seg.ext.clone(),
        };
        v.write_segment(
            &NewEntry::default(),
            clock,
            Some(self),
            None,
            Some((&seg.path, body)),
        )?;
        Ok(())
    }

    /// Re-wraps the secret key under a new password. Entries are untouched.
    pub fn change_password(
        &self,
        v: &mut LockedVault,
        new_pw: &Password,
        kdf: KdfParams,
    ) -> Result<()> {
        self.check_vault(v)?;
        password::check_policy(new_pw)?;
        kdf.validate()?;
        let _lock = v.store.lock_exclusive()?;
        let mut header = v.header.clone();
        header.kdf = kdf;
        header.salt = random::<32>()?;
        header.wrapped_sk = wrap_with_password(&header, new_pw, &self.sk)?;
        header.header_mac = compute_header_mac(&header, &self.sk);
        v.store
            .write_atomic(VAULT_FILE, header.to_json().as_bytes())?;
        v.header = header;
        Ok(())
    }
}

/// Default vault and config locations are decided by the binary; this is only a helper for
/// callers that keep both under one root.
pub fn paths_under(root: &Path) -> (PathBuf, PathBuf) {
    (root.join("vault"), root.join("config"))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::crypto::kdf::TEST_PARAMS;
    use crate::session::{Session, UnlockPolicy};

    const PW: &str = "tidal-orbit-velvet-quarry-lantern-spruce";

    struct Fixture {
        _tmp: tempfile::TempDir,
        vault_dir: PathBuf,
        pins_path: PathBuf,
    }

    fn clock(day: Day) -> Clock {
        Clock {
            unix: 1_790_000_000 + i64::from(day.0),
            tz_offset_secs: 10_800,
            day,
            rfc3339: "2026-09-28T21:00:00+03:00".into(),
        }
    }

    fn day(s: &str) -> Day {
        s.parse().unwrap()
    }

    fn setup(
        privacy_mode: PrivacyMode,
        write_mode: WriteMode,
    ) -> (Fixture, LockedVault, RecoveryPhrase) {
        let tmp = tempfile::tempdir().unwrap();
        let (vault_dir, config) = paths_under(tmp.path());
        let pins_path = config.join("pins.toml");
        let mut pins = Pins::load(&pins_path).unwrap();
        let opts = CreateOptions {
            privacy_mode,
            write_mode,
            kdf: TEST_PARAMS,
        };
        let (v, phrase) = LockedVault::create(
            &vault_dir,
            &mut pins,
            &Password::new(PW),
            opts,
            &clock(day("2026-09-28")),
        )
        .unwrap();
        (
            Fixture {
                _tmp: tmp,
                vault_dir,
                pins_path,
            },
            v,
            phrase,
        )
    }

    fn entry(text: &str) -> NewEntry {
        NewEntry {
            text: Zeroizing::new(text.into()),
            mood: Some(4),
            tags: vec!["iş".into()],
            day: None,
        }
    }

    fn reopen(f: &Fixture) -> LockedVault {
        LockedVault::open(&f.vault_dir, &Pins::load(&f.pins_path).unwrap()).unwrap()
    }

    #[test]
    fn write_without_password_read_with_password() {
        for mode in [PrivacyMode::Standard, PrivacyMode::Hidden] {
            let (f, v, _) = setup(mode, WriteMode::Easy);
            let d = day("2026-09-28");
            v.seal_entry(&entry("sabah"), &clock(d), None).unwrap();
            v.seal_entry(
                &entry("akşam"),
                &Clock {
                    unix: clock(d).unix + 60,
                    ..clock(d)
                },
                None,
            )
            .unwrap();
            v.seal_entry(&entry("ertesi gün"), &clock(d.next()), None)
                .unwrap();

            let v = reopen(&f);
            assert!(matches!(
                v.unlock(&Password::new("wrong password")),
                Err(Error::BadPasswordOrTampered)
            ));
            let keys = v.unlock(&Password::new(PW)).unwrap();
            let view = keys.read_day(&v, d).unwrap();
            assert!(view.problems.is_empty());
            let texts: Vec<&str> = view.segments.iter().map(|s| s.text.as_str()).collect();
            assert_eq!(texts, ["sabah", "akşam"]);
            assert!(
                view.segments
                    .iter()
                    .all(|s| s.verification == Verification::Unverified)
            );
            assert_eq!(view.segments[0].tags, ["iş"]);

            let days = keys.list_days(&v).unwrap();
            assert_eq!(days.get(&d), Some(&2));
            assert_eq!(days.get(&d.next()), Some(&1));
            assert_eq!(v.list_days().is_ok(), mode == PrivacyMode::Standard);
        }
    }

    #[test]
    fn inv1_plaintext_never_hits_disk() {
        let canary = "KANARYA-7f3a91c2-ğüşıöç";
        let (f, v, _) = setup(PrivacyMode::Standard, WriteMode::Easy);
        v.seal_entry(&entry(canary), &clock(day("2026-09-28")), None)
            .unwrap();
        let utf16: Vec<u8> = canary.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut stack = vec![f.vault_dir.parent().unwrap().to_path_buf()];
        while let Some(dir) = stack.pop() {
            for e in fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                let bytes = fs::read(&p).unwrap();
                for needle in [canary.as_bytes(), &utf16[..], b"KANARYA"] {
                    assert!(
                        !bytes.windows(needle.len()).any(|w| w == needle),
                        "{p:?} leaks plaintext"
                    );
                }
            }
        }
    }

    #[test]
    fn strict_mode_requires_keys_and_attests() {
        let (_f, v, _) = setup(PrivacyMode::Standard, WriteMode::Strict);
        let d = day("2026-09-28");
        assert!(matches!(
            v.seal_entry(&entry("x"), &clock(d), None),
            Err(Error::NeedsUnlock)
        ));
        let keys = v.unlock(&Password::new(PW)).unwrap();
        v.seal_entry(&entry("x"), &clock(d), Some(&keys)).unwrap();
        let view = keys.read_day(&v, d).unwrap();
        assert_eq!(view.segments[0].verification, Verification::Verified);
    }

    #[test]
    fn attest_confirms_unverified_segment() {
        let (_f, v, _) = setup(PrivacyMode::Standard, WriteMode::Easy);
        let d = day("2026-09-28");
        v.seal_entry(&entry("x"), &clock(d), None).unwrap();
        let keys = v.unlock(&Password::new(PW)).unwrap();
        let view = keys.read_day(&v, d).unwrap();
        keys.attest(&v, &view.segments[0], &clock(d)).unwrap();
        let view = keys.read_day(&v, d).unwrap();
        assert_eq!(view.segments.len(), 1);
        assert_eq!(view.segments[0].verification, Verification::Verified);
        assert_eq!(view.segments[0].text.as_str(), "x");
    }

    #[test]
    fn edit_supersedes_old_segment() {
        let (_f, v, _) = setup(PrivacyMode::Standard, WriteMode::Easy);
        let d = day("2026-09-28");
        v.seal_entry(&entry("typo"), &clock(d), None).unwrap();
        let keys = v.unlock(&Password::new(PW)).unwrap();
        let view = keys.read_day(&v, d).unwrap();
        v.edit_segment(
            &view.segments[0],
            &NewEntry {
                day: Some(d),
                ..entry("fixed")
            },
            &clock(d),
            None,
        )
        .unwrap();
        let view = keys.read_day(&v, d).unwrap();
        let texts: Vec<&str> = view.segments.iter().map(|s| s.text.as_str()).collect();
        assert_eq!(texts, ["fixed"]);
    }

    #[test]
    fn inv5_segment_moved_to_other_day_is_detected() {
        let (f, v, _) = setup(PrivacyMode::Standard, WriteMode::Easy);
        let d = day("2026-09-28");
        v.seal_entry(&entry("x"), &clock(d), None).unwrap();
        let rel = v.store.list_segments().unwrap().remove(0);
        let moved = rel.replace("2026-09-28", "2026-09-27");
        fs::rename(f.vault_dir.join(&rel), f.vault_dir.join(&moved)).unwrap();
        let keys = v.unlock(&Password::new(PW)).unwrap();
        let view = keys.read_day(&v, day("2026-09-27")).unwrap();
        assert!(view.segments.is_empty());
        assert!(matches!(view.problems[0].1, Error::Tampered(_)));
    }

    #[test]
    fn every_byte_flip_is_detected() {
        let (f, v, _) = setup(PrivacyMode::Standard, WriteMode::Easy);
        let d = day("2026-09-28");
        v.seal_entry(&entry("flip me"), &clock(d), None).unwrap();
        let rel = v.store.list_segments().unwrap().remove(0);
        let path = f.vault_dir.join(&rel);
        let original = fs::read(&path).unwrap();
        let keys = v.unlock(&Password::new(PW)).unwrap();
        // Every header byte, the whole meta region, and a sample of the body.
        let positions = (0..300).chain((300..original.len()).step_by(97));
        for i in positions {
            let mut bytes = original.clone();
            bytes[i] ^= 0x01;
            fs::write(&path, &bytes).unwrap();
            let view = keys.read_day(&v, d).unwrap();
            assert!(view.segments.is_empty(), "flip at byte {i} went undetected");
        }
    }

    #[test]
    fn s4_swapped_public_key_blocks_passwordless_write() {
        let (f, v, _) = setup(PrivacyMode::Standard, WriteMode::Easy);
        // Attacker replaces the public key with their own (keeping the header well-formed).
        let (_, attacker_pk) = seal::generate_keypair();
        let mut h = v.header().clone();
        h.public_key = attacker_pk;
        fs::write(f.vault_dir.join(VAULT_FILE), h.to_json()).unwrap();

        let v = reopen(&f);
        assert!(matches!(v.pin_status(), PinStatus::Mismatch { .. }));
        assert!(matches!(
            v.seal_entry(&entry("x"), &clock(day("2026-09-28")), None),
            Err(Error::PinMismatch { .. })
        ));
        // The real password no longer unwraps: the public key is bound into the wrap AAD.
        assert!(v.unlock(&Password::new(PW)).is_err());
    }

    #[test]
    fn downgraded_kdf_params_fail_to_unlock() {
        let (f, v, _) = setup(PrivacyMode::Standard, WriteMode::Easy);
        let mut h = v.header().clone();
        h.kdf.t_cost += 1;
        fs::write(f.vault_dir.join(VAULT_FILE), h.to_json()).unwrap();
        assert!(matches!(
            reopen(&f).unlock(&Password::new(PW)),
            Err(Error::BadPasswordOrTampered)
        ));
    }

    #[test]
    fn tampered_mode_is_caught_by_pin_and_mac() {
        let (f, v, _) = setup(PrivacyMode::Standard, WriteMode::Strict);
        let mut h = v.header().clone();
        h.write_mode = WriteMode::Easy;
        fs::write(f.vault_dir.join(VAULT_FILE), h.to_json()).unwrap();
        let v = reopen(&f);
        assert!(matches!(
            v.seal_entry(&entry("x"), &clock(day("2026-09-28")), None),
            Err(Error::PinMismatch { .. })
        ));
        assert!(matches!(
            v.unlock(&Password::new(PW)),
            Err(Error::HeaderMacMismatch)
        ));
    }

    #[test]
    fn new_device_needs_password_once_then_pins() {
        let (f, _, _) = setup(PrivacyMode::Standard, WriteMode::Easy);
        let other_pins = f.pins_path.with_file_name("other-device-pins.toml");
        let mut pins = Pins::load(&other_pins).unwrap();
        let mut v = LockedVault::open(&f.vault_dir, &pins).unwrap();
        assert_eq!(v.pin_status(), &PinStatus::Unpinned);
        assert!(matches!(
            v.seal_entry(&entry("x"), &clock(day("2026-09-28")), None),
            Err(Error::NeedsUnlock)
        ));
        let keys = v.unlock(&Password::new(PW)).unwrap();
        keys.pin(&mut v, &mut pins, &clock(day("2026-09-28")))
            .unwrap();
        v.seal_entry(&entry("x"), &clock(day("2026-09-28")), None)
            .unwrap();
    }

    #[test]
    fn change_password_and_recover() {
        let (f, mut v, phrase) = setup(PrivacyMode::Standard, WriteMode::Easy);
        let d = day("2026-09-28");
        v.seal_entry(&entry("still here"), &clock(d), None).unwrap();

        let new_pw = "copper-meadow-glacier-thimble-orchid-nomad";
        let keys = v.unlock(&Password::new(PW)).unwrap();
        keys.change_password(&mut v, &Password::new(new_pw), TEST_PARAMS)
            .unwrap();
        drop(keys);

        let v = reopen(&f);
        assert!(v.unlock(&Password::new(PW)).is_err());
        let keys = v.unlock(&Password::new(new_pw)).unwrap();
        assert_eq!(
            keys.read_day(&v, d).unwrap().segments[0].text.as_str(),
            "still here"
        );

        // The recovery phrase survives the password change.
        let words = phrase.words().join(" ");
        let keys = v.unlock_with_recovery(&words).unwrap();
        assert_eq!(keys.read_day(&v, d).unwrap().segments.len(), 1);
        assert!(v.unlock_with_recovery("abandon abandon abandon").is_err());
    }

    #[test]
    fn weak_password_rejected_at_create() {
        let tmp = tempfile::tempdir().unwrap();
        let mut pins = Pins::load(tmp.path().join("pins.toml")).unwrap();
        let opts = CreateOptions {
            privacy_mode: PrivacyMode::Standard,
            write_mode: WriteMode::Easy,
            kdf: TEST_PARAMS,
        };
        let r = LockedVault::create(
            &tmp.path().join("v"),
            &mut pins,
            &Password::new("password123"),
            opts,
            &clock(Day(0)),
        );
        assert!(matches!(r, Err(Error::WeakPassword(_))));
    }

    #[test]
    fn session_expires_and_locks() {
        let (_f, v, _) = setup(PrivacyMode::Standard, WriteMode::Easy);
        let t0 = Instant::now();
        let mut s = Session::locked(UnlockPolicy::Session {
            ttl: Duration::from_secs(300),
            idle: Duration::from_secs(120),
        });
        assert!(!s.is_open(t0));
        s.open(v.unlock(&Password::new(PW)).unwrap(), t0);
        assert!(s.is_open(t0 + Duration::from_secs(100)));
        s.touch(t0 + Duration::from_secs(100));
        assert!(s.is_open(t0 + Duration::from_secs(200)));
        // Idle limit: 120 s after the last touch.
        assert!(!s.is_open(t0 + Duration::from_secs(221)));

        s.open(v.unlock(&Password::new(PW)).unwrap(), t0);
        for secs in (0..300).step_by(60) {
            s.touch(t0 + Duration::from_secs(secs));
        }
        // Absolute limit is not extended by activity.
        assert!(!s.is_open(t0 + Duration::from_secs(301)));

        let mut strict = Session::locked(UnlockPolicy::PerEntry);
        strict.open(v.unlock(&Password::new(PW)).unwrap(), t0);
        assert!(strict.take_keys(t0).is_some());
        assert!(strict.take_keys(t0).is_none());
    }
}
