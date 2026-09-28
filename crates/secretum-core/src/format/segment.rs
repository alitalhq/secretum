//! `.sdx` segment files, byte layout v1. All integers are little-endian.
//!
//! ```text
//! 0   4  magic "SCRT"          24  16 recipient_fp
//! 4   1  format_version        40  16 file_id
//! 5   1  kind                  56   4 day (HIDDEN_DAY in hidden mode)
//! 6   2  flags                 60   4 reserved (0)
//! 8  16  vault_id              ── 64-byte header: the AAD base ──
//! 64  32 hpke_enc │ 96 80 meta_ct │ 176 N body_ct
//! ```

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::FORMAT_VERSION;
use crate::crypto::pad::MIN_PADDED;
use crate::crypto::seal::{ENC_LEN, TAG_LEN};
use crate::day::HIDDEN_DAY;
use crate::error::{Error, Result};

pub const MAGIC: &[u8; 4] = b"SCRT";
pub const HEADER_LEN: usize = 64;
pub const META_PT_LEN: usize = 64;
pub const META_CT_LEN: usize = META_PT_LEN + TAG_LEN;
pub const BODY_OFFSET: usize = HEADER_LEN + ENC_LEN + META_CT_LEN;
pub const MIN_FILE_LEN: usize = BODY_OFFSET + MIN_PADDED + TAG_LEN;
pub const MAX_FILE_LEN: usize = 2 * 1024 * 1024;
/// Maximum entry text size.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
pub const MAX_TAGS: usize = 16;
pub const MAX_TAG_CHARS: usize = 32;

pub const FLAG_DATE_IN_HEADER: u16 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Segment = 1,
    Draft = 2,
}

impl Kind {
    fn from_u8(b: u8) -> Option<Self> {
        match b {
            1 => Some(Kind::Segment),
            2 => Some(Kind::Draft),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentHeader {
    pub kind: Kind,
    pub flags: u16,
    pub vault_id: [u8; 16],
    pub recipient_fp: [u8; 16],
    pub file_id: [u8; 16],
    pub day: u32,
}

impl SegmentHeader {
    pub fn date_in_header(&self) -> bool {
        self.flags & FLAG_DATE_IN_HEADER != 0
    }

    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0..4].copy_from_slice(MAGIC);
        b[4] = FORMAT_VERSION as u8;
        b[5] = self.kind as u8;
        b[6..8].copy_from_slice(&self.flags.to_le_bytes());
        b[8..24].copy_from_slice(&self.vault_id);
        b[24..40].copy_from_slice(&self.recipient_fp);
        b[40..56].copy_from_slice(&self.file_id);
        b[56..60].copy_from_slice(&self.day.to_le_bytes());
        b
    }

    pub fn parse(b: &[u8; HEADER_LEN], name: &str) -> Result<Self> {
        let bad = |r: &str| Error::malformed(name, r);
        if &b[0..4] != MAGIC {
            return Err(bad("not a secretum segment (bad magic)"));
        }
        if u16::from(b[4]) > FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(u16::from(b[4])));
        }
        if u16::from(b[4]) != FORMAT_VERSION {
            return Err(bad("unknown format version"));
        }
        let kind = Kind::from_u8(b[5]).ok_or_else(|| bad("unknown kind"))?;
        let flags = u16::from_le_bytes([b[6], b[7]]);
        if flags & !FLAG_DATE_IN_HEADER != 0 {
            return Err(bad("unsupported flags"));
        }
        if b[60..64] != [0; 4] {
            return Err(bad("reserved bytes are not zero"));
        }
        let day = u32::from_le_bytes(b[56..60].try_into().expect("4 bytes"));
        if (flags & FLAG_DATE_IN_HEADER != 0) == (day == HIDDEN_DAY) {
            return Err(bad("date flag and date field disagree"));
        }
        Ok(Self {
            kind,
            flags,
            vault_id: b[8..24].try_into().expect("16 bytes"),
            recipient_fp: b[24..40].try_into().expect("16 bytes"),
            file_id: b[40..56].try_into().expect("16 bytes"),
            day,
        })
    }
}

/// Fixed-size metadata sealed as the first HPKE message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Meta {
    pub day: u32,
    pub created_at: i64,
    pub tz_offset_secs: i32,
    pub seq: u16,
    pub mood: Option<u8>,
    pub attested: bool,
}

impl Meta {
    pub fn to_bytes(&self) -> [u8; META_PT_LEN] {
        let mut b = [0u8; META_PT_LEN];
        b[0] = 1;
        b[1..5].copy_from_slice(&self.day.to_le_bytes());
        b[5..13].copy_from_slice(&self.created_at.to_le_bytes());
        b[13..17].copy_from_slice(&self.tz_offset_secs.to_le_bytes());
        b[17..19].copy_from_slice(&self.seq.to_le_bytes());
        b[19] = self.mood.unwrap_or(0);
        b[20] = u8::from(self.attested);
        b
    }

    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() != META_PT_LEN || b[0] != 1 || b[21..].iter().any(|&x| x != 0) || b[20] > 1 {
            return None;
        }
        let mood = match b[19] {
            0 => None,
            m @ 1..=5 => Some(m),
            _ => return None,
        };
        Some(Self {
            day: u32::from_le_bytes(b[1..5].try_into().ok()?),
            created_at: i64::from_le_bytes(b[5..13].try_into().ok()?),
            tz_offset_secs: i32::from_le_bytes(b[13..17].try_into().ok()?),
            seq: u16::from_le_bytes(b[17..19].try_into().ok()?),
            mood,
            attested: b[20] == 1,
        })
    }
}

/// The body sealed as the second HPKE message, postcard-encoded then padded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentBody {
    pub schema: u16,
    pub segment_id: [u8; 16],
    pub day: u32,
    pub created_at: i64,
    pub tz_offset_secs: i32,
    pub seq: u16,
    pub body: String,
    pub mood: Option<u8>,
    pub tags: Vec<String>,
    pub attestation: Option<[u8; 32]>,
    /// Forward-compatible extension fields; unknown keys are preserved on edit.
    pub ext: BTreeMap<u16, Vec<u8>>,
}

/// Extension key: the `segment_id` this segment replaces.
pub const EXT_SUPERSEDES: u16 = 1;

/// A segment file split into its parts, not yet decrypted.
pub struct SegmentFile {
    pub header: SegmentHeader,
    pub header_bytes: [u8; HEADER_LEN],
    pub enc: [u8; ENC_LEN],
    pub meta_ct: Vec<u8>,
    pub body_ct: Vec<u8>,
}

impl SegmentFile {
    pub fn parse(bytes: &[u8], name: &str) -> Result<Self> {
        if !(MIN_FILE_LEN..=MAX_FILE_LEN).contains(&bytes.len()) {
            return Err(Error::malformed(name, "unexpected file size"));
        }
        let header_bytes: [u8; HEADER_LEN] = bytes[..HEADER_LEN].try_into().expect("checked");
        let header = SegmentHeader::parse(&header_bytes, name)?;
        Ok(Self {
            header,
            header_bytes,
            enc: bytes[HEADER_LEN..HEADER_LEN + ENC_LEN]
                .try_into()
                .expect("checked"),
            meta_ct: bytes[HEADER_LEN + ENC_LEN..BODY_OFFSET].to_vec(),
            body_ct: bytes[BODY_OFFSET..].to_vec(),
        })
    }

    pub fn encode(
        header: &[u8; HEADER_LEN],
        enc: &[u8; ENC_LEN],
        meta_ct: &[u8],
        body_ct: &[u8],
    ) -> Vec<u8> {
        debug_assert_eq!(meta_ct.len(), META_CT_LEN);
        [&header[..], enc, meta_ct, body_ct].concat()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> SegmentHeader {
        SegmentHeader {
            kind: Kind::Segment,
            flags: FLAG_DATE_IN_HEADER,
            vault_id: [1; 16],
            recipient_fp: [2; 16],
            file_id: [3; 16],
            day: 20_724,
        }
    }

    #[test]
    fn header_roundtrip() {
        let h = header();
        assert_eq!(SegmentHeader::parse(&h.to_bytes(), "x").unwrap(), h);
    }

    #[test]
    fn header_rejects_every_bad_field() {
        let good = header().to_bytes();
        for (i, v) in [(0, b'X'), (4, 9), (5, 77), (6, 0x80), (60, 1)] {
            let mut b = good;
            b[i] = v;
            assert!(SegmentHeader::parse(&b, "x").is_err(), "byte {i}");
        }
        // Hidden day with the date flag set is inconsistent.
        let mut h = header();
        h.day = HIDDEN_DAY;
        assert!(SegmentHeader::parse(&h.to_bytes(), "x").is_err());
    }

    #[test]
    fn meta_roundtrip() {
        let m = Meta {
            day: 20_724,
            created_at: 1_790_000_000,
            tz_offset_secs: 3 * 3600,
            seq: 2,
            mood: Some(4),
            attested: true,
        };
        assert_eq!(Meta::parse(&m.to_bytes()), Some(m));
        let mut b = m.to_bytes();
        b[19] = 9;
        assert_eq!(Meta::parse(&b), None);
    }
}
