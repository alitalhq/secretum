//! `vault.json`: the human-readable vault header.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};

use super::{FORMAT_VERSION, PrivacyMode, WriteMode};
use crate::crypto::kdf::{ARGON2_VERSION, KdfParams};
use crate::crypto::keys::{VAULT_ID_LEN, fingerprint, fingerprint_display};
use crate::crypto::wrap::{NONCE_LEN, Wrapped};
use crate::crypto::{label, push_lp};
use crate::error::{Error, Result};

const FORMAT_NAME: &str = "secretum-vault";
const MAC_PREFIX: &str = "hmac-sha256:";
pub const SALT_LEN: usize = 32;

/// Parsed and structurally validated vault header. The MAC is *not* verified here; that needs
/// the secret key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultHeader {
    pub version: u16,
    pub vault_id: [u8; VAULT_ID_LEN],
    pub created_at: String,
    pub privacy_mode: PrivacyMode,
    pub write_mode: WriteMode,
    pub kdf: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub public_key: [u8; 32],
    pub wrapped_sk: Wrapped,
    pub recovery: Wrapped,
    pub header_mac: [u8; 32],
}

impl VaultHeader {
    pub fn fingerprint(&self) -> [u8; 16] {
        fingerprint(&self.public_key)
    }

    pub fn fingerprint_display(&self) -> String {
        fingerprint_display(&self.fingerprint())
    }

    pub fn kdf_bytes(&self) -> Vec<u8> {
        self.kdf.canonical_bytes(&self.salt)
    }

    /// AAD for wrapping `sk`: binds KDF parameters and the public key, so a downgraded KDF or a
    /// swapped public key makes unwrapping fail.
    pub fn wrap_aad(&self, wrap_label: &[u8]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(128);
        aad.extend_from_slice(wrap_label);
        aad.extend_from_slice(&self.version.to_le_bytes());
        aad.extend_from_slice(&self.vault_id);
        aad.extend_from_slice(&self.kdf_bytes());
        aad.extend_from_slice(&self.public_key);
        aad
    }

    /// AAD for the recovery wrap. Unlike [`Self::wrap_aad`] it does not bind the password KDF
    /// parameters, so changing the password keeps the recovery phrase valid.
    pub fn recovery_aad(&self) -> Vec<u8> {
        let mut aad = Vec::with_capacity(96);
        aad.extend_from_slice(label::RECOVERY_WRAP);
        aad.extend_from_slice(&self.version.to_le_bytes());
        aad.extend_from_slice(&self.vault_id);
        aad.extend_from_slice(&self.public_key);
        aad
    }

    /// Canonical MAC input. Independent of JSON key order or whitespace.
    pub fn mac_input(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(label::HEADER);
        push_lp(&mut out, &self.version.to_le_bytes());
        push_lp(&mut out, &self.vault_id);
        push_lp(&mut out, self.created_at.as_bytes());
        push_lp(&mut out, self.privacy_mode.as_str().as_bytes());
        push_lp(&mut out, self.write_mode.as_str().as_bytes());
        push_lp(&mut out, &self.kdf_bytes());
        push_lp(&mut out, &self.public_key);
        push_lp(&mut out, &self.wrapped_sk.nonce);
        push_lp(&mut out, &self.wrapped_sk.ct);
        push_lp(&mut out, &self.recovery.nonce);
        push_lp(&mut out, &self.recovery.ct);
        out
    }

    pub fn to_json(&self) -> String {
        let json = Json {
            format: FORMAT_NAME.into(),
            version: self.version,
            vault_id: B64.encode(self.vault_id),
            created_at: self.created_at.clone(),
            privacy_mode: self.privacy_mode,
            write_mode: self.write_mode,
            kdf: KdfJson {
                alg: "argon2id".into(),
                argon2_version: ARGON2_VERSION,
                m_cost_kib: self.kdf.m_cost_kib,
                t_cost: self.kdf.t_cost,
                p_cost: self.kdf.p_cost,
                salt: B64.encode(self.salt),
            },
            identity: IdentityJson {
                kem: "x25519".into(),
                public_key: B64.encode(self.public_key),
                fingerprint: self.fingerprint_display(),
                wrapped_sk: WrappedJson::from(&self.wrapped_sk, None),
                recovery: WrappedJson::from(&self.recovery, Some("hkdf-sha256")),
            },
            header_mac: format!("{MAC_PREFIX}{}", B64.encode(self.header_mac)),
        };
        let mut s = serde_json::to_string_pretty(&json).expect("header serializes");
        s.push('\n');
        s
    }

    pub fn from_json(text: &str) -> Result<Self> {
        let bad = |reason: &str| Error::malformed("vault.json", reason);
        let json: Json = serde_json::from_str(text).map_err(|e| bad(&e.to_string()))?;
        if json.format != FORMAT_NAME {
            return Err(bad("not a secretum vault"));
        }
        if json.version > FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(json.version));
        }
        if json.version != FORMAT_VERSION {
            return Err(bad("unknown format version"));
        }
        if json.kdf.alg != "argon2id" || json.kdf.argon2_version != ARGON2_VERSION {
            return Err(bad("unsupported KDF"));
        }
        if json.identity.kem != "x25519" {
            return Err(bad("unsupported key type"));
        }
        let kdf = KdfParams {
            m_cost_kib: json.kdf.m_cost_kib,
            t_cost: json.kdf.t_cost,
            p_cost: json.kdf.p_cost,
        };
        kdf.validate()?;
        let mac_b64 = json
            .header_mac
            .strip_prefix(MAC_PREFIX)
            .ok_or_else(|| bad("header_mac"))?;
        let header = VaultHeader {
            version: json.version,
            vault_id: decode_fixed(&json.vault_id, "vault_id")?,
            created_at: json.created_at,
            privacy_mode: json.privacy_mode,
            write_mode: json.write_mode,
            kdf,
            salt: decode_fixed(&json.kdf.salt, "kdf.salt")?,
            public_key: decode_fixed(&json.identity.public_key, "public_key")?,
            wrapped_sk: json.identity.wrapped_sk.parse("wrapped_sk")?,
            recovery: json.identity.recovery.parse("recovery")?,
            header_mac: decode_fixed(mac_b64, "header_mac")?,
        };
        // The displayed fingerprint is informational; it must still agree with the key.
        if json.identity.fingerprint != header.fingerprint_display() {
            return Err(bad("fingerprint does not match public key"));
        }
        Ok(header)
    }
}

fn decode_fixed<const N: usize>(b64: &str, field: &str) -> Result<[u8; N]> {
    let bytes = B64
        .decode(b64)
        .map_err(|_| Error::malformed("vault.json", field))?;
    bytes
        .try_into()
        .map_err(|_| Error::malformed("vault.json", format!("{field}: wrong length")))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Json {
    format: String,
    version: u16,
    vault_id: String,
    created_at: String,
    privacy_mode: PrivacyMode,
    write_mode: WriteMode,
    kdf: KdfJson,
    identity: IdentityJson,
    header_mac: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KdfJson {
    alg: String,
    argon2_version: u32,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    salt: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityJson {
    kem: String,
    public_key: String,
    fingerprint: String,
    wrapped_sk: WrappedJson,
    recovery: WrappedJson,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WrappedJson {
    aead: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    kdf: Option<String>,
    nonce: String,
    ct: String,
}

impl WrappedJson {
    fn from(w: &Wrapped, kdf: Option<&str>) -> Self {
        Self {
            aead: "xchacha20poly1305".into(),
            kdf: kdf.map(Into::into),
            nonce: B64.encode(w.nonce),
            ct: B64.encode(&w.ct),
        }
    }

    fn parse(&self, field: &str) -> Result<Wrapped> {
        if self.aead != "xchacha20poly1305" {
            return Err(Error::malformed(
                "vault.json",
                format!("{field}: unsupported AEAD"),
            ));
        }
        let nonce: [u8; NONCE_LEN] = decode_fixed(&self.nonce, field)?;
        let ct = B64
            .decode(&self.ct)
            .map_err(|_| Error::malformed("vault.json", field))?;
        Ok(Wrapped { nonce, ct })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::crypto::kdf::TEST_PARAMS;

    pub(crate) fn sample() -> VaultHeader {
        VaultHeader {
            version: FORMAT_VERSION,
            vault_id: [1; 16],
            created_at: "2026-09-28T21:14:03+03:00".into(),
            privacy_mode: PrivacyMode::Standard,
            write_mode: WriteMode::Easy,
            kdf: TEST_PARAMS,
            salt: [2; 32],
            public_key: [3; 32],
            wrapped_sk: Wrapped {
                nonce: [4; 24],
                ct: vec![5; 48],
            },
            recovery: Wrapped {
                nonce: [6; 24],
                ct: vec![7; 48],
            },
            header_mac: [8; 32],
        }
    }

    #[test]
    fn json_roundtrip() {
        let h = sample();
        assert_eq!(VaultHeader::from_json(&h.to_json()).unwrap(), h);
    }

    #[test]
    fn unknown_fields_rejected() {
        let json = sample()
            .to_json()
            .replacen("\"format\"", "\"evil\": 1,\n  \"format\"", 1);
        assert!(VaultHeader::from_json(&json).is_err());
    }

    #[test]
    fn newer_version_is_reported() {
        let json = sample()
            .to_json()
            .replacen("\"version\": 1", "\"version\": 9", 1);
        assert!(matches!(
            VaultHeader::from_json(&json),
            Err(Error::UnsupportedVersion(9))
        ));
    }

    #[test]
    fn mac_input_covers_security_fields() {
        let base = sample().mac_input();
        let mut h = sample();
        h.write_mode = WriteMode::Strict;
        assert_ne!(h.mac_input(), base);
        let mut h = sample();
        h.public_key[0] ^= 1;
        assert_ne!(h.mac_input(), base);
        let mut h = sample();
        h.kdf.t_cost += 1;
        assert_ne!(h.mac_input(), base);
    }
}
