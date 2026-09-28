//! Padmé padding (Nikitin et al., PETS 2019) to reduce length leakage.
//!
//! `padded = u32_le(len) ‖ payload ‖ zeros`, total `max(MIN_PADDED, padme(len + 4))`.

use zeroize::Zeroizing;

pub const MIN_PADDED: usize = 1024;

/// Rounds `len` up so that only O(log log len) bits of the length leak (≤ ~12% overhead).
pub fn padme(len: u64) -> u64 {
    if len < 2 {
        return len;
    }
    let e = 63 - u64::from(len.leading_zeros()); // floor(log2 len)
    let s = 64 - u64::from(e.leading_zeros()); // floor(log2 e) + 1
    let last_bits = e - s;
    let mask = (1u64 << last_bits) - 1;
    (len + mask) & !mask
}

pub fn padded_len(payload_len: usize) -> usize {
    (padme(payload_len as u64 + 4) as usize).max(MIN_PADDED)
}

pub fn pad(payload: &[u8]) -> Zeroizing<Vec<u8>> {
    let total = padded_len(payload.len());
    let mut out = Zeroizing::new(Vec::with_capacity(total));
    let len = u32::try_from(payload.len()).expect("payload length checked by caller");
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(payload);
    out.resize(total, 0);
    out
}

/// Returns the payload slice, or `None` if the length prefix or padding is inconsistent.
pub fn unpad(padded: &[u8]) -> Option<&[u8]> {
    let len_bytes: [u8; 4] = padded.get(..4)?.try_into().ok()?;
    let len = u32::from_le_bytes(len_bytes) as usize;
    let payload = padded.get(4..4 + len)?;
    let rest = &padded[4 + len..];
    (padded.len() == padded_len(len) && rest.iter().all(|&b| b == 0)).then_some(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn padme_known_values() {
        assert_eq!(padme(0), 0);
        assert_eq!(padme(1), 1);
        assert_eq!(padme(1024), 1024);
        assert_eq!(padme(1025), 1088);
        assert_eq!(padme(10_000), 10_240);
    }

    #[test]
    fn short_entries_look_identical() {
        assert_eq!(
            pad(b"bad day").len(),
            pad(b"a slightly longer, but still short entry").len()
        );
    }

    proptest! {
        #[test]
        fn roundtrip(data in proptest::collection::vec(any::<u8>(), 0..20_000)) {
            let padded = pad(&data);
            prop_assert_eq!(unpad(&padded), Some(&data[..]));
            prop_assert!(padded.len() >= data.len() + 4);
            prop_assert!(padded.len() as f64 <= (data.len() as f64 + 4.0) * 1.13 + MIN_PADDED as f64);
        }

        #[test]
        fn padme_is_monotonic_and_not_smaller(l in 0u64..10_000_000) {
            prop_assert!(padme(l) >= l);
            prop_assert!(padme(l + 1) >= padme(l));
        }
    }

    #[test]
    fn rejects_bad_padding() {
        let mut p = pad(b"hello").to_vec();
        let last = p.len() - 1;
        p[last] = 1;
        assert_eq!(unpad(&p), None);
        assert_eq!(unpad(&p[..100]), None);
    }
}
