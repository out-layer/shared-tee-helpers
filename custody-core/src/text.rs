//! How a number and a run of bytes are read from text: one spelling each.
//!
//! A value that is signed, stored or compared arrives as text. Each has one
//! accepted spelling, so two texts that read as the same value are the same
//! text.

use std::str::FromStr;

/// Exactly `N` bytes in lowercase hex: no prefix, no capitals, no padding.
pub fn hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut bytes = [0; N];
    ::hex::decode_to_slice(text, &mut bytes).ok()?;
    Some(bytes)
}

/// Exactly `N` bytes in standard base64 with padding: no other alphabet, no
/// missing or extra padding, no loose trailing bits.
pub fn base64<const N: usize>(text: &str) -> Option<[u8; N]> {
    use ::base64::{engine::general_purpose::STANDARD, Engine};

    if text.len() != N.div_ceil(3) * 4 {
        return None;
    }
    STANDARD.decode(text).ok()?.try_into().ok()
}

/// An unsigned number in decimal digits and nothing else: no sign, no space,
/// no separator, and no leading zero but in `0` itself. `None` when it is not
/// one or does not fit `T`.
pub fn decimal<T: FromStr>(text: &str) -> Option<T> {
    // `from_str` of the unsigned integers also takes a leading `+` and zeros
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    if !digits || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }
    text.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_has_one_spelling() {
        assert_eq!(hex::<2>("00ff"), Some([0, 255]));
        for refused in ["00FF", "0x00ff", "00f", "00ff00", " 00ff", "00fg", "", "+0ff"] {
            assert_eq!(hex::<2>(refused), None, "{refused:?}");
        }
        assert_eq!(hex::<0>(""), Some([]));
    }

    #[test]
    fn base64_has_one_spelling() {
        assert_eq!(base64::<2>("AP8="), Some([0, 255]));
        for refused in ["AP8", "AP8=\n", "AP8==", "AP9=", "AP-=", " AP8=", "", "AP8=AP8="] {
            assert_eq!(base64::<2>(refused), None, "{refused:?}");
        }
        assert_eq!(base64::<3>("AP8A"), Some([0, 255, 0]));
        assert_eq!(base64::<0>(""), Some([]));
    }

    #[test]
    fn a_decimal_is_digits_only() {
        assert_eq!(decimal::<u128>("0"), Some(0));
        assert_eq!(decimal::<u128>(&u128::MAX.to_string()), Some(u128::MAX));
        for refused in ["", "+1", "-1", " 1", "1 ", "1_000", "1.0", "1e3", "0x1", "١", "007", "00", "01"] {
            assert_eq!(decimal::<u128>(refused), None, "{refused:?}");
        }
        // one past the type's range
        assert_eq!(decimal::<u64>("18446744073709551616"), None);
        assert_eq!(decimal::<u128>("340282366920938463463374607431768211456"), None);
    }
}
