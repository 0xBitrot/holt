//! NT `$UpCase`-compatible UTF-16 code-unit case folding.
//!
//! NTFS evaluates path equivalence by mapping each 16-bit code unit through a
//! 1-to-1 Basic Multilingual Plane (`$UpCase`) table. Surrogate code units and
//! characters whose Unicode uppercase expands to multiple code units (such as
//! `'ß'`) remain unchanged, and non-ASCII code units never fold into ASCII.

use alloc::vec::Vec;
use core::cmp::Ordering;

/// Folds a single UTF-16 code unit using NTFS `$UpCase` 1-to-1 BMP semantics.
#[inline]
pub fn nt_upcase_unit(cu: u16) -> u16 {
    if cu < 0x80 {
        if (b'a' as u16..=b'z' as u16).contains(&cu) {
            return cu - 32;
        }
        return cu;
    }

    // Unpaired UTF-16 surrogates (0xD800..=0xDFFF) are valid in NT paths and
    // pass through `$UpCase` unmodified.
    let Some(ch) = char::from_u32(cu as u32) else {
        return cu;
    };

    let mut upper = ch.to_uppercase();
    let Some(first) = upper.next() else {
        return cu;
    };
    // NTFS `$UpCase` is strictly 1-to-1 on UTF-16 code units.
    if upper.next().is_some() {
        return cu;
    }
    let mapped = first as u32;
    if mapped > 0xFFFF {
        return cu;
    }
    let mapped_u16 = mapped as u16;
    // Prevent non-ASCII code units (e.g. U+0131 'ı', U+017F 'ſ') from folding
    // onto ASCII letters so homoglyphs cannot collide with ASCII system paths.
    if mapped_u16 < 0x80 {
        return cu;
    }
    mapped_u16
}

/// Fallibly folds a slice of UTF-16 code units into a newly allocated vector.
pub fn try_fold_utf16(input: &[u16]) -> Option<Vec<u16>> {
    let mut out = Vec::new();
    out.try_reserve_exact(input.len()).ok()?;
    for &cu in input {
        out.push(nt_upcase_unit(cu));
    }
    Some(out)
}

/// Folds a slice of UTF-16 code units into a newly allocated vector.
pub fn fold_utf16(input: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(input.len());
    for &cu in input {
        out.push(nt_upcase_unit(cu));
    }
    out
}

/// Folds a Rust UTF-8 string into `$UpCase`-folded UTF-16 code units.
pub fn fold_str(input: &str) -> Vec<u16> {
    input.encode_utf16().map(nt_upcase_unit).collect()
}

/// Case-insensitive UTF-16 comparison under NT `$UpCase` folding.
pub fn cmp_ignore_case(a: &[u16], b: &[u16]) -> Ordering {
    for (&ac, &bc) in a.iter().zip(b.iter()) {
        let ord = nt_upcase_unit(ac).cmp(&nt_upcase_unit(bc));
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

/// Returns `true` if `a` and `b` are equal under NT `$UpCase` folding.
pub fn eq_ignore_case(a: &[u16], b: &[u16]) -> bool {
    a.len() == b.len() && cmp_ignore_case(a, b) == Ordering::Equal
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_ascii_and_bmp_scripts() {
        assert_eq!(nt_upcase_unit(b'a' as u16), b'A' as u16);
        assert_eq!(nt_upcase_unit(b'z' as u16), b'Z' as u16);
        assert_eq!(nt_upcase_unit(b'Z' as u16), b'Z' as u16);
        assert_eq!(nt_upcase_unit('é' as u16), 'É' as u16);
        assert_eq!(nt_upcase_unit('д' as u16), 'Д' as u16);
        assert_eq!(nt_upcase_unit('ω' as u16), 'Ω' as u16);
        assert_eq!(nt_upcase_unit('ａ' as u16), 'Ａ' as u16);
    }

    #[test]
    fn preserves_surrogates_multi_char_expansions_and_ascii_boundary() {
        // Unpaired high and low surrogates stay intact.
        assert_eq!(nt_upcase_unit(0xD800), 0xD800);
        assert_eq!(nt_upcase_unit(0xDFFF), 0xDFFF);
        // 'ß' expands to "SS" in Unicode full case folding, so `$UpCase` keeps it.
        assert_eq!(nt_upcase_unit('ß' as u16), 'ß' as u16);
        // Turkish dotless 'ı' and long 'ſ' must never collapse onto ASCII 'I'/'S'.
        assert_eq!(nt_upcase_unit('\u{0131}' as u16), '\u{0131}' as u16);
        assert_eq!(nt_upcase_unit('\u{017F}' as u16), '\u{017F}' as u16);
    }
}
