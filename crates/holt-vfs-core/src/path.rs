//! Canonical NT device-path normalization (`\Device\<Volume>\...`) with
//! `$UpCase` folding and Alternate Data Stream (ADS) stripping.

use alloc::vec::Vec;

use holt_abi::MAX_UTF16_PATH_UNITS;

use crate::upcase::{nt_upcase_unit, try_fold_utf16};

const BACKSLASH: u16 = b'\\' as u16;
const SLASH: u16 = b'/' as u16;
const COLON: u16 = b':' as u16;
const DOT: u16 = b'.' as u16;
const DEVICE_UPPER: [u16; 6] = [
    b'D' as u16,
    b'E' as u16,
    b'V' as u16,
    b'I' as u16,
    b'C' as u16,
    b'E' as u16,
];

/// Errors produced when normalizing an NT device path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    EmptyPath,
    PathTooLong,
    MissingLeadingBackslash,
    MissingDevicePrefix,
    InvalidDeviceName,
    InvalidCharacter(u16),
    TraversalPastDeviceRoot,
    StreamInDirectoryComponent,
    EmptyStreamName,
    TooDeep,
    OutOfMemory,
}

/// Maximum number of path segments accepted after normalization.
pub const MAX_PATH_DEPTH: usize = 256;

/// Canonicalized NT device path (`\Device\<DeviceName>[\...]`).
///
/// All segments are folded with NT `$UpCase` semantics, `.` and `..` segments
/// are resolved without escaping the device root, repeated backslashes are
/// collapsed, and any trailing Alternate Data Stream (`:stream`) is stripped
/// from the policy-matching segments while recorded in `ads_name`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalNtPath {
    segments: Vec<Vec<u16>>,
    ads_name: Option<Vec<u16>>,
}

impl CanonicalNtPath {
    /// Normalizes a UTF-16 NT device path slice.
    pub fn parse_utf16(raw: &[u16]) -> Result<Self, PathError> {
        if raw.is_empty() {
            return Err(PathError::EmptyPath);
        }
        if raw.len() > MAX_UTF16_PATH_UNITS as usize {
            return Err(PathError::PathTooLong);
        }
        if raw[0] != BACKSLASH {
            return Err(PathError::MissingLeadingBackslash);
        }
        for &cu in raw {
            if cu == 0 || cu == SLASH {
                return Err(PathError::InvalidCharacter(cu));
            }
        }

        // Split on backslashes, skipping empty runs (collapses repeated `\`).
        let mut raw_parts: Vec<&[u16]> = Vec::new();
        let mut start = 0usize;
        while start < raw.len() {
            while start < raw.len() && raw[start] == BACKSLASH {
                start += 1;
            }
            if start >= raw.len() {
                break;
            }
            let mut end = start;
            while end < raw.len() && raw[end] != BACKSLASH {
                end += 1;
            }
            raw_parts
                .try_reserve(1)
                .map_err(|_| PathError::OutOfMemory)?;
            raw_parts.push(&raw[start..end]);
            start = end;
        }

        if raw_parts.len() < 2 {
            return Err(PathError::MissingDevicePrefix);
        }

        // Verify `\Device\<DeviceName>` prefix.
        let p0 = raw_parts[0];
        if p0.len() != DEVICE_UPPER.len()
            || !p0
                .iter()
                .zip(DEVICE_UPPER.iter())
                .all(|(&a, &b)| nt_upcase_unit(a) == b)
        {
            return Err(PathError::MissingDevicePrefix);
        }

        let dev_raw = raw_parts[1];
        if dev_raw.is_empty()
            || dev_raw == [DOT]
            || dev_raw == [DOT, DOT]
            || dev_raw.contains(&COLON)
        {
            return Err(PathError::InvalidDeviceName);
        }

        let mut segments: Vec<Vec<u16>> = Vec::new();
        segments
            .try_reserve_exact(raw_parts.len())
            .map_err(|_| PathError::OutOfMemory)?;
        let mut dev_prefix = Vec::new();
        dev_prefix
            .try_reserve_exact(DEVICE_UPPER.len())
            .map_err(|_| PathError::OutOfMemory)?;
        dev_prefix.extend_from_slice(&DEVICE_UPPER);
        segments.push(dev_prefix);
        segments.push(try_fold_utf16(dev_raw).ok_or(PathError::OutOfMemory)?);

        let mut ads_name: Option<Vec<u16>> = None;
        let last_idx = raw_parts.len() - 1;

        for (idx, &part) in raw_parts.iter().enumerate().skip(2) {
            let is_last = idx == last_idx;
            let base = if let Some(colon_pos) = part.iter().position(|&c| c == COLON) {
                if !is_last {
                    return Err(PathError::StreamInDirectoryComponent);
                }
                let stream = &part[colon_pos + 1..];
                if stream.is_empty() {
                    return Err(PathError::EmptyStreamName);
                }
                ads_name = Some(try_fold_utf16(stream).ok_or(PathError::OutOfMemory)?);
                &part[..colon_pos]
            } else {
                part
            };

            if base.is_empty() || base == [DOT] {
                continue;
            }
            if base == [DOT, DOT] {
                if segments.len() <= 2 {
                    return Err(PathError::TraversalPastDeviceRoot);
                }
                segments.pop();
                continue;
            }
            if segments.len() >= MAX_PATH_DEPTH {
                return Err(PathError::TooDeep);
            }
            segments.push(try_fold_utf16(base).ok_or(PathError::OutOfMemory)?);
        }

        Ok(Self { segments, ads_name })
    }

    /// Convenience wrapper normalizing a Rust UTF-8 string into a canonical NT path.
    pub fn parse_str(raw: &str) -> Result<Self, PathError> {
        let units: Vec<u16> = raw.encode_utf16().collect();
        Self::parse_utf16(&units)
    }

    /// Returns all canonical `$UpCase` segments starting with `DEVICE` and the device name.
    pub fn all_segments(&self) -> &[Vec<u16>] {
        &self.segments
    }

    /// Returns the canonical device name (e.g. `HARDDISKVOLUME3`).
    pub fn device_name(&self) -> &[u16] {
        &self.segments[1]
    }

    /// Returns the path segments beneath `\Device\<DeviceName>`.
    pub fn relative_segments(&self) -> &[Vec<u16>] {
        &self.segments[2..]
    }

    /// Returns `true` if this path targets the device root itself (`\Device\<Volume>`).
    pub fn is_device_root(&self) -> bool {
        self.segments.len() == 2
    }

    /// Returns the stripped Alternate Data Stream suffix (folded), if present.
    pub fn ads_name(&self) -> Option<&[u16]> {
        self.ads_name.as_deref()
    }

    /// Returns `true` if the input path carried an Alternate Data Stream suffix.
    pub fn has_ads(&self) -> bool {
        self.ads_name.is_some()
    }

    /// Returns the parent directory path, or `None` at `\Device\<Volume>`.
    pub fn parent(&self) -> Option<Self> {
        if self.segments.len() <= 2 {
            return None;
        }
        let mut parent_segs = self.segments.clone();
        parent_segs.pop();
        Some(Self {
            segments: parent_segs,
            ads_name: None,
        })
    }

    /// Returns the final component name, or `None` at `\Device\<Volume>`.
    pub fn file_name(&self) -> Option<&[u16]> {
        if self.segments.len() <= 2 {
            None
        } else {
            self.segments.last().map(Vec::as_slice)
        }
    }

    /// Appends a single child filename segment (folding via `$UpCase`).
    pub fn join_segment(&self, child: &[u16]) -> Result<Self, PathError> {
        if child.is_empty()
            || child == [DOT]
            || child == [DOT, DOT]
            || child
                .iter()
                .any(|&c| matches!(c, 0 | BACKSLASH | SLASH | COLON))
        {
            return Err(PathError::InvalidCharacter(
                child.first().copied().unwrap_or(0),
            ));
        }
        if self.segments.len() >= MAX_PATH_DEPTH {
            return Err(PathError::TooDeep);
        }
        let mut segments = Vec::new();
        segments
            .try_reserve_exact(self.segments.len() + 1)
            .map_err(|_| PathError::OutOfMemory)?;
        for seg in &self.segments {
            let mut cloned = Vec::new();
            cloned
                .try_reserve_exact(seg.len())
                .map_err(|_| PathError::OutOfMemory)?;
            cloned.extend_from_slice(seg);
            segments.push(cloned);
        }
        segments.push(try_fold_utf16(child).ok_or(PathError::OutOfMemory)?);
        Ok(Self {
            segments,
            ads_name: None,
        })
    }

    /// Returns `true` if `self` is a segment-boundary prefix of `other` (including equal).
    pub fn is_prefix_of(&self, other: &Self) -> bool {
        self.segments.len() <= other.segments.len()
            && self
                .segments
                .iter()
                .zip(other.segments.iter())
                .all(|(a, b)| a == b)
    }

    /// Fallibly formats the canonical path (without ADS suffix) into UTF-16 code units.
    pub fn try_to_utf16(&self) -> Option<Vec<u16>> {
        let total_len: usize = self.segments.iter().map(|s| 1 + s.len()).sum();
        let mut out = Vec::new();
        out.try_reserve_exact(total_len).ok()?;
        for seg in &self.segments {
            out.push(BACKSLASH);
            out.extend_from_slice(seg);
        }
        Some(out)
    }

    /// Formats the canonical path (without ADS suffix) back into UTF-16 code units.
    pub fn to_utf16(&self) -> Vec<u16> {
        let total_len: usize = self.segments.iter().map(|s| 1 + s.len()).sum();
        let mut out = Vec::with_capacity(total_len);
        for seg in &self.segments {
            out.push(BACKSLASH);
            out.extend_from_slice(seg);
        }
        out
    }

    /// Returns a copy with any ADS metadata cleared.
    pub fn without_ads(&self) -> Self {
        Self {
            segments: self.segments.clone(),
            ads_name: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_lossy(units: &[u16]) -> alloc::string::String {
        alloc::string::String::from_utf16_lossy(units)
    }

    #[test]
    fn normalizes_case_dots_and_slashes() {
        let p = CanonicalNtPath::parse_str(
            r"\device\HarddiskVolume3\\Users\Alice\.\Documents\..\AppData\Roaming\",
        )
        .unwrap();
        assert_eq!(
            to_lossy(&p.to_utf16()),
            r"\DEVICE\HARDDISKVOLUME3\USERS\ALICE\APPDATA\ROAMING"
        );
        assert!(!p.has_ads());
    }

    #[test]
    fn strips_alternate_data_streams_including_directory_streams() {
        let f = CanonicalNtPath::parse_str(
            r"\Device\HarddiskVolume3\Users\Alice\secret.txt:Zone.Identifier:$DATA",
        )
        .unwrap();
        assert_eq!(
            to_lossy(&f.to_utf16()),
            r"\DEVICE\HARDDISKVOLUME3\USERS\ALICE\SECRET.TXT"
        );
        assert_eq!(to_lossy(f.ads_name().unwrap()), "ZONE.IDENTIFIER:$DATA");

        // Bare `:stream` targets the parent directory itself.
        let d = CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\Users\Alice\:hidden").unwrap();
        assert_eq!(
            to_lossy(&d.to_utf16()),
            r"\DEVICE\HARDDISKVOLUME3\USERS\ALICE"
        );
        assert!(d.has_ads());

        // `..:stream` targets the grandparent directory.
        let up =
            CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\Users\Alice\..:stream").unwrap();
        assert_eq!(to_lossy(&up.to_utf16()), r"\DEVICE\HARDDISKVOLUME3\USERS");
        assert!(up.has_ads());
    }

    #[test]
    fn rejects_traversal_streams_in_middle_and_bad_prefixes() {
        assert_eq!(
            CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\..").unwrap_err(),
            PathError::TraversalPastDeviceRoot
        );
        assert_eq!(
            CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\a:ads\b").unwrap_err(),
            PathError::StreamInDirectoryComponent
        );
        assert_eq!(
            CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\file:").unwrap_err(),
            PathError::EmptyStreamName
        );
        assert_eq!(
            CanonicalNtPath::parse_str(r"C:\Windows").unwrap_err(),
            PathError::MissingLeadingBackslash
        );
        assert_eq!(
            CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3/Windows").unwrap_err(),
            PathError::InvalidCharacter(b'/' as u16)
        );
    }

    #[test]
    fn preserves_unpaired_utf16_surrogates() {
        let mut raw: Vec<u16> = r"\Device\HarddiskVolume3\dir\".encode_utf16().collect();
        raw.push(0xD801);
        raw.push(b'a' as u16);
        let p = CanonicalNtPath::parse_utf16(&raw).unwrap();
        assert_eq!(p.file_name().unwrap(), &[0xD801, b'A' as u16]);
    }
}
