//! Heuristic extraction of embedded files from the decrypted `section_binary`.
//!
//! The Softing ObjectDB binary section is **not** a self-describing archive.
//! The reference C# implementation locates embedded PE DLLs (by DOS stub
//! signature) and ZIP/JAR archives (by PKZip local-file-header) using
//! sliding-window search heuristics. We replicate that approach.

use crate::Result;

const DOS_STUB: &[u8] = b"This program cannot be run in DOS mode";
const MZ_SIGNATURE: &[u8] = b"MZ";
const ZIP_LFH_SIGNATURE: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];
const ZIP_EOCD_SIGNATURE: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];

/// An embedded artifact discovered inside the ObjectDB binary section.
#[derive(Debug, Clone)]
pub struct EmbeddedFile {
    /// Offset within the binary section where this file begins.
    pub offset: usize,
    /// Length of the artifact in bytes.
    pub length: usize,
    /// Kind of artifact.
    pub kind: EmbeddedKind,
    /// Owned payload bytes.
    pub bytes: Vec<u8>,
}

/// Kind of embedded artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmbeddedKind {
    /// Portable Executable (DLL).
    Dll,
    /// ZIP archive (possibly a Java JAR or OSGi bundle).
    Zip,
}

/// Search the given binary blob for embedded DLLs.
#[must_use]
pub fn extract_dlls(blob: &[u8]) -> Vec<EmbeddedFile> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < blob.len() {
        let Some(dos_pos) = find_subsequence(blob, DOS_STUB, cursor) else {
            break;
        };
        // Walk backwards from the DOS stub to find the MZ signature that starts the PE.
        let mut mz_pos: Option<usize> = None;
        let mut i = dos_pos.saturating_sub(MZ_SIGNATURE.len());
        while i >= MZ_SIGNATURE.len() {
            if blob[i] == MZ_SIGNATURE[0] && blob[i + 1] == MZ_SIGNATURE[1] {
                mz_pos = Some(i);
                break;
            }
            if i == 0 {
                break;
            }
            i -= 1;
        }
        if let Some(mz) = mz_pos {
            if let Some(pe_size) = parse_pe_size(&blob[mz..]) {
                if mz + pe_size <= blob.len() {
                    out.push(EmbeddedFile {
                        offset: mz,
                        length: pe_size,
                        kind: EmbeddedKind::Dll,
                        bytes: blob[mz..mz + pe_size].to_vec(),
                    });
                    cursor = mz + pe_size;
                    continue;
                }
            }
        }
        // Advance past this DOS stub so we don't loop on it.
        cursor = dos_pos + DOS_STUB.len();
    }
    out
}

/// Search the given binary blob for embedded ZIP/JAR archives.
#[must_use]
pub fn extract_zips(blob: &[u8]) -> Vec<EmbeddedFile> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < blob.len() {
        let Some(lfh) = find_subsequence(blob, &ZIP_LFH_SIGNATURE, cursor) else {
            break;
        };
        let Some(eocd) = find_subsequence(blob, &ZIP_EOCD_SIGNATURE, lfh) else {
            break;
        };
        if eocd + 0x16 > blob.len() {
            break;
        }
        let comment_len = u16::from_le_bytes([blob[eocd + 0x14], blob[eocd + 0x15]]) as usize;
        let total_len = (eocd + 0x16 + comment_len) - lfh;
        if lfh + total_len > blob.len() {
            break;
        }
        out.push(EmbeddedFile {
            offset: lfh,
            length: total_len,
            kind: EmbeddedKind::Zip,
            bytes: blob[lfh..lfh + total_len].to_vec(),
        });
        cursor = lfh + total_len;
    }
    out
}

/// Run both DLL and ZIP scans and return a combined, position-sorted list.
#[must_use]
pub fn extract_all(blob: &[u8]) -> Vec<EmbeddedFile> {
    let mut all = extract_dlls(blob);
    all.extend(extract_zips(blob));
    all.sort_by_key(|e| e.offset);
    all
}

/// Try to infer a human-readable file name for an embedded ZIP (typically a
/// Java JAR / OSGi bundle). Looks at `META-INF/MANIFEST.MF` for
/// `Bundle-SymbolicName` (preferred) or `Main-Class`.
pub fn name_for_zip(zip_bytes: &[u8], fallback_id: usize) -> Result<String> {
    use std::io::{Cursor, Read};
    let reader = Cursor::new(zip_bytes);
    let Ok(mut archive) = zip::ZipArchive::new(reader) else {
        return Ok(format!("{fallback_id}.bin"));
    };
    let mut fallback = format!("{fallback_id}.zip");
    for i in 0..archive.len() {
        let Ok(mut entry) = archive.by_index(i) else {
            continue;
        };
        if !entry.name().to_ascii_uppercase().ends_with("MANIFEST.MF") {
            continue;
        }
        let mut text = String::new();
        if entry.read_to_string(&mut text).is_err() {
            continue;
        }
        for raw in text.replace('\r', "\n").split('\n') {
            let line = raw.trim_start();
            if let Some(rest) = line.strip_prefix("Bundle-SymbolicName:") {
                return Ok(format!("{}.jar", rest.trim()));
            }
            if let Some(rest) = line.strip_prefix("Main-Class:") {
                fallback = format!("{}.jar", rest.trim());
            }
        }
    }
    Ok(fallback)
}

/// Minimal PE-size estimator: SizeOfHeaders + sum(SectionHeader.SizeOfRawData).
///
/// Returns `None` if the input isn't a recognisable PE.
fn parse_pe_size(buf: &[u8]) -> Option<usize> {
    if buf.len() < 0x40 || &buf[..2] != MZ_SIGNATURE {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(buf[0x3C..0x40].try_into().ok()?) as usize;
    if e_lfanew + 0x18 + 0xF0 > buf.len() {
        return None;
    }
    if &buf[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return None;
    }
    // COFF file header is at e_lfanew + 4..+24
    let coff = e_lfanew + 4;
    let num_sections = u16::from_le_bytes(buf[coff + 2..coff + 4].try_into().ok()?) as usize;
    let size_of_opt_header =
        u16::from_le_bytes(buf[coff + 16..coff + 18].try_into().ok()?) as usize;
    let opt_header = coff + 20;
    // Optional header magic at opt_header. SizeOfHeaders is at offset 60 in PE32
    // (PE32+ also has SizeOfHeaders at offset 60). All numeric fields up through
    // SizeOfHeaders are 32-bit. So we just read at opt_header + 60.
    if opt_header + 60 + 4 > buf.len() {
        return None;
    }
    let size_of_headers =
        u32::from_le_bytes(buf[opt_header + 60..opt_header + 64].try_into().ok()?) as usize;

    let section_table = opt_header + size_of_opt_header;
    let mut total = size_of_headers;
    for s in 0..num_sections {
        let sh = section_table + s * 0x28;
        if sh + 0x14 > buf.len() {
            return None;
        }
        // SizeOfRawData = section_header + 0x10 (u32, LE)
        let size_of_raw_data =
            u32::from_le_bytes(buf[sh + 0x10..sh + 0x14].try_into().ok()?) as usize;
        total = total.saturating_add(size_of_raw_data);
    }
    Some(total)
}

/// Find `needle` in `haystack` starting at or after `start`.
fn find_subsequence(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if start >= haystack.len() || needle.is_empty() {
        return None;
    }
    haystack[start..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + start)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_subsequence_basic() {
        assert_eq!(find_subsequence(b"abcdef", b"cd", 0), Some(2));
        assert_eq!(find_subsequence(b"abcdef", b"cd", 3), None);
        assert_eq!(find_subsequence(b"abcdef", b"xy", 0), None);
        assert_eq!(find_subsequence(b"", b"a", 0), None);
    }

    #[test]
    fn extract_zips_finds_minimal_archive() {
        // Build a minimal but valid PK-LFH + EOCD pair.
        let mut blob = Vec::new();
        blob.extend_from_slice(b"\x00\x00garbage\x00\x00");
        let lfh_start = blob.len();
        blob.extend_from_slice(&ZIP_LFH_SIGNATURE);
        // 26 bytes of LFH metadata + 0 filename + 0 extra + 0 data
        blob.extend_from_slice(&[0; 26]);
        // EOCD
        let eocd_start = blob.len();
        blob.extend_from_slice(&ZIP_EOCD_SIGNATURE);
        // 18 bytes of EOCD fields (last 2 = comment length = 0)
        blob.extend_from_slice(&[0; 18]);
        let blob_len = blob.len();
        let found = extract_zips(&blob);
        assert_eq!(found.len(), 1, "expected one zip; blob_len={blob_len}");
        let z = &found[0];
        assert_eq!(z.offset, lfh_start);
        assert_eq!(z.length, blob.len() - lfh_start);
        assert_eq!(z.length, eocd_start + 0x16 - lfh_start);
    }
}
