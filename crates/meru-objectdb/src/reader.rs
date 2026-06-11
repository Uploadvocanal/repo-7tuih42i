//! Top-level reader: orchestrates header parsing, XOR mask generation,
//! Blowfish decryption, optional deflate and MD5 integrity checking.

use md5::{Digest, Md5};

use crate::blowfish_engine::{decrypt_ecb_in_place, key_for_client_id, BLOCK_SIZE};
use crate::header::{inflate, read_slice, ObjectDbHeader, MD5_BLOCK_SIZE};
#[cfg(test)]
use crate::header::{HEADER_FIXED_SIZE, MAGIC_LEN};
use crate::xor::{build_xor_mask, xor_in_place, xor_to_vec};
use crate::{ObjectDbError, Result};

/// One unverified MD5 result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Md5Check {
    /// MD5 as written in the file.
    pub expected: [u8; 16],
    /// MD5 as computed by our parser.
    pub computed: [u8; 16],
}

impl Md5Check {
    /// Whether the two hashes match.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.expected == self.computed
    }

    /// Hex helper.
    #[must_use]
    pub fn expected_hex(&self) -> String {
        hex::encode_upper(self.expected)
    }
    /// Hex helper.
    #[must_use]
    pub fn computed_hex(&self) -> String {
        hex::encode_upper(self.computed)
    }
}

/// A fully-decoded ObjectDB file (in memory).
#[derive(Debug)]
pub struct ObjectDbFile {
    /// Parsed fixed-size header.
    pub header: ObjectDbHeader,
    /// ASCII metadata blob from the header trailer.
    pub meta_info: String,
    /// Decoded section 1 ("ODB unknown" — never compressed in observed corpus).
    pub section_unknown: Vec<u8>,
    /// Decoded section 2 ("ODB binary" — payload data, often deflate-compressed).
    pub section_binary: Vec<u8>,
    /// Decoded section 3 ("ODB strings" — value table).
    pub section_strings: Vec<u8>,
    /// Optional flash payload (SMR-F: actual binary firmware image).
    pub flash: Vec<u8>,
    /// MD5 integrity result for the header prefix.
    pub header_md5: Md5Check,
    /// MD5 integrity result for the body (XOR-unmasked but still encrypted bytes).
    pub body_md5: Md5Check,
}

impl ObjectDbFile {
    /// Parse and decrypt an in-memory ObjectDB blob.
    ///
    /// The whole file must fit in `bytes`; the reference C# implementation
    /// likewise reads the entire file up-front.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        // ---- 1. Header + metadata -------------------------------------------------
        let (header, after_header_pos) = ObjectDbHeader::parse(bytes)?;

        // Trailing meta-info ASCII blob.
        let meta_bytes = read_slice(bytes, after_header_pos, header.meta_info_size as usize)?;
        let meta_info = String::from_utf8_lossy(meta_bytes).into_owned();
        let after_meta_pos = after_header_pos + meta_bytes.len();

        // Header MD5 covers everything up to (but not including) the MD5 block.
        let expected_header_md5_end = after_meta_pos;
        let header_prefix = &bytes[..expected_header_md5_end];
        let header_md5_computed: [u8; 16] = Md5::digest(header_prefix).into();

        // ---- 2. XOR mask & Blowfish key ------------------------------------------
        let xor_mask = build_xor_mask(header.xor_mask_size);
        let key = key_for_client_id(header.client_id)?;

        // ---- 3. MD5 block (XOR only, no Blowfish) --------------------------------
        let mut md5_block = read_slice(bytes, after_meta_pos, MD5_BLOCK_SIZE)?.to_vec();
        xor_in_place(&mut md5_block, after_meta_pos, &xor_mask);

        let mut expected_header_md5 = [0u8; 16];
        expected_header_md5.copy_from_slice(&md5_block[..16]);
        let mut expected_body_md5 = [0u8; 16];
        expected_body_md5.copy_from_slice(&md5_block[16..32]);

        let md5_block_end = after_meta_pos + MD5_BLOCK_SIZE;

        // ---- 4. Sections 1..3 -----------------------------------------------------
        let mut cur = md5_block_end;
        let section_unknown = decode_section(
            "section_unknown",
            bytes,
            &mut cur,
            header.section1_size as usize,
            header.section1_attrs,
            &xor_mask,
            key,
        )?;
        let section_binary = decode_section(
            "section_binary",
            bytes,
            &mut cur,
            header.section2_size as usize,
            header.section2_attrs,
            &xor_mask,
            key,
        )?;
        let section_strings = decode_section(
            "section_strings",
            bytes,
            &mut cur,
            header.section3_size as usize,
            header.section3_attrs,
            &xor_mask,
            key,
        )?;

        let sections_end = cur;

        // ---- 5. Body MD5 = md5(XOR-unmasked but ENCRYPTED body) ------------------
        let body_xor_unmasked = xor_to_vec(
            &bytes[md5_block_end..sections_end],
            md5_block_end,
            &xor_mask,
        );
        let body_md5_computed: [u8; 16] = Md5::digest(&body_xor_unmasked).into();

        // ---- 6. Optional flash payload (SMR-F) ----------------------------------
        // The reference implementation passes `null` for `bf` for the flash
        // section, i.e. XOR-only (no Blowfish, no deflate). Reuse `cur` so
        // any future code that reads past the flash is correct.
        let flash = decode_flash_section(bytes, &mut cur, header.flash_size as usize, &xor_mask)?;

        Ok(Self {
            header,
            meta_info,
            section_unknown,
            section_binary,
            section_strings,
            flash,
            header_md5: Md5Check {
                expected: expected_header_md5,
                computed: header_md5_computed,
            },
            body_md5: Md5Check {
                expected: expected_body_md5,
                computed: body_md5_computed,
            },
        })
    }

    /// Convenience: assert both MD5 checks pass or return the first failure.
    pub fn verify_integrity(&self) -> Result<()> {
        if !self.header_md5.ok() {
            return Err(ObjectDbError::HeaderMd5Mismatch {
                expected: self.header_md5.expected_hex(),
                actual: self.header_md5.computed_hex(),
            });
        }
        if !self.body_md5.ok() {
            return Err(ObjectDbError::BodyMd5Mismatch {
                expected: self.body_md5.expected_hex(),
                actual: self.body_md5.computed_hex(),
            });
        }
        Ok(())
    }

    /// Decode the strings section into a value-table of NUL-terminated entries.
    /// Encoding hint is heuristic (the format does not embed it).
    pub fn read_string_table(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut last = 0usize;
        for (i, &b) in self.section_strings.iter().enumerate() {
            if b == 0 {
                let s = String::from_utf8_lossy(&self.section_strings[last..i]).into_owned();
                out.push(s);
                last = i;
            }
        }
        out
    }
}

/// Decode a section: XOR → Blowfish → (optional) deflate.
fn decode_section(
    name: &'static str,
    bytes: &[u8],
    cur: &mut usize,
    section_size: usize,
    section_attrs: u32,
    xor_mask: &[u8],
    key: &[u8; 32],
) -> Result<Vec<u8>> {
    let start = *cur;
    if section_size == 0 {
        return Ok(Vec::new());
    }
    let raw = read_slice(bytes, start, section_size)?;
    let mut buf = raw.to_vec();
    *cur = start + section_size;
    xor_in_place(&mut buf, start, xor_mask);
    decrypt_ecb_in_place(name, &mut buf, key)?;
    if ObjectDbHeader::compressed(section_attrs) {
        buf = inflate(&buf)?;
    }
    // Sanity: section bytes consumed should be a multiple of Blowfish block size.
    debug_assert_eq!(
        section_size % BLOCK_SIZE,
        0,
        "section {name} not block-aligned"
    );
    Ok(buf)
}

/// Decode the flash payload (SMR-F): XOR only, no Blowfish, no deflate.
fn decode_flash_section(
    bytes: &[u8],
    cur: &mut usize,
    flash_size: usize,
    xor_mask: &[u8],
) -> Result<Vec<u8>> {
    let start = *cur;
    if flash_size == 0 {
        return Ok(Vec::new());
    }
    let raw = read_slice(bytes, start, flash_size)?;
    let mut buf = raw.to_vec();
    *cur = start + flash_size;
    xor_in_place(&mut buf, start, xor_mask);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_constants_are_sane() {
        assert_eq!(MAGIC_LEN + HEADER_FIXED_SIZE, 0x54);
        assert_eq!(MD5_BLOCK_SIZE, 0x20);
    }
}
