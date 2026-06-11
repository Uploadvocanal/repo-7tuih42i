//! ObjectDB fixed-size header and metadata.

use std::io::{Cursor, Read};

use byteorder::{LittleEndian, ReadBytesExt};

use crate::{ObjectDbError, Result};

/// The 16-byte magic prefix every ObjectDB file begins with.
pub const MAGIC: [u8; 16] = [
    0x52, 0x90, 0xD4, 0x30, 0x67, 0x14, 0x7E, 0x47, 0x81, 0xF2, 0x3C, 0x4B, 0x73, 0xF0, 0xF7, 0x37,
];

/// Length of [`MAGIC`].
pub const MAGIC_LEN: usize = MAGIC.len();

/// Size of the fixed-size header that follows the magic.
pub(crate) const HEADER_FIXED_SIZE: usize = 0x44;

/// Size of the MD5 block (two MD5 hashes back-to-back).
pub(crate) const MD5_BLOCK_SIZE: usize = 0x20;

/// Parsed view of the ObjectDB fixed-size header.
#[derive(Debug, Clone)]
pub struct ObjectDbHeader {
    /// File-type discriminator (e.g. 0x0030_005A for SMR-D).
    pub odb_type: u32,
    /// Offset within the file where the MD5 hash block starts.
    pub hash_block_offset: u32,
    /// Softing client ID (e.g. `4` for Daimler).
    pub client_id: u32,
    /// Number of bytes in the XOR PRNG mask (equal to file size).
    pub xor_mask_size: u32,
    /// Size of the ASCII metadata blob immediately after the header.
    pub meta_info_size_first: u32,
    /// Reserved / unknown.
    pub unk_constant0: u32,
    /// Reserved / unknown.
    pub value7: u32,
    /// Section 1 ("ODB unknown") size.
    pub section1_size: u32,
    /// Section 1 attribute flags (bit `0x100` ⇒ zlib-compressed).
    pub section1_attrs: u32,
    /// Section 2 ("ODB binary") size.
    pub section2_size: u32,
    /// Section 2 attribute flags.
    pub section2_attrs: u32,
    /// Section 3 ("ODB strings") size.
    pub section3_size: u32,
    /// Section 3 attribute flags.
    pub section3_attrs: u32,
    /// Optional flash payload size (SMR-F).
    pub flash_size: u32,
    /// Length of the trailing meta-info ASCII blob.
    pub meta_info_size: u32,
}

impl ObjectDbHeader {
    /// Read the 16-byte magic and the 0x44-byte fixed header, plus the trailing
    /// metadata length field. Returns the parsed header and the absolute cursor
    /// position immediately after the metadata-size field (i.e. start of the
    /// ASCII metadata blob).
    pub fn parse(bytes: &[u8]) -> Result<(Self, usize)> {
        if bytes.len() < MAGIC_LEN + HEADER_FIXED_SIZE {
            return Err(ObjectDbError::InvalidHeader("file shorter than header"));
        }
        if bytes[..MAGIC_LEN] != MAGIC {
            return Err(ObjectDbError::InvalidMagic {
                expected: hex::encode_upper(MAGIC),
                actual: hex::encode_upper(&bytes[..MAGIC_LEN]),
            });
        }

        let mut cur = Cursor::new(&bytes[MAGIC_LEN..]);

        // The fixed header is laid out as 16 little-endian u32s = 0x40 bytes,
        // plus a trailing meta_info_size u32 = 0x04 bytes, totalling 0x44 bytes.
        let odb_type = cur.read_u32::<LittleEndian>()?;
        let hash_block_offset = cur.read_u32::<LittleEndian>()?;
        let client_id = cur.read_u32::<LittleEndian>()?;
        let xor_mask_size = cur.read_u32::<LittleEndian>()?;
        let meta_info_size_first = cur.read_u32::<LittleEndian>()?;
        let unk_constant0 = cur.read_u32::<LittleEndian>()?;
        let value7 = cur.read_u32::<LittleEndian>()?;
        let section1_size = cur.read_u32::<LittleEndian>()?;
        let section1_attrs = cur.read_u32::<LittleEndian>()?;
        let section2_size = cur.read_u32::<LittleEndian>()?;
        let section2_attrs = cur.read_u32::<LittleEndian>()?;
        let section3_size = cur.read_u32::<LittleEndian>()?;
        let section3_attrs = cur.read_u32::<LittleEndian>()?;
        // Two filler dwords (`0xEEEEEEEE` repeated) — skipped.
        let _filler1 = cur.read_u32::<LittleEndian>()?;
        let _filler2 = cur.read_u32::<LittleEndian>()?;
        let flash_size = cur.read_u32::<LittleEndian>()?;
        let meta_info_size = cur.read_u32::<LittleEndian>()?;

        // Position after the header: MAGIC_LEN + bytes-consumed-by-cursor.
        let after_header = MAGIC_LEN + (cur.position() as usize);
        Ok((
            Self {
                odb_type,
                hash_block_offset,
                client_id,
                xor_mask_size,
                meta_info_size_first,
                unk_constant0,
                value7,
                section1_size,
                section1_attrs,
                section2_size,
                section2_attrs,
                section3_size,
                section3_attrs,
                flash_size,
                meta_info_size,
            },
            after_header,
        ))
    }

    /// Returns true if section attributes indicate zlib compression.
    pub(crate) const fn compressed(attrs: u32) -> bool {
        (attrs & 0x100) != 0
    }
}

/// Read `len` bytes starting at `pos` from `buf`.
pub(crate) fn read_slice<'a>(buf: &'a [u8], pos: usize, len: usize) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .ok_or(ObjectDbError::InvalidHeader("size overflow"))?;
    buf.get(pos..end).ok_or_else(|| {
        ObjectDbError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "section extends past end of file",
        ))
    })
}

/// Decompress the proprietary 6-byte prefixed zlib stream used by ObjectDB.
///
/// Layout: `u32` little-endian expected_size, `u16` zlib header, raw DEFLATE.
pub(crate) fn inflate(input: &[u8]) -> Result<Vec<u8>> {
    use flate2::read::DeflateDecoder;

    if input.len() < 6 {
        return Err(ObjectDbError::Inflate(
            "input shorter than 6-byte prefix".into(),
        ));
    }
    let mut cur = Cursor::new(input);
    let _expected_size = cur.read_u32::<LittleEndian>()?; // informational only
    let _zlib_header = cur.read_u16::<LittleEndian>()?; // 0x9C78 typical

    let mut dec = DeflateDecoder::new(cur);
    let mut out = Vec::with_capacity(input.len() * 4);
    dec.read_to_end(&mut out)
        .map_err(|e| ObjectDbError::Inflate(e.to_string()))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_round_trip_is_16_bytes() {
        assert_eq!(MAGIC_LEN, 16);
        assert_eq!(MAGIC[0], 0x52);
        assert_eq!(MAGIC[15], 0x37);
    }

    #[test]
    fn invalid_magic_is_rejected() {
        let buf = vec![0u8; 0x80];
        let err = ObjectDbHeader::parse(&buf).unwrap_err();
        assert!(matches!(err, ObjectDbError::InvalidMagic { .. }));
    }
}
