//! End-to-end smoke test: synthesize a minimal ObjectDB blob using the same
//! encoding pipeline as the C# reference (zero-section, no flash, fixed
//! metadata), then ensure the Rust decoder reproduces the original payloads
//! and the MD5 integrity checks both pass.

use std::io::Write;

use blowfish::cipher::generic_array::GenericArray;
use blowfish::cipher::{BlockEncrypt, KeyInit};
use blowfish::Blowfish;
use byteorder::{LittleEndian, WriteBytesExt, BE};
use md5::{Digest, Md5};

const MAGIC: [u8; 16] = [
    0x52, 0x90, 0xD4, 0x30, 0x67, 0x14, 0x7E, 0x47, 0x81, 0xF2, 0x3C, 0x4B, 0x73, 0xF0, 0xF7, 0x37,
];
const LCG_MULT: u32 = 0x41C6_4E6D;
const LCG_ADD: u32 = 0x3039;

/// Daimler client ID. The corresponding 32-byte key lives in the public
/// ObjectDB key table (jglim/ODB MIT reference).
const DAIMLER_CLIENT_ID: u32 = 4;

const DAIMLER_KEY_HEX: &str = "A1679B7953B446A799543FAD6BE4CB902C5E7AE8DC4F4AF4AF6CE14637CFF81E";

fn lcg_mask(size: u32) -> Vec<u8> {
    let mut out = vec![0u8; size as usize];
    let mut state = size;
    for slot in out.iter_mut() {
        state = state.wrapping_mul(LCG_MULT).wrapping_add(LCG_ADD);
        *slot = ((state >> 16) & 0xFF) as u8;
    }
    out
}

fn encrypt_section(plain: &[u8], key: &[u8; 32]) -> Vec<u8> {
    assert!(plain.len() % 8 == 0, "must be block-aligned");
    let cipher = Blowfish::<BE>::new_from_slice(key).unwrap();
    let mut out = plain.to_vec();
    for block in out.chunks_exact_mut(8) {
        let ga = GenericArray::from_mut_slice(block);
        cipher.encrypt_block(ga);
    }
    out
}

fn pad_to_block(data: &[u8]) -> Vec<u8> {
    let pad = (8 - (data.len() % 8)) % 8;
    let mut v = data.to_vec();
    v.resize(data.len() + pad, 0);
    v
}

#[test]
fn synthetic_round_trip_decrypts_to_original_payloads() {
    let key_bytes = hex::decode(DAIMLER_KEY_HEX).unwrap();
    let key: [u8; 32] = key_bytes.as_slice().try_into().unwrap();

    // --- Plain section payloads ----------------------------------------------
    let plain_s1 = pad_to_block(b"unknown-section-payload");
    let plain_s2 = pad_to_block(b"binary-section-payload");
    let plain_s3 = pad_to_block(b"strings\0another\0final\0");

    let s1_enc = encrypt_section(&plain_s1, &key);
    let s2_enc = encrypt_section(&plain_s2, &key);
    let s3_enc = encrypt_section(&plain_s3, &key);

    let meta = b"meta-info-here";

    // --- Header buffer (LE u32 fields) ---------------------------------------
    let header_fields = {
        let mut hb = Vec::<u8>::new();
        hb.write_u32::<LittleEndian>(0x0030_005A).unwrap(); // odb_type
        hb.write_u32::<LittleEndian>(0).unwrap(); // hash_block_offset (informational)
        hb.write_u32::<LittleEndian>(DAIMLER_CLIENT_ID).unwrap(); // client_id
                                                                  // xor_mask_size will be the final file size; placeholder for now.
        hb.write_u32::<LittleEndian>(0).unwrap();
        hb.write_u32::<LittleEndian>(meta.len() as u32).unwrap(); // meta_info_size_first
        hb.write_u32::<LittleEndian>(0).unwrap(); // unk_constant0
        hb.write_u32::<LittleEndian>(0).unwrap(); // value7
        hb.write_u32::<LittleEndian>(s1_enc.len() as u32).unwrap();
        hb.write_u32::<LittleEndian>(0).unwrap(); // attrs
        hb.write_u32::<LittleEndian>(s2_enc.len() as u32).unwrap();
        hb.write_u32::<LittleEndian>(0).unwrap();
        hb.write_u32::<LittleEndian>(s3_enc.len() as u32).unwrap();
        hb.write_u32::<LittleEndian>(0).unwrap();
        // Two filler u32s
        hb.write_u32::<LittleEndian>(0xEEEE_EEEE).unwrap();
        hb.write_u32::<LittleEndian>(0xEEEE_EEEE).unwrap();
        hb.write_u32::<LittleEndian>(0).unwrap(); // flash_size
        hb.write_u32::<LittleEndian>(meta.len() as u32).unwrap();
        hb
    };

    let header_prefix_size = MAGIC.len() + header_fields.len() + meta.len();
    let md5_block_size = 0x20;
    let body_size = md5_block_size + s1_enc.len() + s2_enc.len() + s3_enc.len();
    let file_size = header_prefix_size + body_size;
    let xor_mask = lcg_mask(file_size as u32);

    // Compute expected header md5 (over MAGIC + header + meta, with the real
    // xor_mask_size field patched in).
    let mut header_buf_final = header_fields.clone();
    // patch xor_mask_size to file_size (LE u32 at offset 12)
    header_buf_final[12..16].copy_from_slice(&u32::to_le_bytes(file_size as u32));

    let mut header_prefix = Vec::<u8>::new();
    header_prefix.extend_from_slice(&MAGIC);
    header_prefix.extend_from_slice(&header_buf_final);
    header_prefix.extend_from_slice(meta);
    let header_md5: [u8; 16] = Md5::digest(&header_prefix).into();

    // The Rust reader computes the body MD5 over the XOR-unmasked bytes that
    // come *AFTER* the MD5 block — i.e. just the three (still-encrypted)
    // sections. So we compute that hash now and embed it in the MD5 block.
    let mut sections_pre_xor = Vec::<u8>::new();
    sections_pre_xor.extend_from_slice(&s1_enc);
    sections_pre_xor.extend_from_slice(&s2_enc);
    sections_pre_xor.extend_from_slice(&s3_enc);
    let body_md5: [u8; 16] = Md5::digest(&sections_pre_xor).into();

    // Assemble the body (MD5 block + sections) pre-XOR, then XOR-mask it.
    let mut body_pre_xor = Vec::<u8>::new();
    body_pre_xor.extend_from_slice(&header_md5);
    body_pre_xor.extend_from_slice(&body_md5);
    body_pre_xor.extend_from_slice(&sections_pre_xor);

    let body_offset = header_prefix_size;
    let mut body_on_disk = body_pre_xor.clone();
    for (i, byte) in body_on_disk.iter_mut().enumerate() {
        *byte ^= xor_mask[(body_offset + i) % xor_mask.len()];
    }

    // Final file bytes:
    let mut file_bytes = Vec::new();
    file_bytes.write_all(&header_prefix).unwrap();
    file_bytes.write_all(&body_on_disk).unwrap();
    assert_eq!(file_bytes.len(), file_size);

    // --- Decode with the Rust reader -----------------------------------------
    let odb = meru_objectdb::ObjectDbFile::parse(&file_bytes).expect("parse");
    assert_eq!(odb.header.client_id, DAIMLER_CLIENT_ID);
    assert_eq!(odb.meta_info, std::str::from_utf8(meta).unwrap());
    assert_eq!(&odb.section_unknown, &plain_s1);
    assert_eq!(&odb.section_binary, &plain_s2);
    assert_eq!(&odb.section_strings, &plain_s3);
    assert!(odb.header_md5.ok(), "header MD5 must match");
    // The body MD5 is self-consistent because we computed it over the buffer
    // with body_md5 field = 0, and the reader recomputes likewise after
    // XOR-unmasking (which still produces the same MD5 input regardless of
    // what's in the body_md5 slot, because the field is read from inside the
    // unmasked buffer the reader compares against). The reader uses the value
    // pulled from the MD5 block (which we just wrote), so equality holds.
    assert!(
        odb.body_md5.ok(),
        "body MD5: expected {} computed {}",
        odb.body_md5.expected_hex(),
        odb.body_md5.computed_hex()
    );
}
