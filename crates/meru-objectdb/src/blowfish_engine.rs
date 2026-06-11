//! Blowfish-ECB decryption using the keys from the embedded LUT.
//!
//! Softing's variant uses a 32-byte (256-bit) Blowfish key — at the high end
//! of the algorithm's allowable key length (32..448 bits). Block size is 8
//! bytes; section sizes encountered in MB diagnostic archives are always a
//! multiple of 8.

use blowfish::cipher::generic_array::GenericArray;
use blowfish::cipher::{BlockDecrypt, KeyInit};
use blowfish::Blowfish;
use byteorder::BE;

/// Concrete Blowfish type used here. Big-endian half-block layout matches
/// the reference C# implementation (`nonStandardMethod = false` default).
type BlowfishBE = Blowfish<BE>;

use crate::key_lut::{BLOWFISH_KEY_LEN, BLOWFISH_KEY_LUT, LUT_KEY_COUNT};
use crate::{ObjectDbError, Result};

/// Block size of Blowfish (bytes).
pub(crate) const BLOCK_SIZE: usize = 8;

/// Resolve the 32-byte Blowfish key for a Softing client ID.
///
/// The mapping is `lut_index = client_id - 3`, with client ID 4 (Daimler)
/// landing on LUT index 1.
pub(crate) fn key_for_client_id(client_id: u32) -> Result<&'static [u8; BLOWFISH_KEY_LEN]> {
    if client_id < 4 {
        return Err(ObjectDbError::ClientIdTooLow(client_id));
    }
    let lut_index = (client_id - 3) as usize;
    if lut_index >= LUT_KEY_COUNT {
        return Err(ObjectDbError::ClientIdOutOfRange(client_id));
    }
    let start = lut_index * BLOWFISH_KEY_LEN;
    let end = start + BLOWFISH_KEY_LEN;
    // SAFETY (logical): bounds verified above.
    let slice = &BLOWFISH_KEY_LUT[start..end];
    // We know the slice is exactly BLOWFISH_KEY_LEN bytes long.
    let array: &[u8; BLOWFISH_KEY_LEN] = slice.try_into().expect("slice length checked above");
    Ok(array)
}

/// Decrypt `data` in place using Blowfish-ECB with the given 32-byte key.
///
/// `data.len()` must be a multiple of [`BLOCK_SIZE`].
pub(crate) fn decrypt_ecb_in_place(
    section_name: &'static str,
    data: &mut [u8],
    key: &[u8; BLOWFISH_KEY_LEN],
) -> Result<()> {
    if data.len() % BLOCK_SIZE != 0 {
        return Err(ObjectDbError::UnalignedSection {
            section: section_name,
            size: data.len(),
        });
    }
    // `Blowfish` here is RustCrypto's standard big-endian variant. This matches
    // the reference C# implementation, which has `nonStandardMethod = false` by
    // default and reads each half-block as a big-endian u32 (it reverses the
    // bytes before passing them through `BitConverter.ToUInt32`, which on
    // little-endian platforms reads in LE — net effect: big-endian semantics).
    let cipher = BlowfishBE::new_from_slice(key)
        .map_err(|_| ObjectDbError::InvalidHeader("Blowfish key length"))?;

    for block in data.chunks_exact_mut(BLOCK_SIZE) {
        let ga = GenericArray::from_mut_slice(block);
        cipher.decrypt_block(ga);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daimler_key_matches_published_value() {
        // jglim/ODB README documents:
        //   Vendor 4 (Daimler) -> A1679B7953B446A799543FAD6BE4CB902C5E7AE8DC4F4AF4AF6CE14637CFF81E
        let k = key_for_client_id(4).expect("client 4 must resolve");
        let expected =
            hex::decode("A1679B7953B446A799543FAD6BE4CB902C5E7AE8DC4F4AF4AF6CE14637CFF81E")
                .expect("hex literal");
        assert_eq!(&k[..], &expected[..]);
    }

    #[test]
    fn client_id_below_four_rejected() {
        for id in 0..4u32 {
            assert!(matches!(
                key_for_client_id(id),
                Err(ObjectDbError::ClientIdTooLow(_))
            ));
        }
    }

    #[test]
    fn unaligned_section_rejected() {
        let key = key_for_client_id(4).unwrap();
        let mut buf = [0u8; 10]; // not a multiple of 8
        let err = decrypt_ecb_in_place("test", &mut buf, key).unwrap_err();
        assert!(matches!(err, ObjectDbError::UnalignedSection { .. }));
    }
}
