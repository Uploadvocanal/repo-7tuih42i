//! XOR mask generator and stream transform.
//!
//! The mask is produced by a simple linear congruential generator seeded with
//! the desired mask size; only the second byte (bits 16..23) of each 32-bit
//! state is emitted. The reference C# implementation:
//!
//! ```text
//! state = (uint)maskSize;
//! for i in 0..maskSize:
//!     state = 0x41C64E6D * state + 0x3039;   // unchecked / wrapping
//!     mask[i] = (state >> 16) & 0xFF;
//! ```
//!
//! The transform is applied positionally: each input byte at absolute file
//! offset `o` is XORed with `mask[o % mask.len()]`. This means the **absolute**
//! file offset of the slice being transformed must be known.

/// LCG multiplier (`MINSTD`-like constant from Microsoft's `rand`).
const LCG_MULT: u32 = 0x41C6_4E6D;

/// LCG additive.
const LCG_ADD: u32 = 0x3039;

/// Build the XOR mask of the requested size.
#[must_use]
pub(crate) fn build_xor_mask(mask_size: u32) -> Vec<u8> {
    let mut mask = vec![0u8; mask_size as usize];
    let mut state: u32 = mask_size;
    for slot in mask.iter_mut() {
        state = state.wrapping_mul(LCG_MULT).wrapping_add(LCG_ADD);
        *slot = ((state >> 16) & 0xFF) as u8;
    }
    mask
}

/// Apply `mask` to `data` in place, using `base_offset` as the absolute file
/// offset of `data[0]`.
pub(crate) fn xor_in_place(data: &mut [u8], base_offset: usize, mask: &[u8]) {
    let m = mask.len();
    if m == 0 {
        return;
    }
    for (i, byte) in data.iter_mut().enumerate() {
        *byte ^= mask[(base_offset + i) % m];
    }
}

/// Convenience: return a freshly XORed copy of `data`.
#[must_use]
pub(crate) fn xor_to_vec(data: &[u8], base_offset: usize, mask: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    xor_in_place(&mut out, base_offset, mask);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_is_deterministic_for_given_size() {
        let a = build_xor_mask(256);
        let b = build_xor_mask(256);
        assert_eq!(a, b);
        assert_eq!(a.len(), 256);
    }

    #[test]
    fn xor_is_involutive() {
        let mask = build_xor_mask(64);
        let original: Vec<u8> = (0..200u32).map(|x| (x & 0xFF) as u8).collect();
        let mut buf = original.clone();
        xor_in_place(&mut buf, 17, &mask);
        xor_in_place(&mut buf, 17, &mask);
        assert_eq!(buf, original);
    }

    #[test]
    fn mask_known_first_bytes_for_size_64() {
        // state0 = 64
        // state1 = 64 * 0x41C64E6D + 0x3039 = wrapping
        // -> high byte of (state >> 16) & 0xFF is the LCG output we expect
        let mask = build_xor_mask(64);
        // Independently computed reference values:
        let mut state: u32 = 64;
        let mut expected = [0u8; 8];
        for slot in expected.iter_mut() {
            state = state.wrapping_mul(LCG_MULT).wrapping_add(LCG_ADD);
            *slot = ((state >> 16) & 0xFF) as u8;
        }
        assert_eq!(&mask[..8], &expected[..]);
    }
}
