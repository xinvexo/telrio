//! AES-128-GCM (NIST SP 800-38D) with a 96-bit nonce and a 128-bit tag, on top of the `aes`
//! block cipher. It protects call media (SRTP, RFC 7714) and the links to the hub.

use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use aes::Aes128;

pub const KEY_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

pub(crate) fn encrypt_block(cipher: &Aes128, block: [u8; 16]) -> [u8; 16] {
    let mut b = Array::from(block);
    cipher.encrypt_block(&mut b);
    b.into()
}

/// Multiplication in GF(2^128) as GCM defines it (NIST SP 800-38D §6.3), without branches on
/// the operands.
fn gf_mul(x: u128, y: u128) -> u128 {
    const R: u128 = 0xE1 << 120;
    let (mut z, mut v) = (0u128, y);
    for i in (0..128).rev() {
        z ^= v & 0u128.wrapping_sub((x >> i) & 1);
        v = (v >> 1) ^ (R & 0u128.wrapping_sub(v & 1));
    }
    z
}

/// One AES-128-GCM key.
pub struct Gcm {
    cipher: Aes128,
    h: u128,
}

impl Gcm {
    pub fn new(key: &[u8; KEY_LEN]) -> Self {
        let cipher = Aes128::new(&Array::from(*key));
        let h = u128::from_be_bytes(encrypt_block(&cipher, [0; 16]));
        Self { cipher, h }
    }

    fn counter_block(nonce: &[u8; 12], counter: u32) -> [u8; 16] {
        let mut block = [0u8; 16];
        block[..12].copy_from_slice(nonce);
        block[12..].copy_from_slice(&counter.to_be_bytes());
        block
    }

    /// XOR `data` with the key stream that starts at counter 2 (counter 1 masks the tag).
    pub fn apply_keystream(&self, nonce: &[u8; 12], data: &mut [u8]) {
        for (i, chunk) in data.chunks_mut(16).enumerate() {
            let ks = encrypt_block(&self.cipher, Self::counter_block(nonce, 2 + i as u32));
            chunk.iter_mut().zip(ks).for_each(|(d, k)| *d ^= k);
        }
    }

    pub fn tag(&self, nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; TAG_LEN] {
        let mut y = 0u128;
        for part in [aad, ciphertext] {
            for chunk in part.chunks(16) {
                let mut block = [0u8; 16];
                block[..chunk.len()].copy_from_slice(chunk);
                y = gf_mul(y ^ u128::from_be_bytes(block), self.h);
            }
        }
        let lengths = (u128::from(aad.len() as u64 * 8) << 64) | u128::from(ciphertext.len() as u64 * 8);
        y = gf_mul(y ^ lengths, self.h);
        let mask = u128::from_be_bytes(encrypt_block(&self.cipher, Self::counter_block(nonce, 1)));
        (y ^ mask).to_be_bytes()
    }
}

impl Gcm {
    /// Encrypt `data` in place and append the tag.
    pub fn seal(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], data: &mut Vec<u8>) {
        self.apply_keystream(nonce, data);
        let tag = self.tag(nonce, aad, data);
        data.extend_from_slice(&tag);
    }

    /// Check the tag at the end of `data` and decrypt what is before it, in place. Returns the
    /// length of the plaintext; `None` (and `data` untouched) for anything that was not sealed
    /// with this key, nonce and `aad`.
    pub fn open_in_place(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], data: &mut [u8]) -> Option<usize> {
        let body_len = data.len().checked_sub(TAG_LEN)?;
        let (body, tag) = data.split_at_mut(body_len);
        let expected = self.tag(nonce, aad, body);
        if tag.iter().zip(expected).fold(0, |d, (a, b)| d | (*a ^ b)) != 0 {
            return None;
        }
        self.apply_keystream(nonce, body);
        Some(body_len)
    }

    /// `open_in_place` on a vector, which is cut down to the plaintext.
    pub fn open(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], data: &mut Vec<u8>) -> bool {
        match self.open_in_place(nonce, aad, data) {
            Some(len) => {
                data.truncate(len);
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn aes_gcm_matches_the_nist_test_cases() {
        // Test cases 1 and 2 of the GCM specification: all-zero key and nonce.
        let gcm = Gcm::new(&[0; 16]);
        assert_eq!(gcm.tag(&[0; 12], &[], &[]).to_vec(), unhex("58e2fccefa7e3061367f1d57a4e7455a"));
        let mut block = vec![0u8; 16];
        gcm.seal(&[0; 12], &[], &mut block);
        assert_eq!(block, unhex("0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"));

        // Test case 4: key, nonce, 60 bytes of plaintext and 20 of associated data.
        let key: [u8; 16] = unhex("feffe9928665731c6d6a8f9467308308").try_into().unwrap();
        let nonce: [u8; 12] = unhex("cafebabefacedbaddecaf888").try_into().unwrap();
        let aad = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let plain = unhex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let gcm = Gcm::new(&key);
        let mut text = plain.clone();
        gcm.seal(&nonce, &aad, &mut text);
        assert_eq!(
            text,
            unhex(
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e
                 21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091
                 5bc94fbc3221a5db94fae95ae7121a47"
            )
        );

        // It opens again, and not when anything about it was changed.
        let sealed = text.clone();
        assert!(gcm.open(&nonce, &aad, &mut text));
        assert_eq!(text, plain);
        for flip in [0, 59, 60, 75] {
            let mut bad = sealed.clone();
            bad[flip] ^= 0x04;
            assert!(!gcm.open(&nonce, &aad, &mut bad), "byte {flip}");
            assert_eq!(bad.len(), sealed.len());
        }
        assert!(!gcm.open(&nonce, &aad[1..], &mut sealed.clone()));
        assert!(!gcm.open(&nonce, &aad, &mut vec![0u8; 15]));
    }
}
