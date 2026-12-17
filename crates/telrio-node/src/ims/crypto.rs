//! Cryptographic wrappers on top of `RustCrypto` (`aes`, `cbc`, `hmac`, `md-5`, `sha1`, `sha2`)
//! plus RFC 4187 FIPS 186-2 EAP-AKA key derivation.

use aes::cipher::{
    block_padding::NoPadding, Array, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit,
};
use aes::{Aes128, Aes256};
use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacMd5 = Hmac<Md5>;
type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/* ------------------------------------------------------------------ Hashes & HMACs */

pub fn md5_digest(data: &[u8]) -> [u8; 16] {
    let r = Md5::digest(data);
    let mut out = [0u8; 16];
    out.copy_from_slice(&r);
    out
}

pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let r = Sha1::digest(data);
    let mut out = [0u8; 20];
    out.copy_from_slice(&r);
    out
}

pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let r = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&r);
    out
}

pub fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = HmacMd5::new_from_slice(key).expect("HMAC-MD5 key");
    mac.update(data);
    let r = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&r);
    out
}

pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut mac = HmacSha1::new_from_slice(key).expect("HMAC-SHA1 key");
    mac.update(data);
    let r = mac.finalize().into_bytes();
    let mut out = [0u8; 20];
    out.copy_from_slice(&r);
    out
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 key");
    mac.update(data);
    let r = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&r);
    out
}

/* ------------------------------------------------------------------ AES-128 / AES-256 CBC */

pub fn aes_cbc_encrypt(key: &[u8], iv: &[u8; 16], plain_aligned: &[u8]) -> Result<Vec<u8>, String> {
    if !plain_aligned.len().is_multiple_of(16) {
        return Err("AES-CBC plaintext must be a multiple of 16 bytes".into());
    }
    let mut buf = plain_aligned.to_vec();
    let len = buf.len();
    let iv_arr = Array::from(*iv);
    match key.len() {
        16 => {
            let k = Array::try_from(key).map_err(|_| "invalid AES-128 key".to_string())?;
            Aes128CbcEnc::new(&k, &iv_arr)
                .encrypt_padded::<NoPadding>(&mut buf, len)
                .map_err(|e| format!("AES-128-CBC encrypt: {e}"))?;
        }
        32 => {
            let k = Array::try_from(key).map_err(|_| "invalid AES-256 key".to_string())?;
            Aes256CbcEnc::new(&k, &iv_arr)
                .encrypt_padded::<NoPadding>(&mut buf, len)
                .map_err(|e| format!("AES-256-CBC encrypt: {e}"))?;
        }
        _ => return Err(format!("invalid AES key length {}", key.len())),
    }
    Ok(buf)
}

pub fn aes_cbc_decrypt(key: &[u8], iv: &[u8; 16], cipher_aligned: &[u8]) -> Result<Vec<u8>, String> {
    if cipher_aligned.is_empty() || !cipher_aligned.len().is_multiple_of(16) {
        return Err("AES-CBC ciphertext must be a non-empty multiple of 16 bytes".into());
    }
    let mut buf = cipher_aligned.to_vec();
    let iv_arr = Array::from(*iv);
    match key.len() {
        16 => {
            let k = Array::try_from(key).map_err(|_| "invalid AES-128 key".to_string())?;
            Aes128CbcDec::new(&k, &iv_arr)
                .decrypt_padded::<NoPadding>(&mut buf)
                .map_err(|e| format!("AES-128-CBC decrypt: {e}"))?;
        }
        32 => {
            let k = Array::try_from(key).map_err(|_| "invalid AES-256 key".to_string())?;
            Aes256CbcDec::new(&k, &iv_arr)
                .decrypt_padded::<NoPadding>(&mut buf)
                .map_err(|e| format!("AES-256-CBC decrypt: {e}"))?;
        }
        _ => return Err(format!("invalid AES key length {}", key.len())),
    }
    Ok(buf)
}

/* ------------------------------------------------------------------ FIPS 186-2 SHA-1 PRF (RFC 4187 Appendix A) */

/// RFC 4187 Appendix A: FIPS 186-2 `G(t, c)` uses one unpadded SHA-1 compression block (`sha1::block_api::compress`).
fn fips186_2_sha1_g(xval20: &[u8; 20]) -> [u8; 20] {
    let mut block = [0u8; 64];
    block[..20].copy_from_slice(xval20);
    let mut state: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    sha1::block_api::compress(&mut state, &[block]);
    let mut out = [0u8; 20];
    for (chunk, &word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state.iter()) {
        *chunk = word.to_be_bytes();
    }
    out
}

pub fn eap_aka_fips186_2_prf(seed20: &[u8; 20], out_len: usize) -> Vec<u8> {
    let mut xkey = *seed20;
    let mut out = Vec::with_capacity(out_len);
    while out.len() < out_len {
        let word = fips186_2_sha1_g(&xkey);
        let take = (out_len - out.len()).min(20);
        out.extend_from_slice(&word[..take]);
        let mut carry = 1u32;
        for i in (0..20).rev() {
            let sum = u32::from(xkey[i]) + u32::from(word[i]) + carry;
            xkey[i] = (sum & 0xFF) as u8;
            carry = sum >> 8;
        }
    }
    out
}

#[derive(Clone)]
pub struct EapAkaKeys {
    pub k_encr: [u8; 16],
    pub k_aut: [u8; 16],
    pub msk: [u8; 64],
    pub emsk: [u8; 64],
}

pub fn eap_aka_derive_keys(identity: &[u8], ik: &[u8; 16], ck: &[u8; 16]) -> EapAkaKeys {
    let mut mat = Vec::with_capacity(identity.len() + 32);
    mat.extend_from_slice(identity);
    mat.extend_from_slice(ik);
    mat.extend_from_slice(ck);
    let mk = sha1_digest(&mat);
    let stream = eap_aka_fips186_2_prf(&mk, 160);

    let mut out = EapAkaKeys {
        k_encr: [0u8; 16],
        k_aut: [0u8; 16],
        msk: [0u8; 64],
        emsk: [0u8; 64],
    };
    out.k_encr.copy_from_slice(&stream[0..16]);
    out.k_aut.copy_from_slice(&stream[16..32]);
    out.msk.copy_from_slice(&stream[32..96]);
    out.emsk.copy_from_slice(&stream[96..160]);
    out
}

pub fn eap_aka_format_nai(imsi: &str, mcc: &str, mnc: &str) -> Result<String, String> {
    if !(5..=16).contains(&imsi.len()) || mcc.len() != 3 || !(2..=3).contains(&mnc.len()) {
        return Err("invalid SIM IMSI/MCC/MNC".into());
    }
    let mnc3 = if mnc.len() == 2 {
        format!("0{mnc}")
    } else {
        mnc.to_string()
    };
    Ok(format!("0{imsi}@nai.epc.mnc{mnc3}.mcc{mcc}.3gppnetwork.org"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::decode as hex_decode;

    #[test]
    fn kat_rfc4187_eap_aka_keys_and_md5() {
        assert_eq!(
            md5_digest(b"abc"),
            hex_decode("900150983cd24fb0d6963f7d28e17f72").unwrap().as_slice()
        );

        let nai = eap_aka_format_nai("234150123456789", "234", "15").unwrap();
        assert_eq!(nai, "0234150123456789@nai.epc.mnc015.mcc234.3gppnetwork.org");

        let mut ik = [0u8; 16];
        let mut ck = [0u8; 16];
        for i in 0..16 {
            ik[i] = 0x10 + i as u8;
            ck[i] = 0x20 + i as u8;
        }
        let keys = eap_aka_derive_keys(nai.as_bytes(), &ik, &ck);
        assert_eq!(
            keys.k_encr.as_slice(),
            hex_decode("f3f7c7a07429ea250115a39d89c54c93").unwrap().as_slice()
        );
        assert_eq!(
            keys.k_aut.as_slice(),
            hex_decode("afd34526c4f0ab46d08123e943284a62").unwrap().as_slice()
        );
        assert_eq!(
            keys.msk.as_slice(),
            hex_decode(
                "b8c3a3a670d6848d4a7544f230750aaa8ca35f0e3aae98710572bd67f6152f2e\
                 b12c22afa9d5e82bcf670e0dcbdfb31ec4e0ad95fa967e7b4e9a92fbd96a79fc"
            )
            .unwrap()
            .as_slice()
        );
    }
}
