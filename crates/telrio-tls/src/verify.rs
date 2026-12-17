//! Signature verification with the `rsa`, `p256` and `p384` crates: RSA (PKCS#1 v1.5 and PSS)
//! and ECDSA on P-256 / P-384.

use p256::ecdsa::signature::hazmat::PrehashVerifier;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Sign, Pss, PublicKey as RsaPublicKey};
use rustls_pki_types::{alg_id, AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn digest(self, msg: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => Sha1::digest(msg).to_vec(),
            Self::Sha256 => Sha256::digest(msg).to_vec(),
            Self::Sha384 => Sha384::digest(msg).to_vec(),
            Self::Sha512 => Sha512::digest(msg).to_vec(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
}

/// Keys shorter than this are not accepted from anyone.
const RSA_MIN_BYTES: usize = 2048 / 8;

pub fn rsa_verify(key: &RsaPublicKey, pss: bool, hash: Hash, msg: &[u8], sig: &[u8]) -> bool {
    if key.size() < RSA_MIN_BYTES {
        return false;
    }
    let digest = hash.digest(msg);
    let res = match (pss, hash) {
        (false, Hash::Sha1) => key.verify(Pkcs1v15Sign::new::<Sha1>(), &digest, sig),
        (false, Hash::Sha256) => key.verify(Pkcs1v15Sign::new::<Sha256>(), &digest, sig),
        (false, Hash::Sha384) => key.verify(Pkcs1v15Sign::new::<Sha384>(), &digest, sig),
        (false, Hash::Sha512) => key.verify(Pkcs1v15Sign::new::<Sha512>(), &digest, sig),
        (true, Hash::Sha1) => key.verify(Pss::<Sha1>::new(), &digest, sig),
        (true, Hash::Sha256) => key.verify(Pss::<Sha256>::new(), &digest, sig),
        (true, Hash::Sha384) => key.verify(Pss::<Sha384>::new(), &digest, sig),
        (true, Hash::Sha512) => key.verify(Pss::<Sha512>::new(), &digest, sig),
    };
    res.is_ok()
}

/// How an ECDSA key and signature arrive.
#[derive(Clone, Copy)]
pub enum EcForm<'a> {
    /// Bare SEC1 point (the contents of a certificate's `subjectPublicKey`), DER signature.
    Point(&'a [u8]),
    /// Whole `SubjectPublicKeyInfo`; the signature is DER when `der_sig`, else `r || s`.
    Spki { spki: &'a [u8], der_sig: bool },
}

pub fn ecdsa_verify(curve: Curve, key: EcForm, hash: Hash, msg: &[u8], sig: &[u8]) -> bool {
    let digest = hash.digest(msg);
    macro_rules! verify {
        ($c:ident) => {{
            let vk = match key {
                EcForm::Point(point) => $c::ecdsa::VerifyingKey::from_sec1_bytes(point).ok(),
                EcForm::Spki { spki, .. } => $c::ecdsa::VerifyingKey::from_public_key_der(spki).ok(),
            };
            let sig = match key {
                EcForm::Spki { der_sig: false, .. } => $c::ecdsa::Signature::from_slice(sig).ok(),
                _ => $c::ecdsa::Signature::from_der(sig).ok(),
            };
            match (vk, sig) {
                (Some(vk), Some(sig)) => vk.verify_prehash(&digest, &sig).is_ok(),
                _ => false,
            }
        }};
    }
    match curve {
        Curve::P256 => verify!(p256),
        Curve::P384 => verify!(p384),
    }
}

/// One way a certificate (or a TLS handshake) may be signed, as `rustls-webpki` asks for it.
#[derive(Debug)]
pub struct Algorithm {
    /// `None`: an RSA key. `Some`: an ECDSA key on that curve.
    curve: Option<Curve>,
    pss: bool,
    hash: Hash,
}

impl SignatureVerificationAlgorithm for Algorithm {
    fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        let ok = match self.curve {
            Some(curve) => ecdsa_verify(curve, EcForm::Point(public_key), self.hash, message, signature),
            None => RsaPublicKey::from_pkcs1_der(public_key)
                .is_ok_and(|key| rsa_verify(&key, self.pss, self.hash, message, signature)),
        };
        if ok {
            Ok(())
        } else {
            Err(InvalidSignature)
        }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        match self.curve {
            None => alg_id::RSA_ENCRYPTION,
            Some(Curve::P256) => alg_id::ECDSA_P256,
            Some(Curve::P384) => alg_id::ECDSA_P384,
        }
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        match (self.curve.is_some(), self.pss, self.hash) {
            (true, _, Hash::Sha384) => alg_id::ECDSA_SHA384,
            (true, _, _) => alg_id::ECDSA_SHA256,
            (false, false, Hash::Sha384) => alg_id::RSA_PKCS1_SHA384,
            (false, false, Hash::Sha512) => alg_id::RSA_PKCS1_SHA512,
            (false, false, _) => alg_id::RSA_PKCS1_SHA256,
            (false, true, Hash::Sha384) => alg_id::RSA_PSS_SHA384,
            (false, true, Hash::Sha512) => alg_id::RSA_PSS_SHA512,
            (false, true, _) => alg_id::RSA_PSS_SHA256,
        }
    }
}

const fn algorithm(curve: Option<Curve>, pss: bool, hash: Hash) -> Algorithm {
    Algorithm { curve, pss, hash }
}

pub static ECDSA_P256_SHA256: Algorithm = algorithm(Some(Curve::P256), false, Hash::Sha256);
pub static ECDSA_P256_SHA384: Algorithm = algorithm(Some(Curve::P256), false, Hash::Sha384);
pub static ECDSA_P384_SHA256: Algorithm = algorithm(Some(Curve::P384), false, Hash::Sha256);
pub static ECDSA_P384_SHA384: Algorithm = algorithm(Some(Curve::P384), false, Hash::Sha384);
pub static RSA_PKCS1_SHA256: Algorithm = algorithm(None, false, Hash::Sha256);
pub static RSA_PKCS1_SHA384: Algorithm = algorithm(None, false, Hash::Sha384);
pub static RSA_PKCS1_SHA512: Algorithm = algorithm(None, false, Hash::Sha512);
pub static RSA_PSS_SHA256: Algorithm = algorithm(None, true, Hash::Sha256);
pub static RSA_PSS_SHA384: Algorithm = algorithm(None, true, Hash::Sha384);
pub static RSA_PSS_SHA512: Algorithm = algorithm(None, true, Hash::Sha512);

/// What certificates in a chain may be signed with: RSA (PKCS#1 v1.5 and PSS) and ECDSA on
/// P-256 / P-384, each with SHA-256, SHA-384 or (RSA only) SHA-512. No SHA-1.
pub static ALGORITHMS: [&dyn SignatureVerificationAlgorithm; 10] = [
    &ECDSA_P256_SHA256,
    &ECDSA_P256_SHA384,
    &ECDSA_P384_SHA256,
    &ECDSA_P384_SHA384,
    &RSA_PKCS1_SHA256,
    &RSA_PKCS1_SHA384,
    &RSA_PKCS1_SHA512,
    &RSA_PSS_SHA256,
    &RSA_PSS_SHA384,
    &RSA_PSS_SHA512,
];
