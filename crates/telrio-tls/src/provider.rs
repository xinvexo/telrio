//! A `rustls` crypto provider on the workspace's RustCrypto primitives (`sha2`, `hmac`, `p256`,
//! and AES-128-GCM from `telrio-proto`).

use hmac::{KeyInit, Mac};
use rustls::crypto::cipher::{
    make_tls13_aad, AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter,
    MessageEncrypter, Nonce, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
    Tls13AeadAlgorithm, UnsupportedOperationError,
};
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::crypto::{
    hash, hmac as tls_hmac, ActiveKeyExchange, CipherSuiteCommon, CryptoProvider, GetRandomFailed,
    KeyProvider, SecureRandom, SharedSecret, SupportedKxGroup, WebPkiSupportedAlgorithms,
};
use rustls::pki_types::PrivateKeyDer;
use rustls::{
    CipherSuite, ConnectionTrafficSecrets, ContentType, Error, NamedGroup, PeerMisbehaved,
    ProtocolVersion, SignatureScheme, SupportedCipherSuite, Tls13CipherSuite,
};
use sha2::{Digest, Sha256};
use telrio_proto::ecdh::EphemeralKey;
use telrio_proto::gcm::{Gcm, TAG_LEN};

use crate::verify;

/// The TLS 1.3 provider: pass it to `rustls::ClientConfig::builder_with_provider`.
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![TLS13_AES_128_GCM_SHA256],
        kx_groups: vec![&SecP256R1],
        signature_verification_algorithms: SIGNATURES,
        secure_random: &Primitives,
        key_provider: &Primitives,
    }
}

static SIGNATURES: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &verify::ALGORITHMS,
    mapping: &[
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[&verify::ECDSA_P256_SHA256, &verify::ECDSA_P384_SHA256],
        ),
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[&verify::ECDSA_P384_SHA384, &verify::ECDSA_P256_SHA384],
        ),
        (SignatureScheme::RSA_PSS_SHA256, &[&verify::RSA_PSS_SHA256]),
        (SignatureScheme::RSA_PSS_SHA384, &[&verify::RSA_PSS_SHA384]),
        (SignatureScheme::RSA_PSS_SHA512, &[&verify::RSA_PSS_SHA512]),
    ],
};

pub static SHA256_HASH: Sha256Hash = Sha256Hash;
pub static SHA256_HMAC: Sha256Hmac = Sha256Hmac;

static TLS13_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
            hash_provider: &SHA256_HASH,
            // AES-GCM is good for 2^24.5 full records under one key (RFC 8446 §5.5).
            confidentiality_limit: 1 << 24,
        },
        hkdf_provider: &HkdfUsingHmac(&SHA256_HMAC),
        aead_alg: &Aes128Gcm,
        quic: None,
    });

#[derive(Debug)]
struct Primitives;

impl SecureRandom for Primitives {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), GetRandomFailed> {
        telrio_proto::random::fill(bytes);
        Ok(())
    }
}

impl KeyProvider for Primitives {
    fn load_private_key(
        &self,
        _key: PrivateKeyDer<'static>,
    ) -> Result<std::sync::Arc<dyn rustls::sign::SigningKey>, Error> {
        Err(Error::General(
            "this provider signs nothing: it is for clients without certificates".into(),
        ))
    }
}

/* ------------------------------------------------------------------ SHA-256 and HMAC */

pub struct Sha256Hash;

impl hash::Hash for Sha256Hash {
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(Sha256Context(Sha256::new()))
    }

    fn hash(&self, data: &[u8]) -> hash::Output {
        hash::Output::new(&Sha256::digest(data))
    }

    fn output_len(&self) -> usize {
        32
    }

    fn algorithm(&self) -> hash::HashAlgorithm {
        hash::HashAlgorithm::SHA256
    }
}

struct Sha256Context(Sha256);

impl hash::Context for Sha256Context {
    fn fork_finish(&self) -> hash::Output {
        hash::Output::new(&self.0.clone().finalize())
    }

    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(Self(self.0.clone()))
    }

    fn finish(self: Box<Self>) -> hash::Output {
        hash::Output::new(&self.0.finalize())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

pub struct Sha256Hmac;

impl tls_hmac::Hmac for Sha256Hmac {
    fn with_key(&self, key: &[u8]) -> Box<dyn tls_hmac::Key> {
        Box::new(Sha256HmacKey(
            hmac::Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key size"),
        ))
    }

    fn hash_output_len(&self) -> usize {
        32
    }
}

struct Sha256HmacKey(hmac::Hmac<Sha256>);

impl tls_hmac::Key for Sha256HmacKey {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> tls_hmac::Tag {
        let mut mac = self.0.clone();
        mac.update(first);
        middle.iter().for_each(|part| mac.update(part));
        mac.update(last);
        tls_hmac::Tag::new(&mac.finalize().into_bytes())
    }

    fn tag_len(&self) -> usize {
        32
    }
}

/* ------------------------------------------------------------------ key exchange */

#[derive(Debug)]
struct SecP256R1;

impl SupportedKxGroup for SecP256R1 {
    fn name(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }

    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let key = EphemeralKey::generate();
        Ok(Box::new(P256Exchange {
            public: key.public(),
            key,
        }))
    }
}

struct P256Exchange {
    key: EphemeralKey,
    public: [u8; 65],
}

impl ActiveKeyExchange for P256Exchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let secret = self
            .key
            .shared_secret(peer_pub_key)
            .ok_or(PeerMisbehaved::InvalidKeyShare)?;
        Ok(SharedSecret::from(&secret[..]))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

/* ------------------------------------------------------------------ TLS 1.3 record protection */

struct Aes128Gcm;

impl Aes128Gcm {
    fn cipher(key: &AeadKey, iv: Iv) -> RecordCipher {
        let key: &[u8; 16] = key
            .as_ref()
            .try_into()
            .expect("rustls hands out keys of `key_len`");
        RecordCipher {
            gcm: Gcm::new(key),
            iv,
        }
    }
}

impl Tls13AeadAlgorithm for Aes128Gcm {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(Self::cipher(&key, iv))
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(Self::cipher(&key, iv))
    }

    fn key_len(&self) -> usize {
        16
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Aes128Gcm { key, iv })
    }
}

/// One direction's TLS 1.3 record protection (RFC 8446 §5.2): the plaintext is followed by its
/// content type, sealed with the per-record nonce, and the record header is the associated data.
struct RecordCipher {
    gcm: Gcm,
    iv: Iv,
}

impl MessageEncrypter for RecordCipher {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut record = Vec::with_capacity(total_len);
        msg.payload.copy_to_vec(&mut record);
        record.push(msg.typ.into());
        self.gcm.seal(
            &Nonce::new(&self.iv, seq).0,
            &make_tls13_aad(total_len),
            &mut record,
        );
        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_slice(&record);
        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

impl MessageDecrypter for RecordCipher {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &mut msg.payload;
        let aad = make_tls13_aad(payload.len());
        let plain_len = self
            .gcm
            .open_in_place(&Nonce::new(&self.iv, seq).0, &aad, payload)
            .ok_or(Error::DecryptError)?;
        payload.truncate(plain_len);
        msg.into_tls13_unpadded_message()
    }
}
