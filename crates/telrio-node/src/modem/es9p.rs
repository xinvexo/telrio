//! GSMA SGP.22 `ES9+` HTTPS transport: TLS 1.2/1.3 record protection, WebPKI + GSMA Root CI
//! X.509 certificate verification (using `rustls-webpki`, [`crate::modem::tlv`], and
//! `telrio_tls::verify` directly without a second X.509 library), SSRF filtering, and HTTP/1.1
//! JSON requests over [`telrio_tls::https::HttpConn`].

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use base64ct::{Base64, Encoding};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::cipher::{
    make_tls12_aad, AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, KeyBlockShape,
    MessageDecrypter, MessageEncrypter, Nonce, OutboundOpaqueMessage, OutboundPlainMessage,
    PrefixedPayload, Tls12AeadAlgorithm, UnsupportedOperationError, NONCE_LEN,
};
use rustls::crypto::tls12::PrfUsingHmac;
use rustls::crypto::{CipherSuiteCommon, CryptoProvider, KeyExchangeAlgorithm, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, IpAddr as PkiIpAddr, ServerName, UnixTime};
use rustls::{
    CipherSuite, ClientConfig, ConnectionTrafficSecrets, DigitallySignedStruct, Error,
    PeerMisbehaved, RootCertStore, SignatureScheme, SupportedCipherSuite, Tls12CipherSuite,
};
use telrio_proto::gcm::{Gcm, TAG_LEN};
use telrio_proto::release::UpdateFailure;
use telrio_tls::https::{HttpConn, HttpsUrl, CONNECT_TIMEOUT, READ_TIMEOUT};
use telrio_tls::verify;
use telrio_tls::{extra_roots, socks5_connect, SHA256_HASH, SHA256_HMAC};
use tokio::net::{lookup_host, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::modem::tlv;

/// Hard upper bound on any `ES9+` response body (real BoundProfilePackages are 20–250 KiB).
pub const MAX_ES9P_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Network options for `ES9+` HTTPS requests to carrier SM-DP+ servers.
#[derive(Clone, Debug, Default)]
pub struct Es9pNet {
    pub socks5: Option<(String, u16)>,
    pub allow_private_ip: bool,
}

/* ------------------------------------------------------------------ TLS 1.2 + 1.3 Provider */

static ES9P_SIGNATURES: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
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
        (SignatureScheme::RSA_PKCS1_SHA256, &[&verify::RSA_PKCS1_SHA256]),
        (SignatureScheme::RSA_PKCS1_SHA384, &[&verify::RSA_PKCS1_SHA384]),
        (SignatureScheme::RSA_PKCS1_SHA512, &[&verify::RSA_PKCS1_SHA512]),
    ],
};

static TLS12_ECDSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
];

static TLS12_RSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

static TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            hash_provider: &SHA256_HASH,
            confidentiality_limit: 1 << 24,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_ECDSA_SCHEMES,
        aead_alg: &Aes128GcmTls12,
        prf_provider: &PrfUsingHmac(&SHA256_HMAC),
    });

static TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            hash_provider: &SHA256_HASH,
            confidentiality_limit: 1 << 24,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_RSA_SCHEMES,
        aead_alg: &Aes128GcmTls12,
        prf_provider: &PrfUsingHmac(&SHA256_HMAC),
    });

fn es9p_provider() -> CryptoProvider {
    let mut p = telrio_tls::provider();
    p.cipher_suites.push(TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
    p.cipher_suites.push(TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
    p.signature_verification_algorithms = ES9P_SIGNATURES;
    p
}

const TLS12_EXPLICIT_NONCE_LEN: usize = 8;
const TLS12_GCM_OVERHEAD: usize = TLS12_EXPLICIT_NONCE_LEN + TAG_LEN;
const TLS12_MAX_FRAGMENT_LEN: usize = 16_384;

struct Aes128GcmTls12;

fn tls12_gcm_iv(write_iv: &[u8], explicit: &[u8]) -> Iv {
    let mut iv = [0u8; NONCE_LEN];
    iv[..4].copy_from_slice(write_iv);
    iv[4..].copy_from_slice(explicit);
    Iv::new(iv)
}

impl Tls12AeadAlgorithm for Aes128GcmTls12 {
    fn encrypter(&self, key: AeadKey, write_iv: &[u8], explicit: &[u8]) -> Box<dyn MessageEncrypter> {
        let key: &[u8; 16] = key.as_ref().try_into().expect("16-byte AES-128 key");
        Box::new(Tls12RecordEncrypter {
            gcm: Gcm::new(key),
            iv: tls12_gcm_iv(write_iv, explicit),
        })
    }

    fn decrypter(&self, key: AeadKey, dec_iv: &[u8]) -> Box<dyn MessageDecrypter> {
        let key: &[u8; 16] = key.as_ref().try_into().expect("16-byte AES-128 key");
        let mut salt = [0u8; 4];
        salt.copy_from_slice(dec_iv);
        Box::new(Tls12RecordDecrypter {
            gcm: Gcm::new(key),
            salt,
        })
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: 16,
            fixed_iv_len: 4,
            explicit_nonce_len: TLS12_EXPLICIT_NONCE_LEN,
        }
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        write_iv: &[u8],
        explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Aes128Gcm {
            key,
            iv: tls12_gcm_iv(write_iv, explicit),
        })
    }
}

struct Tls12RecordEncrypter {
    gcm: Gcm,
    iv: Iv,
}

impl MessageEncrypter for Tls12RecordEncrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let nonce = Nonce::new(&self.iv, seq).0;
        let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len());
        let mut body = Vec::with_capacity(msg.payload.len() + TAG_LEN);
        msg.payload.copy_to_vec(&mut body);
        self.gcm.seal(&nonce, &aad, &mut body);

        let mut payload = PrefixedPayload::with_capacity(TLS12_EXPLICIT_NONCE_LEN + body.len());
        payload.extend_from_slice(&nonce[4..]);
        payload.extend_from_slice(&body);
        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        TLS12_EXPLICIT_NONCE_LEN + payload_len + TAG_LEN
    }
}

struct Tls12RecordDecrypter {
    gcm: Gcm,
    salt: [u8; 4],
}

impl MessageDecrypter for Tls12RecordDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        if msg.payload.len() < TLS12_GCM_OVERHEAD {
            return Err(Error::DecryptError);
        }
        let expected_len = msg.payload.len() - TLS12_GCM_OVERHEAD;
        if expected_len > TLS12_MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..4].copy_from_slice(&self.salt);
        nonce[4..].copy_from_slice(&msg.payload[..TLS12_EXPLICIT_NONCE_LEN]);
        let aad = make_tls12_aad(seq, msg.typ, msg.version, expected_len);

        let plain_len = self
            .gcm
            .open_in_place(&nonce, &aad, &mut msg.payload[TLS12_EXPLICIT_NONCE_LEN..])
            .ok_or(Error::DecryptError)?;
        msg.payload
            .copy_within(TLS12_EXPLICIT_NONCE_LEN..TLS12_EXPLICIT_NONCE_LEN + plain_len, 0);
        msg.payload.truncate(plain_len);
        Ok(msg.into_plain_message())
    }
}

/* ------------------------------------------------------------------ GSMA Root CIs & Verifier */

struct GsmaCiEntry {
    key_id: [u8; 20],
    production: bool,
    der_b64: &'static str,
}

static GSMA_ROOT_CIS: &[GsmaCiEntry] = &[
    // GSM Association - RSP2 Root CI1 (DigiCert, SGP.22 v2/v3)
    GsmaCiEntry {
        key_id: [0x81, 0x37, 0x0f, 0x51, 0x25, 0xd0, 0xb1, 0xd4, 0x08, 0xd4, 0xc3, 0xb2, 0x32, 0xe6, 0xd2, 0x5e, 0x79, 0x5b, 0xeb, 0xfb],
        production: true,
        der_b64: "MIICSTCCAe+gAwIBAgIQbmhWeneg7nyF7hg5Y9+qejAKBggqhkjOPQQDAjBEMRgwFgYDVQQKEw9HU00gQXNzb2NpYXRpb24xKDAmBgNVBAMTH0dTTSBBc3NvY2lhdGlvbiAtIFJTUDIgUm9vdCBDSTEwIBcNMTcwMjIyMDAwMDAwWhgPMjA1MjAyMjEyMzU5NTlaMEQxGDAWBgNVBAoTD0dTTSBBc3NvY2lhdGlvbjEoMCYGA1UEAxMfR1NNIEFzc29jaWF0aW9uIC0gUlNQMiBSb290IENJMTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABJ1qutL0HCMX52GJ6/jeibsAqZfULWj/X10p/Min6seZN+hf5llovbCNuB2nunLz+O8UD0SUCBUVo8e6n9X1TuajgcAwgb0wDgYDVR0PAQH/BAQDAgEGMA8GA1UdEwEB/wQFMAMBAf8wEwYDVR0RBAwwCogIKwYBBAGC6WAwFwYDVR0gAQH/BA0wCzAJBgdngRIBAgEAME0GA1UdHwRGMEQwQqBAoD6GPGh0dHA6Ly9nc21hLWNybC5zeW1hdXRoLmNvbS9vZmZsaW5lY2EvZ3NtYS1yc3AyLXJvb3QtY2kxLmNybDAdBgNVHQ4EFgQUgTcPUSXQsdQI1MOyMubSXnlb6/swCgYIKoZIzj0EAwIDSAAwRQIgIJdYsOMFWziPK7l8nh5mu0qiRiVf25oa9ullG/OIASwCIQDqCmDrYf+GziHXBOiwJwnBaeBOaFsiLzIEOaUuZwdNUw==",
    },
    // OISTE GSMA CI G1 (WISeKey, SGP.22 v3)
    GsmaCiEntry {
        key_id: [0x4c, 0x27, 0x96, 0x7a, 0xd2, 0x0c, 0x14, 0xb3, 0x91, 0xe9, 0x60, 0x1e, 0x41, 0xe6, 0x04, 0xad, 0x57, 0xc0, 0x22, 0x2f],
        production: true,
        der_b64: "MIIB9zCCAZ2gAwIBAgIUSpBSCCDYPOEG/IFHUCKpZ2pIAQMwCgYIKoZIzj0EAwIwQzELMAkGA1UEBhMCQ0gxGTAXBgNVBAoMEE9JU1RFIEZvdW5kYXRpb24xGTAXBgNVBAMMEE9JU1RFIEdTTUEgQ0kgRzEwIBcNMjQwMTE2MjMxNzM5WhgPMjA1OTAxMDcyMzE3MzhaMEMxCzAJBgNVBAYTAkNIMRkwFwYDVQQKDBBPSVNURSBGb3VuZGF0aW9uMRkwFwYDVQQDDBBPSVNURSBHU01BIENJIEcxMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEvZ3s3PFC4NgrCcCMmHJ6DJ66uzAHuLcvjJnOn+TtBNThS7YHLDyHCa2v7D+zTP+XTtgqgcLoB56Gha9EQQQ4xKNtMGswDwYDVR0TAQH/BAUwAwEB/zAQBgNVHREECTAHiAVghXQFDjAXBgNVHSABAf8EDTALMAkGB2eBEgECAQAwHQYDVR0OBBYEFEwnlnrSDBSzkelgHkHmBK1XwCIvMA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNIADBFAiBVcywTj017jKpAQ+gwy4MqK2hQvzve6lkvQkgSP6ykHwIhAI0KFwCDjnPbmcJsG41hUrWNlf+IcrMvFuYii0DasBNi",
    },
    // Entrust eSIM Certification Authority
    GsmaCiEntry {
        key_id: [0x16, 0x70, 0x4b, 0x7f, 0x35, 0x1e, 0x36, 0x07, 0xf1, 0x8c, 0x4b, 0x70, 0x00, 0x5c, 0x3a, 0x00, 0x3d, 0xfd, 0x41, 0x4a],
        production: true,
        der_b64: "MIIC6DCCAo2gAwIBAgIRAIy4GT7M5nHsAAAAAFgsinowCgYIKoZIzj0EAwIwgbkxCzAJBgNVBAYTAlVTMRYwFAYDVQQKEw1FbnRydXN0LCBJbmMuMSgwJgYDVQQLEx9TZWUgd3d3LmVudHJ1c3QubmV0L2xlZ2FsLXRlcm1zMTkwNwYDVQQLEzAoYykgMjAxNiBFbnRydXN0LCBJbmMuIC0gZm9yIGF1dGhvcml6ZWQgdXNlIG9ubHkxLTArBgNVBAMTJEVudHJ1c3QgZVNJTSBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTAgFw0xNjExMTYxNjA0MDJaGA8yMDUxMTAxNjE2MzQwMlowgbkxCzAJBgNVBAYTAlVTMRYwFAYDVQQKEw1FbnRydXN0LCBJbmMuMSgwJgYDVQQLEx9TZWUgd3d3LmVudHJ1c3QubmV0L2xlZ2FsLXRlcm1zMTkwNwYDVQQLEzAoYykgMjAxNiBFbnRydXN0LCBJbmMuIC0gZm9yIGF1dGhvcml6ZWQgdXNlIG9ubHkxLTArBgNVBAMTJEVudHJ1c3QgZVNJTSBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABAdzwGHeQ1Wb2f4DmHTByR5/IWL3JugQ1U3908a++bHdlt+TTA7K4c5cYZ+51Yz/hg/bacxguPDh9uQUK6Wg3a6jcjBwMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMBcGA1UdIAEB/wQNMAswCQYHZ4ESAQIBADAVBgNVHREEDjAMiApghkgBhvpsFAoAMB0GA1UdDgQWBBQWcEt/NR42B/GMS3AAXDoAPf1BSjAKBggqhkjOPQQDAgNJADBGAiEAspjXMvaBZyAg86Z0AAtT0yBRAi1EyaAfNz9kDJeAE04CIQC3efj8ATL7/tDBOhANy3cK8PS/1NIlu9vqMLCZsZvJ0Q==",
    },
    // Symantec RSP Root CA (used by Google `prod.smdp-plus.rsp.goog`)
    GsmaCiEntry {
        key_id: [0x66, 0x5a, 0x14, 0x33, 0xd6, 0x7c, 0x1a, 0x2c, 0x5d, 0xb8, 0xb5, 0x2c, 0x96, 0x7f, 0x10, 0xa0, 0x57, 0xba, 0x5c, 0xb2],
        production: true,
        der_b64: "MIICkDCCAjagAwIBAgIQPfCO5OYL+cdbbx2ETDO7DDAKBggqhkjOPQQDAjBoMR0wGwYDVQQKExRTeW1hbnRlYyBDb3Jwb3JhdGlvbjFHMEUGA1UEAxM+U3ltYW50ZWMgQ29ycG9yYXRpb24gUlNQIFRlc3QgUm9vdCBDQSAtIEZvciBUZXN0IFB1cnBvc2VzIE9ubHkwHhcNMTcwNzExMDAwMDAwWhcNNDkxMjMxMjM1OTU5WjBoMR0wGwYDVQQKExRTeW1hbnRlYyBDb3Jwb3JhdGlvbjFHMEUGA1UEAxM+U3ltYW50ZWMgQ29ycG9yYXRpb24gUlNQIFRlc3QgUm9vdCBDQSAtIEZvciBUZXN0IFB1cnBvc2VzIE9ubHkwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQlbEYt9PTmdWcaX5WC68SYTFyZcbBNvFpJW6bZQpERlMIAuzEpgscbTDccHtNpDqJwMqZXCO7ebCmRLyI6jqe3o4HBMIG+MA4GA1UdDwEB/wQEAwIBBjAPBgNVHRMBAf8EBTADAQH/MBcGA1UdIAEB/wQNMAswCQYHZ4ESAQIBADBPBgNVHR8ESDBGMESgQqBAhj5odHRwOi8vcGtpLWNybC5zeW1hdXRoLmNvbS9TeW1hbnRlY1JTUFRlc3RSb290Q0EvTGF0ZXN0Q1JMLmNybDASBgNVHREECzAJiAcrBgEEAYMJMB0GA1UdDgQWBBRmWhQz1nwaLF24tSyWfxCgV7pcsjAKBggqhkjOPQQDAgNIADBFAiAQ1quTqcexvDnKvmAkqoQP09QMXAXxlCyma82NtrYqUQIhAP/W6pRamBGhSliV+EancgbZj+VoOkKdj0o7sP/cKdhZ",
    },
    // GSMA Test CI (SGP.26 v1, NIST P-256)
    GsmaCiEntry {
        key_id: [0xf5, 0x41, 0x72, 0xbd, 0xf9, 0x8a, 0x95, 0xd6, 0x5c, 0xbe, 0xb8, 0x8a, 0x38, 0xa1, 0xc1, 0x1d, 0x80, 0x0a, 0x85, 0xc3],
        production: false,
        der_b64: "MIICVjCCAfugAwIBAgIJALh086v6bETTMAoGCCqGSM49BAMCMEkxFTATBgNVBAMMDEdTTUEgVGVzdCBDSTERMA8GA1UECwwIVEVTVENFUlQxEDAOBgNVBAoMB1JTUFRFU1QxCzAJBgNVBAYTAklUMCAXDTE3MDIwMTE1Mzk0MloYDzIwNTIwMjAxMTUzOTQyWjBJMRUwEwYDVQQDDAxHU01BIFRlc3QgQ0kxETAPBgNVBAsMCFRFU1RDRVJUMRAwDgYDVQQKDAdSU1BURVNUMQswCQYDVQQGEwJJVDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABJQGV6Zz3CiPidUuqKR3BJknkfnDSwA25jPi0MupRU1l2zLrF5gXmdLyQ4juK5XBCUVGyXkBzq66llCRmi4g0imjgckwgcYwHQYDVR0OBBYEFPVBcr35ipXWXL64ijihwR2ACoXDMA8GA1UdEwEB/wQFMAMBAf8wFwYDVR0gAQH/BA0wCzAJBgdngRIBAgEAMA4GA1UdDwEB/wQEAwIBBjAOBgNVHREEBzAFiAOINwEwWwYDVR0fBFQwUjAnoCWgI4YhaHR0cDovL2NpLnRlc3QuZ3NtYS5jb20vQ1JMLUEuY3JsMCegJaAjhiFodHRwOi8vY2kudGVzdC5nc21hLmNvbS9DUkwtQi5jcmwwCgYIKoZIzj0EAwIDSQAwRgIhAJHyUclxU7nPhTeadItXKkloUkVWxH8z62l7VZEswPLSAiEA3OSec/NJ7NBZEO+d9raahnq/OJ3Ia4QRtN/hlpFQ9fk=",
    },
    // GSMA Test CI (SGP.26 v3, NIST P-256)
    GsmaCiEntry {
        key_id: [0x34, 0xee, 0xcf, 0x13, 0x15, 0x65, 0x18, 0xd4, 0x8d, 0x30, 0xbd, 0xf0, 0x68, 0x53, 0x40, 0x4d, 0x11, 0x5f, 0x95, 0x5d],
        production: false,
        der_b64: "MIIB4zCCAYqgAwIBAgIBADAKBggqhkjOPQQDAjBEMRAwDgYDVQQDDAdUZXN0IENJMREwDwYDVQQLDAhURVNUQ0VSVDEQMA4GA1UECgwHUlNQVEVTVDELMAkGA1UEBhMCSVQwIBcNMjMwNTMxMTI1MDI4WhgPMjA1ODA1MzAxMjUwMjhaMEQxEDAOBgNVBAMMB1Rlc3QgQ0kxETAPBgNVBAsMCFRFU1RDRVJUMRAwDgYDVQQKDAdSU1BURVNUMQswCQYDVQQGEwJJVDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABLlQW4kHaMJSrAK4nVKjGIgKWYxick+Y1x0MKO/Bsb3+KxMdnAObkPZjLosKlKCnH2bHUHhqRyDDSc2Y9+wB6A6jazBpMB0GA1UdDgQWBBQ07s8TFWUY1I0wvfBoU0BNEV+VXTAOBgNVHQ8BAf8EBAMCAQYwFwYDVR0gAQH/BA0wCzAJBgdngRIBAgEAMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0RBAcwBYgDiDcBMAoGCCqGSM49BAMCA0cAMEQCIEuYVB+bwdn5Z6sLeKFS07FnvHY03QqDm8XYxdjDAxZuAiBneNr+fBYeqDulQWfrGXFLDTbsFBENNdDjjvcHgHpATQ==",
    },
];

/// Build an HTTP/1.1 TLS 1.2/1.3 connector for GSMA `ES9+` requests.
pub fn es9p_connector(ci_key_ids: &[[u8; 20]]) -> TlsConnector {
    let provider = Arc::new(es9p_provider());
    let mut webpki_store = RootCertStore::empty();
    webpki_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let extras = extra_roots();
    for extra in &extras {
        let _ = webpki_store.add(extra.clone());
    }
    let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(webpki_store), provider.clone())
        .build()
        .expect("WebPKI roots build a verifier");

    let mut gsma_roots: Vec<CertificateDer<'static>> = GSMA_ROOT_CIS
        .iter()
        .filter(|e| e.production || ci_key_ids.contains(&e.key_id))
        .map(|e| CertificateDer::from(Base64::decode_vec(e.der_b64).expect("valid GSMA CI DER")))
        .collect();
    gsma_roots.extend(extras);

    let verifier = Arc::new(Es9pVerifier { webpki, gsma_roots });
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("the ES9+ provider speaks TLS 1.3 and TLS 1.2")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(config))
}

#[derive(Debug)]
struct Es9pVerifier {
    webpki: Arc<WebPkiServerVerifier>,
    gsma_roots: Vec<CertificateDer<'static>>,
}

impl ServerCertVerifier for Es9pVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if let Ok(ok) =
            self.webpki
                .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        {
            return Ok(ok);
        }
        verify_gsma_chain(end_entity, intermediates, server_name, now, &self.gsma_roots)
            .map(|()| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_handshake_signature(message, cert, dss, false)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_handshake_signature(message, cert, dss, true)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ES9P_SIGNATURES.supported_schemes()
    }
}

fn verify_handshake_signature(
    message: &[u8],
    cert_der: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
    tls13: bool,
) -> Result<HandshakeSignatureValid, Error> {
    if tls13
        && matches!(
            dss.scheme,
            SignatureScheme::RSA_PKCS1_SHA256
                | SignatureScheme::RSA_PKCS1_SHA384
                | SignatureScheme::RSA_PKCS1_SHA512
        )
    {
        return Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
    }
    let &(_, algs) = ES9P_SIGNATURES
        .mapping
        .iter()
        .find(|(scheme, _)| *scheme == dss.scheme)
        .ok_or(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme)?;
    let parsed = ParsedCert::parse(cert_der)
        .ok_or(Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    for alg in if tls13 { &algs[..1] } else { algs } {
        if alg
            .verify_signature(parsed.pubkey_bytes, message, dss.signature())
            .is_ok()
        {
            return Ok(HandshakeSignatureValid::assertion());
        }
    }
    Err(Error::InvalidCertificate(
        rustls::CertificateError::BadSignature,
    ))
}

/* ------------------------------------------------------------------ Pure-DER GSMA X.509 Validator */

const OID_SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1D, 0x0E];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
const OID_CERT_POLICIES: &[u8] = &[0x55, 0x1D, 0x20];
const OID_AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1D, 0x23];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25];
const OID_KP_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

fn cert_err(kind: rustls::CertificateError) -> Error {
    Error::InvalidCertificate(kind)
}

struct ParsedCert<'a> {
    tbs_raw: &'a [u8],
    sig_alg_val: &'a [u8],
    sig_bytes: &'a [u8],
    issuer_raw: &'a [u8],
    subject_raw: &'a [u8],
    not_before: u64,
    not_after: u64,
    spki_alg_val: &'a [u8],
    pubkey_bytes: &'a [u8],
    extensions_seq: Option<&'a [u8]>,
}

impl<'a> ParsedCert<'a> {
    fn parse(der: &'a [u8]) -> Option<Self> {
        let seq = tlv::single(der, &[0x30])?;
        let tbs = tlv::next(seq).filter(|t| t.tag == [0x30])?;
        let outer_sig = tlv::next(tbs.rest).filter(|t| t.tag == [0x30])?;
        let sig_bits = tlv::next(outer_sig.rest)
            .filter(|t| t.tag == [0x03] && t.rest.is_empty() && t.value.first() == Some(&0))?;

        let ver = tlv::next(tbs.value)
            .filter(|t| t.tag == [0xA0] && t.value == [0x02, 0x01, 0x02])?;
        let serial = tlv::next(ver.rest).filter(|t| t.tag == [0x02])?;
        let inner_sig = tlv::next(serial.rest)
            .filter(|t| t.tag == [0x30] && t.raw == outer_sig.raw)?;
        let issuer = tlv::next(inner_sig.rest).filter(|t| t.tag == [0x30])?;
        let validity = tlv::next(issuer.rest).filter(|t| t.tag == [0x30])?;
        let t0 = tlv::next(validity.value)?;
        let t1 = tlv::next(t0.rest).filter(|t| t.rest.is_empty())?;
        let not_before = parse_asn1_time(t0.tag, t0.value)?;
        let not_after = parse_asn1_time(t1.tag, t1.value)?;

        let subject = tlv::next(validity.rest).filter(|t| t.tag == [0x30])?;
        let spki = tlv::next(subject.rest).filter(|t| t.tag == [0x30])?;
        let spki_alg = tlv::next(spki.value).filter(|t| t.tag == [0x30])?;
        let spki_pk = tlv::next(spki_alg.rest)
            .filter(|t| t.tag == [0x03] && t.rest.is_empty() && t.value.first() == Some(&0))?;

        let mut tail = spki.rest;
        let mut extensions_seq = None;
        while !tail.is_empty() {
            let field = tlv::next(tail)?;
            tail = field.rest;
            if field.tag == [0xA3] {
                if !tail.is_empty() {
                    return None;
                }
                extensions_seq = Some(tlv::single(field.value, &[0x30])?);
            } else if field.tag != [0x81] && field.tag != [0x82] {
                return None;
            }
        }

        Some(Self {
            tbs_raw: tbs.raw,
            sig_alg_val: outer_sig.value,
            sig_bytes: &sig_bits.value[1..],
            issuer_raw: issuer.raw,
            subject_raw: subject.raw,
            not_before,
            not_after,
            spki_alg_val: spki_alg.value,
            pubkey_bytes: &spki_pk.value[1..],
            extensions_seq,
        })
    }

    fn verify_signed_by(&self, issuer: &Self) -> bool {
        verify::ALGORITHMS.iter().any(|alg| {
            alg.public_key_alg_id().as_ref() == issuer.spki_alg_val
                && alg.signature_alg_id().as_ref() == self.sig_alg_val
                && alg
                    .verify_signature(issuer.pubkey_bytes, self.tbs_raw, self.sig_bytes)
                    .is_ok()
        })
    }
}

fn parse_two_digits(pair: &[u8]) -> Option<u32> {
    if pair.len() != 2 || !pair[0].is_ascii_digit() || !pair[1].is_ascii_digit() {
        return None;
    }
    Some(u32::from(pair[0] - b'0') * 10 + u32::from(pair[1] - b'0'))
}

fn parse_asn1_time(tag: &[u8], bytes: &[u8]) -> Option<u64> {
    let (year, rest) = match tag {
        // UTCTime: YYMMDDHHMMSSZ (RFC 5280 §4.1.2.5.1: 50..=99 -> 1950..=1999, 00..=49 -> 2000..=2049)
        [0x17] if bytes.len() == 13 && bytes[12] == b'Z' => {
            let yy = parse_two_digits(&bytes[0..2])?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &bytes[2..12])
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        [0x18] if bytes.len() == 15 && bytes[14] == b'Z' => {
            let y_hi = parse_two_digits(&bytes[0..2])?;
            let y_lo = parse_two_digits(&bytes[2..4])?;
            (y_hi * 100 + y_lo, &bytes[4..14])
        }
        _ => return None,
    };
    let month = parse_two_digits(&rest[0..2])?;
    let day = parse_two_digits(&rest[2..4])?;
    let hour = parse_two_digits(&rest[4..6])?;
    let min = parse_two_digits(&rest[6..8])?;
    let sec = parse_two_digits(&rest[8..10])?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 59
    {
        return None;
    }
    let y = i64::from(year) - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    let unix = days.checked_mul(86_400)?
        + i64::from(hour) * 3600
        + i64::from(min) * 60
        + i64::from(sec);
    u64::try_from(unix).ok()
}

fn check_validity_and_extensions<'a>(
    cert: &ParsedCert<'a>,
    now_secs: u64,
    depth: usize,
) -> Result<Option<&'a [u8]>, Error> {
    if now_secs < cert.not_before {
        return Err(cert_err(rustls::CertificateError::NotValidYet));
    }
    if now_secs > cert.not_after {
        return Err(cert_err(rustls::CertificateError::Expired));
    }

    let mut ku_bits: Option<u8> = None;
    let mut basic_constraints: Option<(bool, Option<usize>)> = None;
    let mut has_server_auth_eku: Option<bool> = None;
    let mut san_seq: Option<&'a [u8]> = None;

    if let Some(mut cursor) = cert.extensions_seq {
        while !cursor.is_empty() {
            let ext = tlv::next(cursor)
                .filter(|t| t.tag == [0x30])
                .ok_or(cert_err(rustls::CertificateError::BadEncoding))?;
            cursor = ext.rest;

            let oid = tlv::next(ext.value)
                .filter(|t| t.tag == [0x06])
                .ok_or(cert_err(rustls::CertificateError::BadEncoding))?;
            let after_oid = tlv::next(oid.rest)
                .ok_or(cert_err(rustls::CertificateError::BadEncoding))?;
            let (critical, val_tlv) = if after_oid.tag == [0x01] {
                if after_oid.value.len() != 1 {
                    return Err(cert_err(rustls::CertificateError::BadEncoding));
                }
                let v = tlv::next(after_oid.rest)
                    .ok_or(cert_err(rustls::CertificateError::BadEncoding))?;
                (after_oid.value[0] != 0x00, v)
            } else {
                (false, after_oid)
            };
            if val_tlv.tag != [0x04] || !val_tlv.rest.is_empty() {
                return Err(cert_err(rustls::CertificateError::BadEncoding));
            }

            match oid.value {
                OID_KEY_USAGE => {
                    let bits = tlv::single(val_tlv.value, &[0x03])
                        .filter(|b| b.len() >= 2 && b[0] <= 7)
                        .ok_or(cert_err(rustls::CertificateError::BadEncoding))?;
                    if ku_bits.replace(bits[1]).is_some() {
                        return Err(cert_err(rustls::CertificateError::BadEncoding));
                    }
                }
                OID_BASIC_CONSTRAINTS => {
                    let mut seq = tlv::single(val_tlv.value, &[0x30])
                        .ok_or(cert_err(rustls::CertificateError::BadEncoding))?;
                    let mut ca = false;
                    let mut path_len = None;
                    if !seq.is_empty() {
                        let first = tlv::next(seq)
                            .ok_or(cert_err(rustls::CertificateError::BadEncoding))?;
                        if first.tag == [0x01] {
                            if first.value.len() != 1 {
                                return Err(cert_err(rustls::CertificateError::BadEncoding));
                            }
                            ca = first.value[0] != 0x00;
                            seq = first.rest;
                        }
                    }
                    if !seq.is_empty() {
                        let pl = tlv::next(seq)
                            .filter(|t| t.tag == [0x02] && t.rest.is_empty())
                            .ok_or(cert_err(rustls::CertificateError::BadEncoding))?;
                        if pl.value.is_empty() || (pl.value[0] & 0x80) != 0 || pl.value.len() > 2 {
                            return Err(cert_err(rustls::CertificateError::BadEncoding));
                        }
                        let mut n = 0usize;
                        for &b in pl.value {
                            n = (n << 8) | usize::from(b);
                        }
                        path_len = Some(n);
                    }
                    if basic_constraints.replace((ca, path_len)).is_some() {
                        return Err(cert_err(rustls::CertificateError::BadEncoding));
                    }
                }
                OID_EXT_KEY_USAGE => {
                    let mut seq = tlv::single(val_tlv.value, &[0x30])
                        .ok_or(cert_err(rustls::CertificateError::BadEncoding))?;
                    let mut found = false;
                    while !seq.is_empty() {
                        let kp = tlv::next(seq)
                            .filter(|t| t.tag == [0x06])
                            .ok_or(cert_err(rustls::CertificateError::BadEncoding))?;
                        seq = kp.rest;
                        if kp.value == OID_KP_SERVER_AUTH {
                            found = true;
                        }
                    }
                    if has_server_auth_eku.replace(found).is_some() {
                        return Err(cert_err(rustls::CertificateError::BadEncoding));
                    }
                }
                OID_SUBJECT_ALT_NAME => {
                    let seq = tlv::single(val_tlv.value, &[0x30])
                        .ok_or(cert_err(rustls::CertificateError::BadEncoding))?;
                    if san_seq.replace(seq).is_some() {
                        return Err(cert_err(rustls::CertificateError::BadEncoding));
                    }
                }
                OID_CERT_POLICIES | OID_SUBJECT_KEY_ID | OID_AUTHORITY_KEY_ID => {}
                _ if critical => {
                    return Err(cert_err(rustls::CertificateError::UnknownIssuer));
                }
                _ => {}
            }
        }
    }

    if depth == 0 {
        if let Some(b0) = ku_bits {
            // digitalSignature (0x80) or keyEncipherment (0x20)
            if (b0 & 0xA0) == 0 {
                return Err(cert_err(rustls::CertificateError::InvalidPurpose));
            }
        }
        if has_server_auth_eku == Some(false) {
            return Err(cert_err(rustls::CertificateError::InvalidPurpose));
        }
    } else {
        let Some((true, path_len)) = basic_constraints else {
            return Err(cert_err(rustls::CertificateError::UnknownIssuer));
        };
        if path_len.is_some_and(|max| max < depth - 1) {
            return Err(cert_err(rustls::CertificateError::UnknownIssuer));
        }
        if let Some(b0) = ku_bits {
            // keyCertSign (0x04)
            if (b0 & 0x04) == 0 {
                return Err(cert_err(rustls::CertificateError::InvalidPurpose));
            }
        }
    }
    Ok(san_seq)
}

fn dns_pattern_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || pattern.is_empty() {
        return false;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        // RFC 6125 §6.4.3: wildcard matches exactly one leftmost label, and suffix must have >= 2 labels.
        if !suffix.contains('.') {
            return false;
        }
        let Some((left, rest)) = host.split_once('.') else {
            return false;
        };
        !left.is_empty() && rest == suffix
    } else {
        pattern == host
    }
}

fn check_server_name(san_seq: Option<&[u8]>, server_name: &ServerName<'_>) -> Result<(), Error> {
    let Some(mut cursor) = san_seq else {
        return Err(cert_err(rustls::CertificateError::NotValidForName));
    };
    while !cursor.is_empty() {
        let gn = tlv::next(cursor).ok_or(cert_err(rustls::CertificateError::BadEncoding))?;
        cursor = gn.rest;
        match (server_name, gn.tag) {
            (ServerName::DnsName(dns), [0x82]) => {
                if let Ok(pattern) = std::str::from_utf8(gn.value) {
                    if dns_pattern_matches(pattern, dns.as_ref()) {
                        return Ok(());
                    }
                }
            }
            (ServerName::IpAddress(ip), [0x87]) => {
                let want: &[u8] = match ip {
                    PkiIpAddr::V4(v4) => v4.as_ref(),
                    PkiIpAddr::V6(v6) => v6.as_ref(),
                };
                if gn.value == want {
                    return Ok(());
                }
            }
            _ => {}
        }
    }
    Err(cert_err(rustls::CertificateError::NotValidForName))
}

fn verify_gsma_chain(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    server_name: &ServerName<'_>,
    now: UnixTime,
    root_ders: &[CertificateDer<'static>],
) -> Result<(), Error> {
    if intermediates.len() > 6 {
        return Err(cert_err(rustls::CertificateError::UnknownIssuer));
    }
    let now_secs = now.as_secs();
    let roots: Vec<ParsedCert<'_>> = root_ders
        .iter()
        .filter_map(|der| ParsedCert::parse(der))
        .collect();

    let mut current = ParsedCert::parse(end_entity)
        .ok_or(cert_err(rustls::CertificateError::BadEncoding))?;
    let san_seq = check_validity_and_extensions(&current, now_secs, 0)?;
    check_server_name(san_seq, server_name)?;

    let issued_by_root = |c: &ParsedCert<'_>| {
        roots.iter().any(|r| {
            r.subject_raw == c.issuer_raw
                && now_secs >= r.not_before
                && now_secs <= r.not_after
                && c.verify_signed_by(r)
        })
    };
    let parsed_intermediates: Vec<ParsedCert<'_>> = intermediates
        .iter()
        .map(|der| ParsedCert::parse(der).ok_or(cert_err(rustls::CertificateError::BadEncoding)))
        .collect::<Result<_, _>>()?;
    let mut used = [false; 6];

    for depth in 1..=parsed_intermediates.len() {
        if issued_by_root(&current) {
            return Ok(());
        }
        let Some((pos, _)) = parsed_intermediates.iter().enumerate().find(|(i, cand)| {
            !used[*i]
                && cand.subject_raw != cand.issuer_raw
                && cand.subject_raw == current.issuer_raw
                && current.verify_signed_by(cand)
        }) else {
            break;
        };
        used[pos] = true;
        check_validity_and_extensions(&parsed_intermediates[pos], now_secs, depth)?;
        current = ParsedCert::parse(&intermediates[pos])
            .ok_or(cert_err(rustls::CertificateError::BadEncoding))?;
    }
    if issued_by_root(&current) {
        Ok(())
    } else {
        Err(cert_err(rustls::CertificateError::UnknownIssuer))
    }
}

/* ------------------------------------------------------------------ ES9+ HTTP/1.1 Transport */

/// Execute one GSMA SGP.22 §6.5 `ES9+` `POST` request (`application/json`) and return
/// `(http_status, body_bytes)`.
pub async fn post_es9p(
    url: &str,
    json_body: &[u8],
    net: &Es9pNet,
    ci_key_ids: &[[u8; 20]],
) -> Result<(u16, Vec<u8>), String> {
    let at = HttpsUrl::parse(url).ok_or_else(|| "invalid SM-DP+ HTTPS URL".to_string())?;
    if !net.allow_private_ip && is_forbidden_host(&at.host) {
        return Err("SM-DP+ host resolves to a disallowed local or private address".into());
    }

    let connect = async {
        let tcp = match &net.socks5 {
            Some((h, p)) => socks5_connect((h.as_str(), *p), &at.host, at.port).await?,
            None => connect_public_tcp(&at.host, at.port, net.allow_private_ip).await?,
        };
        let _ = tcp.set_nodelay(true);
        let name = ServerName::try_from(at.host.clone()).map_err(io::Error::other)?;
        let tls = es9p_connector(ci_key_ids).connect(name, tcp).await?;
        let host_hdr = at.host_header();
        let head = format!(
            "POST {} HTTP/1.1\r\n\
             Host: {host_hdr}\r\n\
             User-Agent: gsma-rsp-lpad\r\n\
             X-Admin-Protocol: gsma/rsp/v2.2.0\r\n\
             Content-Type: application/json\r\n\
             Accept: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n",
            at.path,
            json_body.len()
        );
        HttpConn::send(tls, head.as_bytes(), json_body).await
    };

    let mut conn = timeout(CONNECT_TIMEOUT, connect)
        .await
        .map_err(|_| format!("{}: connection timed out", at.host))?
        .map_err(|e| format!("{}: {e}", at.host))?;

    // The SIM worker is occupied for the whole session. Bound total response time even
    // when the server sends small chunks just within the per-read idle limit.
    timeout(READ_TIMEOUT, async {
        let (status, headers) = conn.read_head().await.map_err(failure_msg)?;
        let mut out = Vec::new();
        if status != 204 {
            conn.read_body(&headers, MAX_ES9P_BODY_BYTES as u64, &mut |bytes| {
                out.extend_from_slice(bytes);
                Ok(())
            })
            .await
            .map_err(failure_msg)?;
        }
        Ok((status, out))
    })
    .await
    .map_err(|_| format!("{}: response timed out", at.host))?
}

fn failure_msg(err: UpdateFailure) -> String {
    match err {
        UpdateFailure::Unreachable(why) => why,
        other => format!("{other:?}"),
    }
}

/// True when `ip` is loopback, private, link-local, CGNAT, multicast, unspecified, or
/// documentation/benchmark space (preventing SSRF from untrusted activation codes).
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    fn bad_v4(v4: Ipv4Addr) -> bool {
        let o = v4.octets();
        v4.is_unspecified()
            || v4.is_loopback()
            || v4.is_private()
            || v4.is_link_local()
            || v4.is_multicast()
            || v4.is_broadcast()
            || v4.is_documentation()
            || (o[0] == 100 && (o[1] & 0xC0) == 64)
            || (o[0] == 198 && (o[1] & 0xFE) == 18)
    }

    match ip {
        IpAddr::V4(v4) => bad_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return bad_v4(mapped);
            }
            let s = v6.segments();
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (s[0] & 0xFE00) == 0xFC00
                || (s[0] & 0xFFC0) == 0xFE80
                || (s[0] == 0x2001 && s[1] == 0x0DB8)
        }
    }
}

fn is_forbidden_host(host: &str) -> bool {
    let h = host.trim_matches(['[', ']']).trim_end_matches('.');
    if h.eq_ignore_ascii_case("localhost") || h.ends_with(".localhost") || h.ends_with(".local") {
        return true;
    }
    h.parse::<IpAddr>().is_ok_and(is_non_public_ip)
}

async fn connect_public_tcp(host: &str, port: u16, allow_private: bool) -> io::Result<TcpStream> {
    let clean_host = host.trim_matches(['[', ']']);
    let addrs: Vec<SocketAddr> = lookup_host((clean_host, port)).await?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "SM-DP+ host did not resolve to any address",
        ));
    }
    if !allow_private && addrs.iter().any(|a| is_non_public_ip(a.ip())) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SM-DP+ host resolved to a non-public IP address",
        ));
    }
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("connection failed")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_gsma_root_cis_parse_and_self_verify_without_x509_cert() {
        for entry in GSMA_ROOT_CIS {
            let der = Base64::decode_vec(entry.der_b64).unwrap();
            let cert = ParsedCert::parse(&der).expect("GSMA Root CI must parse");
            assert!(
                cert.verify_signed_by(&cert),
                "GSMA Root CI {:02x?} failed self-signature verification",
                entry.key_id
            );
            assert!(cert.not_after > 2_400_000_000, "unexpected not_after {}", cert.not_after);
        }
    }

    #[test]
    fn asn1_time_parser_matches_known_unix_epochs() {
        assert_eq!(parse_asn1_time(&[0x17], b"170222000000Z"), Some(1_487_721_600));
        assert_eq!(parse_asn1_time(&[0x18], b"20520221235959Z"), Some(2_592_172_799));
    }

    #[test]
    fn wildcard_dns_and_non_public_ip_filter_enforce_boundaries() {
        assert!(dns_pattern_matches("*.gdsb.net", "cust-005-v4-prod-atl2.gdsb.net"));
        assert!(dns_pattern_matches("*.smdp-plus.rsp.goog", "prod.smdp-plus.rsp.goog"));
        assert!(!dns_pattern_matches("*.gdsb.net", "a.b.gdsb.net"));
        assert!(!dns_pattern_matches("*.gdsb.net", "gdsb.net"));
        assert!(!dns_pattern_matches("*.com", "example.com"));

        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.1.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            assert!(is_non_public_ip(blocked.parse().unwrap()), "{blocked}");
        }
        for public in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(!is_non_public_ip(public.parse().unwrap()), "{public}");
        }
        assert!(is_forbidden_host("localhost"));
        assert!(is_forbidden_host("router.local"));
        assert!(!is_forbidden_host("rsp.truphone.com"));
    }
}
