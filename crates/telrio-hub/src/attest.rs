//! Apple App Attest, as far as a push relay needs it: is this attestation the word of an
//! instance of the app, and is it about this client data?
//!
//! An iPhone makes a key in its Secure Enclave for one app, and Apple issues that key a
//! certificate into which what the app had to say then (`clientDataHash`) is sealed. The
//! certificate and what it is about are the attestation. It is judged here against Apple's
//! root alone: nothing is asked of Apple, so what is forged never reaches it.
//!
//! The checks are Apple's ("Validating apps that connect to your server"), in the order of
//! what they cost: the signatures come last, on what already says the right things.

use std::time::Duration;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, TrustAnchor, UnixTime};
use sha2::{Digest, Sha256};
use telrio_tls::verify::ALGORITHMS;

/// Apple App Attestation Root CA, as Apple publishes it
/// (<https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem>).
const APPLE_ROOT_PEM: &str = include_str!("attest/apple_root.pem");

/// The purpose Apple names in the certificate of an attested key (1.2.840.113635.100.4.24),
/// where it names one.
const EKU_APP_ATTEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x63, 0x64, 0x04, 0x18];
/// The extension of that certificate that holds the nonce (1.2.840.113635.100.8.2).
const OID_NONCE: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x63, 0x64, 0x08, 0x02];
/// A P-256 key's `SubjectPublicKeyInfo` up to its point, for a point that is written whole
/// (X9.62 uncompressed, 65 bytes).
const SPKI_P256: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE,
    0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Which of Apple's two environments a key was attested in, as its `aaguid` says: an app
/// signed for development, or one that was distributed.
const AAGUID_DEVELOPMENT: &[u8; 16] = b"appattestdevelop";
const AAGUID_PRODUCTION: &[u8; 16] = b"appattest\0\0\0\0\0\0\0";

/// Why an attestation is not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("not an attestation")]
    Malformed,
    #[error("of another app")]
    AnotherApp,
    #[error("of the other environment")]
    AnotherEnvironment,
    #[error("of a key that has been used")]
    UsedKey,
    #[error("its certificate is of another key")]
    AnotherKey,
    #[error("about something else")]
    AnotherStatement,
    #[error("not issued by Apple, or no longer valid")]
    Untrusted,
}

/// The judge of attestations for one app.
pub struct AppAttest {
    root: TrustAnchor<'static>,
    /// SHA-256 of the App ID (`<team>.<bundle>`): the `rpIdHash` of every key made for the app.
    app_id: [u8; 32],
}

impl AppAttest {
    pub fn new(team_id: &str, bundle_id: &str) -> Self {
        let root = CertificateDer::from_pem_slice(APPLE_ROOT_PEM.as_bytes()).expect("Apple's root is a certificate");
        Self::under(&root, team_id, bundle_id).expect("Apple's root is an authority")
    }

    /// For an app whose keys are attested under `root`, a DER certificate. Apple's is the one
    /// that counts: another is for a test to stand in for Apple with.
    pub fn under(root: &[u8], team_id: &str, bundle_id: &str) -> Option<Self> {
        let root = webpki::anchor_from_trusted_cert(&CertificateDer::from(root)).ok()?.to_owned();
        let app_id = Sha256::digest(format!("{}.{}", team_id.trim(), bundle_id.trim())).into();
        Some(Self { root, app_id })
    }

    /// Take `attestation` as the app's word for `client_data_hash` (what the app handed Apple
    /// under that name when it had the key attested), given in the environment `sandbox`
    /// names, or say why not. `now` is the time since the Unix epoch.
    pub fn verify(
        &self,
        attestation: &[u8],
        sandbox: bool,
        client_data_hash: &[u8],
        now: Duration,
    ) -> Result<(), Refused> {
        let Attestation { auth_data, x5c } = Attestation::parse(attestation).ok_or(Refused::Malformed)?;
        let [leaf, intermediates @ ..] = x5c.as_slice() else {
            return Err(Refused::Malformed);
        };

        // The authenticator data: whose key it is, where it was made, and that it is new.
        let key = AttestedKey::parse(auth_data).ok_or(Refused::Malformed)?;
        if key.rp_id_hash != self.app_id {
            return Err(Refused::AnotherApp);
        }
        if key.aaguid != if sandbox { AAGUID_DEVELOPMENT } else { AAGUID_PRODUCTION } {
            return Err(Refused::AnotherEnvironment);
        }
        if key.counter != 0 {
            return Err(Refused::UsedKey);
        }

        // The certificate: of that key, and with these data and this client data sealed in.
        let cert = webpki::EndEntityCert::try_from(leaf).map_err(|_| Refused::Malformed)?;
        let spki = cert.subject_public_key_info();
        let point = spki.strip_prefix(SPKI_P256).ok_or(Refused::Malformed)?;
        if Sha256::digest(point).as_slice() != key.credential_id {
            return Err(Refused::AnotherKey);
        }
        let nonce = Sha256::new().chain_update(auth_data).chain_update(client_data_hash).finalize();
        if sealed_nonce(leaf) != Some(nonce.as_slice()) {
            return Err(Refused::AnotherStatement);
        }

        // And Apple's signatures on it, as of now.
        cert.verify_for_usage(
            &ALGORITHMS,
            std::slice::from_ref(&self.root),
            intermediates,
            UnixTime::since_unix_epoch(now),
            webpki::KeyUsage::required_if_present(EKU_APP_ATTEST),
            None,
            None,
        )
        .map_err(|_| Refused::Untrusted)?;
        Ok(())
    }
}

/// The two parts of an attestation object that are judged. Its third, the receipt, is for
/// asking Apple about the device, which nothing here does.
struct Attestation<'a> {
    auth_data: &'a [u8],
    /// The key's certificate, then those between it and the root.
    x5c: Vec<CertificateDer<'a>>,
}

impl<'a> Attestation<'a> {
    /// `{ fmt: "apple-appattest", attStmt: { x5c: [bytes, ...], receipt: bytes }, authData: bytes }`
    fn parse(object: &'a [u8]) -> Option<Self> {
        let mut cbor = Cbor(object);
        let (mut apple, mut auth_data, mut x5c) = (false, None, Vec::new());
        for _ in 0..cbor.count(MAP)? {
            match cbor.text()? {
                "fmt" => apple = cbor.text()? == "apple-appattest",
                "authData" => auth_data = Some(cbor.bytes()?),
                "attStmt" => {
                    for _ in 0..cbor.count(MAP)? {
                        match cbor.text()? {
                            "x5c" => {
                                for _ in 0..cbor.count(ARRAY)? {
                                    x5c.push(CertificateDer::from(cbor.bytes()?));
                                }
                            }
                            _ => cbor.skip()?,
                        }
                    }
                }
                _ => cbor.skip()?,
            }
        }
        (apple && cbor.0.is_empty()).then_some(Self { auth_data: auth_data?, x5c })
    }
}

/// What the authenticator data say of the key (WebAuthn's layout): the fields up to the key
/// itself. The key and the extensions that follow it are covered by the nonce, and not read.
struct AttestedKey<'a> {
    rp_id_hash: &'a [u8],
    counter: u32,
    aaguid: &'a [u8],
    credential_id: &'a [u8],
}

impl<'a> AttestedKey<'a> {
    fn parse(auth_data: &'a [u8]) -> Option<Self> {
        let (rp_id_hash, rest) = auth_data.split_at_checked(32)?;
        let (_flags, rest) = rest.split_first()?;
        let (counter, rest) = rest.split_first_chunk::<4>()?;
        let (aaguid, rest) = rest.split_at_checked(16)?;
        let (id_len, rest) = rest.split_first_chunk::<2>()?;
        let (credential_id, _) = rest.split_at_checked(usize::from(u16::from_be_bytes(*id_len)))?;
        Some(Self { rp_id_hash, counter: u32::from_be_bytes(*counter), aaguid, credential_id })
    }
}

/// The nonce in a key's certificate: the one octet string of the `SEQUENCE` that is the value
/// of its extension `OID_NONCE`.
fn sealed_nonce(cert: &[u8]) -> Option<&[u8]> {
    let (0x30, cert, _) = der(cert)? else { return None };
    let (0x30, mut tbs, _) = der(cert)? else { return None };
    // The fields of `TBSCertificate` in turn: its extensions are the one tagged `[3]`.
    let extensions = loop {
        let (tag, field, rest) = der(tbs)?;
        if tag == 0xA3 {
            break field;
        }
        tbs = rest;
    };
    let (0x30, mut extensions, _) = der(extensions)? else { return None };
    loop {
        let (0x30, extension, rest) = der(extensions)? else { return None };
        extensions = rest;
        let (0x06, oid, mut extension) = der(extension)? else { return None };
        if oid != OID_NONCE {
            continue;
        }
        // `critical` may stand before the value.
        let value = loop {
            let (tag, field, rest) = der(extension)?;
            if tag == 0x04 {
                break field;
            }
            extension = rest;
        };
        let (0x30, value, _) = der(value)? else { return None };
        let (0xA1, value, _) = der(value)? else { return None };
        let (0x04, nonce, _) = der(value)? else { return None };
        return Some(nonce);
    }
}

/// The DER element `input` begins with: its tag, its contents, and what follows it.
fn der(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = match first {
        0..=0x7F => (usize::from(first), rest),
        0x81 => (usize::from(*rest.first()?), &rest[1..]),
        0x82 => (usize::from(u16::from_be_bytes(*rest.first_chunk()?)), &rest[2..]),
        _ => return None,
    };
    let (contents, rest) = rest.split_at_checked(len)?;
    Some((tag, contents, rest))
}

const BYTES: u8 = 2;
const TEXT: u8 = 3;
const ARRAY: u8 = 4;
const MAP: u8 = 5;

/// A reader of CBOR (RFC 8949) items of definite length, which is all an attestation is
/// made of.
struct Cbor<'a>(&'a [u8]);

impl<'a> Cbor<'a> {
    /// The next item's major type and argument.
    fn head(&mut self) -> Option<(u8, u64)> {
        let (&first, rest) = self.0.split_first()?;
        let width = match first & 0x1F {
            short @ 0..24 => {
                self.0 = rest;
                return Some((first >> 5, u64::from(short)));
            }
            long @ 24..28 => 1usize << (long - 24),
            _ => return None,
        };
        let (argument, rest) = rest.split_at_checked(width)?;
        self.0 = rest;
        Some((first >> 5, argument.iter().fold(0, |value, byte| value << 8 | u64::from(*byte))))
    }

    /// The argument of the next item, which is of type `major`: how many items an array has,
    /// how many pairs a map.
    fn count(&mut self, major: u8) -> Option<u64> {
        let (found, argument) = self.head()?;
        (found == major).then_some(argument)
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.count(BYTES)?).ok()?;
        self.take(len)
    }

    fn text(&mut self) -> Option<&'a str> {
        let len = usize::try_from(self.count(TEXT)?).ok()?;
        std::str::from_utf8(self.take(len)?).ok()
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    /// Pass over the next item, whatever it is and whatever it holds.
    fn skip(&mut self) -> Option<()> {
        let mut items = 1u64;
        while items > 0 {
            let (major, argument) = self.head()?;
            items -= 1;
            match major {
                BYTES | TEXT => {
                    self.take(usize::try_from(argument).ok()?)?;
                }
                ARRAY => items = items.checked_add(argument)?,
                MAP => items = items.checked_add(argument.checked_mul(2)?)?,
                // A tag is followed by what it tags.
                6 => items += 1,
                _ => {}
            }
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64ct::{Base64, Encoding};

    /// The attestation of Apple's "Attestation Object Validation Guide", what its app handed
    /// Apple as client data, and a time at which its certificate was valid (it was for three
    /// days).
    const SAMPLE: &str = include_str!("attest/apple_sample.b64");
    const SAMPLE_SAID: &[u8] = b"example_server_challenge";
    const SAMPLE_VALID: Duration = Duration::from_secs(1_776_800_000);

    fn sample() -> (AppAttest, Vec<u8>, &'static [u8]) {
        let attestation = Base64::decode_vec(SAMPLE.trim()).unwrap();
        (AppAttest::new("1234567890", "com.example.myapp"), attestation, SAMPLE_SAID)
    }

    #[test]
    fn apples_own_sample_is_taken_for_what_it_says_and_nothing_else() {
        let (app, attestation, said) = sample();
        assert_eq!(app.verify(&attestation, false, said, SAMPLE_VALID), Ok(()));

        // The key's own parts, as the guide gives them.
        let parsed = Attestation::parse(&attestation).unwrap();
        let key = AttestedKey::parse(parsed.auth_data).unwrap();
        assert_eq!(Base64::encode_string(key.rp_id_hash), "9EZtaPketsEGIMt+Y8coMkRoXuHWRntUFg51MXIFfwM=");
        assert_eq!(key.aaguid, AAGUID_PRODUCTION);
        assert_eq!(parsed.x5c.len(), 2);
        assert_eq!(
            sealed_nonce(&parsed.x5c[0]).map(Base64::encode_string).as_deref(),
            Some("h7fQbZOkKU5G8BHma2zEAPC6sgcpl2xhlYC0KuYL/24=")
        );

        // Said of something else, in the other environment, by another app, or by this one
        // under another team.
        assert_eq!(app.verify(&attestation, false, b"another challenge", SAMPLE_VALID), Err(Refused::AnotherStatement));
        assert_eq!(app.verify(&attestation, true, said, SAMPLE_VALID), Err(Refused::AnotherEnvironment));
        for (team, bundle) in [("1234567890", "com.example.other"), ("0987654321", "com.example.myapp")] {
            let app = AppAttest::new(team, bundle);
            assert_eq!(app.verify(&attestation, false, said, SAMPLE_VALID), Err(Refused::AnotherApp));
        }

        // Before its certificate was valid, and after.
        let day = Duration::from_secs(86_400);
        for at in [SAMPLE_VALID - 2 * day, SAMPLE_VALID + 3 * day] {
            assert_eq!(app.verify(&attestation, false, said, at), Err(Refused::Untrusted));
        }
    }

    #[test]
    fn what_was_changed_after_apple_signed_it_is_refused() {
        let (app, attestation, said) = sample();
        let parsed = Attestation::parse(&attestation).unwrap();
        let at = |part: &[u8]| part.as_ptr() as usize - attestation.as_ptr() as usize;
        let (leaf, auth_data) = (at(&parsed.x5c[0]), at(parsed.auth_data));
        let leaf_len = parsed.x5c[0].len();

        // A counter that says the key has signed something.
        let mut used = attestation.clone();
        used[auth_data + 36] = 1;
        assert_eq!(app.verify(&used, false, said, SAMPLE_VALID), Err(Refused::UsedKey));

        // The key's identifier in the authenticator data, which the nonce does not cover
        // alone: the certificate is of the key it was issued to.
        let mut renamed = attestation.clone();
        renamed[auth_data + 55] ^= 1;
        assert_eq!(app.verify(&renamed, false, said, SAMPLE_VALID), Err(Refused::AnotherKey));

        // The last byte of the certificate's signature: everything in it still says the right
        // things, and Apple did not sign it.
        let mut resigned = attestation.clone();
        resigned[leaf + leaf_len - 1] ^= 1;
        assert_eq!(app.verify(&resigned, false, said, SAMPLE_VALID), Err(Refused::Untrusted));

        // Cut short anywhere, or with something after it.
        for len in [0, 1, 40, attestation.len() / 2, attestation.len() - 1] {
            assert_eq!(app.verify(&attestation[..len], false, said, SAMPLE_VALID), Err(Refused::Malformed));
        }
        let mut longer = attestation.clone();
        longer.push(0);
        assert_eq!(app.verify(&longer, false, said, SAMPLE_VALID), Err(Refused::Malformed));
    }

    #[test]
    fn cbor_that_nests_without_end_is_passed_over_without_recursion() {
        // An array in an array, and so on, for as long as a request may be: what is read is
        // the count of what is still owed, not a stack.
        let mut deep = vec![0x81u8; 64 * 1024];
        deep.push(0x00);
        let mut cbor = Cbor(&deep);
        assert_eq!(cbor.skip(), Some(()));
        assert!(cbor.0.is_empty());

        // A map with a key this reader does not know, a tag, a float and a negative number.
        let odd = [0xA2, 0x61, b'x', 0xC1, 0xFB, 0, 0, 0, 0, 0, 0, 0, 0, 0x61, b'y', 0x38, 0x18, 0xFF];
        let mut cbor = Cbor(&odd);
        assert_eq!(cbor.skip(), Some(()));
        assert_eq!(cbor.0, [0xFF]);
        // Indefinite lengths are not what an attestation is made of.
        assert_eq!(Cbor(&[0x9F, 0x00, 0xFF]).skip(), None);
    }
}
