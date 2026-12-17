//! Authentication of the ePDG: X.509 path validation with `rustls-webpki` against the public
//! roots (plus an optional CA bundle), and verification of the IKEv2 `AUTH` signature
//! (methods 1, 9, 10 and 14). The signature primitives are the `rsa`, `p256` and `p384` crates
//! used directly; no TLS library and no second certificate parser are involved.

use std::fs;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rsa::pkcs8::DecodePublicKey;
use rsa::PublicKey as RsaPublicKey;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use telrio_tls::verify::{ecdsa_verify, rsa_verify, Curve, EcForm, Hash, ALGORITHMS as CHAIN_ALGS};

fn load_trust_anchors(ca_bundle_path: Option<&str>) -> Vec<TrustAnchor<'static>> {
    let mut anchors: Vec<TrustAnchor<'static>> = webpki_roots::TLS_SERVER_ROOTS.to_vec();
    if let Some(path) = ca_bundle_path {
        if let Ok(pem_bytes) = fs::read(path) {
            for item in CertificateDer::pem_slice_iter(&pem_bytes).flatten() {
                if let Ok(ta) = webpki::anchor_from_trusted_cert(&item) {
                    anchors.push(ta.to_owned());
                }
            }
        }
    }
    anchors
}

/// Validate a certificate chain (DER; `certs[0]` is the responder's own certificate, the rest
/// are intermediates): signatures up to a trusted root, `BasicConstraints`, `pathLenConstraint`,
/// `KeyUsage`, `EKU`, validity, and the name when `expected_hostname` is given.
pub fn verify_x509_chain(certs: &[Vec<u8>], expected_hostname: Option<&str>, ca_bundle_path: Option<&str>) -> bool {
    verify_x509_chain_with_roots(certs, expected_hostname, &load_trust_anchors(ca_bundle_path))
}

pub fn verify_x509_chain_with_roots(
    certs: &[Vec<u8>],
    expected_hostname: Option<&str>,
    anchors: &[TrustAnchor<'_>],
) -> bool {
    if certs.is_empty() || anchors.is_empty() {
        return false;
    }
    let cert_ders: Vec<CertificateDer<'_>> = certs.iter().map(|c| CertificateDer::from(c.as_slice())).collect();
    let Ok(end_entity) = webpki::EndEntityCert::try_from(&cert_ders[0]) else {
        return false;
    };
    let now_dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(1_760_000_000));
    let now = UnixTime::since_unix_epoch(now_dur);

    if end_entity
        .verify_for_usage(
            &CHAIN_ALGS,
            anchors,
            &cert_ders[1..],
            now,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .is_err()
    {
        return false;
    }

    if let Some(host) = expected_hostname {
        let trimmed = host.trim();
        if !trimmed.is_empty() {
            let Ok(server_name) = ServerName::try_from(trimmed) else {
                return false;
            };
            if end_entity.verify_is_valid_for_subject_name(&server_name).is_err() {
                return false;
            }
        }
    }
    true
}

/* ------------------------------------------------------------------ IKEv2 AUTH */

// DER object identifiers (contents only) named in RFC 7427 `AUTH` signatures.
const OID_RSA_SHA1: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05];
const OID_RSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
const OID_RSA_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C];
const OID_RSA_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D];
const OID_RSASSA_PSS: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];
const OID_ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

/// The algorithm OID of a DER `AlgorithmIdentifier` and what follows it (the parameters).
fn alg_id_oid(alg_der: &[u8]) -> Option<(&[u8], &[u8])> {
    let [0x30, seq_len, 0x06, oid_len, rest @ ..] = alg_der else {
        return None;
    };
    let oid_len = usize::from(*oid_len);
    (usize::from(*seq_len) == alg_der.len() - 2 && oid_len <= rest.len()).then(|| rest.split_at(oid_len))
}

/// Verify the responder's IKEv2 `AUTH` signature (RFC 7296 methods 1, 9, 10; RFC 7427 method
/// 14) with the public key of its certificate `leaf_der`.
pub fn verify_ike_auth_signature(leaf_der: &[u8], method: u8, sig_data: &[u8], signed_octets: &[u8]) -> bool {
    let leaf = CertificateDer::from(leaf_der);
    let Ok(cert) = webpki::EndEntityCert::try_from(&leaf) else {
        return false;
    };
    let spki = cert.subject_public_key_info();
    let spki: &[u8] = spki.as_ref();
    let rsa = |pss: bool, hash: Hash, sig: &[u8]| {
        RsaPublicKey::from_public_key_der(spki).is_ok_and(|key| rsa_verify(&key, pss, hash, signed_octets, sig))
    };
    let ecdsa = |curve: Curve, hash: Hash, der_sig: bool, sig: &[u8]| {
        ecdsa_verify(curve, EcForm::Spki { spki, der_sig }, hash, signed_octets, sig)
    };
    match method {
        1 => rsa(false, Hash::Sha1, sig_data),
        9 => ecdsa(Curve::P256, Hash::Sha256, false, sig_data),
        10 => ecdsa(Curve::P384, Hash::Sha384, false, sig_data),
        14 => {
            // `<length> <AlgorithmIdentifier> <signature>`
            let Some((&alg_len, rest)) = sig_data.split_first() else {
                return false;
            };
            let alg_len = usize::from(alg_len);
            if alg_len == 0 || alg_len >= rest.len() {
                return false;
            }
            let (alg_der, sig) = rest.split_at(alg_len);
            let Some((oid, params)) = alg_id_oid(alg_der) else {
                return false;
            };
            let names = |hash_oid: &[u8]| params.windows(hash_oid.len()).any(|w| w == hash_oid);
            match oid {
                OID_RSA_SHA1 => rsa(false, Hash::Sha1, sig),
                OID_RSA_SHA256 => rsa(false, Hash::Sha256, sig),
                OID_RSA_SHA384 => rsa(false, Hash::Sha384, sig),
                OID_RSA_SHA512 => rsa(false, Hash::Sha512, sig),
                // The hash is named in the parameters; without them it is SHA-1 (RFC 4055).
                OID_RSASSA_PSS if names(OID_SHA256) => rsa(true, Hash::Sha256, sig),
                OID_RSASSA_PSS if names(OID_SHA384) => rsa(true, Hash::Sha384, sig),
                OID_RSASSA_PSS if names(OID_SHA512) => rsa(true, Hash::Sha512, sig),
                OID_RSASSA_PSS => rsa(true, Hash::Sha1, sig),
                // The curve is the key's; either may be paired with either hash.
                OID_ECDSA_SHA256 => {
                    ecdsa(Curve::P256, Hash::Sha256, true, sig) || ecdsa(Curve::P384, Hash::Sha256, true, sig)
                }
                OID_ECDSA_SHA384 => {
                    ecdsa(Curve::P384, Hash::Sha384, true, sig) || ecdsa(Curve::P256, Hash::Sha384, true, sig)
                }
                _ => false,
            }
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, DerSignature, Signature, SigningKey};
    use p256::pkcs8::EncodePublicKey;
    use std::str::FromStr;
    use x509_cert::builder::{profile, Builder, CertificateBuilder};
    use x509_cert::der::asn1::Ia5String;
    use x509_cert::der::{Decode, Encode};
    use x509_cert::spki::SubjectPublicKeyInfoOwned;
    use x509_cert::ext::pkix::{name::GeneralName, SubjectAltName};
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::time::Validity;

    #[test]
    fn kat_webpki_enforces_basic_constraints_and_san() {
        let root_sk = SigningKey::from_slice(&[0x11u8; 32]).unwrap();
        let root_spki = SubjectPublicKeyInfoOwned::from_der(
            root_sk.verifying_key().to_public_key_der().unwrap().as_bytes(),
        )
        .unwrap();
        let root_name = Name::from_str("CN=Test Root CA,O=Telrio,C=US").unwrap();
        let root_der = CertificateBuilder::new(
            profile::cabf::Root::new(false, root_name.clone()).unwrap(),
            SerialNumber::from(1u32),
            Validity::from_now(Duration::from_secs(3600)).unwrap(),
            root_spki,
        )
        .unwrap()
        .build::<_, DerSignature>(&root_sk)
        .unwrap()
        .to_der()
        .unwrap();
        let root_cert_der = CertificateDer::from(root_der.as_slice());
        let anchor = webpki::anchor_from_trusted_cert(&root_cert_der)
            .unwrap()
            .to_owned();

        // 1. Valid Subordinate CA (cA=true) -> Leaf (`epdg.epc.mnc015.mcc234.pub.3gppnetwork.org`)
        let sub_sk = SigningKey::from_slice(&[0x22u8; 32]).unwrap();
        let sub_spki = SubjectPublicKeyInfoOwned::from_der(
            sub_sk.verifying_key().to_public_key_der().unwrap().as_bytes(),
        )
        .unwrap();
        let sub_name = Name::from_str("CN=Test Sub CA,O=Telrio,C=US").unwrap();
        let sub_der = CertificateBuilder::new(
            profile::cabf::tls::Subordinate {
                subject: sub_name.clone(),
                issuer: root_name.clone(),
                path_len_constraint: Some(0),
                client_auth: false,
                emits_ocsp_response: false,
            },
            SerialNumber::from(2u32),
            Validity::from_now(Duration::from_secs(3600)).unwrap(),
            sub_spki,
        )
        .unwrap()
        .build::<_, DerSignature>(&root_sk)
        .unwrap()
        .to_der()
        .unwrap();

        let leaf_sk = SigningKey::from_slice(&[0x33u8; 32]).unwrap();
        let leaf_spki = SubjectPublicKeyInfoOwned::from_der(
            leaf_sk.verifying_key().to_public_key_der().unwrap().as_bytes(),
        )
        .unwrap();
        let host = "epdg.epc.mnc015.mcc234.pub.3gppnetwork.org";
        let mut leaf_b = CertificateBuilder::new(
            profile::cabf::tls::Subscriber {
                certificate_type: profile::cabf::tls::CertificateType::domain_validated(
                    Name::from_str("C=GB").unwrap(),
                    vec![GeneralName::DnsName(Ia5String::new(host.as_bytes()).unwrap())],
                )
                .unwrap(),
                issuer: sub_name,
                client_auth: false,
            },
            SerialNumber::from(3u32),
            Validity::from_now(Duration::from_secs(3600)).unwrap(),
            leaf_spki.clone(),
        )
        .unwrap();
        leaf_b
            .add_extension(&SubjectAltName(vec![GeneralName::DnsName(
                Ia5String::new(host.as_bytes()).unwrap(),
            )]))
            .unwrap();
        let leaf_der = leaf_b
            .build::<_, DerSignature>(&sub_sk)
            .unwrap()
            .to_der()
            .unwrap();

        let chain = vec![leaf_der.clone(), sub_der];
        assert!(verify_x509_chain_with_roots(
            &chain,
            Some(host),
            std::slice::from_ref(&anchor)
        ));
        assert!(!verify_x509_chain_with_roots(
            &chain,
            Some("evil.example.com"),
            std::slice::from_ref(&anchor)
        ));

        // 2. Forged chain where a non-CA Subscriber (`cA=false`) signs a sub-leaf MUST fail!
        let rogue_sk = SigningKey::from_slice(&[0x44u8; 32]).unwrap();
        let rogue_spki = SubjectPublicKeyInfoOwned::from_der(
            rogue_sk.verifying_key().to_public_key_der().unwrap().as_bytes(),
        )
        .unwrap();
        let rogue_name = Name::from_str("C=GB").unwrap();
        let mut rogue_b = CertificateBuilder::new(
            profile::cabf::tls::Subscriber {
                certificate_type: profile::cabf::tls::CertificateType::domain_validated(
                    rogue_name.clone(),
                    vec![GeneralName::DnsName(Ia5String::new(b"rogue.example.com").unwrap())],
                )
                .unwrap(),
                issuer: root_name,
                client_auth: false,
            },
            SerialNumber::from(4u32),
            Validity::from_now(Duration::from_secs(3600)).unwrap(),
            rogue_spki,
        )
        .unwrap();
        rogue_b
            .add_extension(&SubjectAltName(vec![GeneralName::DnsName(
                Ia5String::new(b"rogue.example.com").unwrap(),
            )]))
            .unwrap();
        let rogue_der = rogue_b
            .build::<_, DerSignature>(&root_sk)
            .unwrap()
            .to_der()
            .unwrap();

        let mut forged_b = CertificateBuilder::new(
            profile::cabf::tls::Subscriber {
                certificate_type: profile::cabf::tls::CertificateType::domain_validated(
                    Name::from_str("C=GB").unwrap(),
                    vec![GeneralName::DnsName(Ia5String::new(host.as_bytes()).unwrap())],
                )
                .unwrap(),
                issuer: rogue_name,
                client_auth: false,
            },
            SerialNumber::from(5u32),
            Validity::from_now(Duration::from_secs(3600)).unwrap(),
            leaf_spki.clone(),
        )
        .unwrap();
        forged_b
            .add_extension(&SubjectAltName(vec![GeneralName::DnsName(
                Ia5String::new(host.as_bytes()).unwrap(),
            )]))
            .unwrap();
        let forged_der = forged_b
            .build::<_, DerSignature>(&rogue_sk)
            .unwrap()
            .to_der()
            .unwrap();

        let forged_chain = vec![forged_der, rogue_der];
        assert!(
            !verify_x509_chain_with_roots(
                &forged_chain,
                Some(host),
                std::slice::from_ref(&anchor)
            ),
            "non-CA intermediate certificate must be rejected by BasicConstraints"
        );

        // 3. IKEv2 AUTH method 9 (RFC 4754 ECDSA P-256, `r || s`), checked with the key in
        //    the leaf certificate
        let msg = b"Telrio 3GPP IKEv2 RFC 4754 AUTH";
        let sig: Signature = leaf_sk.sign(msg);
        assert!(verify_ike_auth_signature(&leaf_der, 9, &sig.to_bytes(), msg));
        assert!(!verify_ike_auth_signature(&leaf_der, 9, &sig.to_bytes(), b"another message"));
        assert!(!verify_ike_auth_signature(&leaf_der, 10, &sig.to_bytes(), msg));

        // 4. Method 14 (RFC 7427): the same key, named by `ecdsa-with-SHA256`, DER signature
        let der_sig: DerSignature = leaf_sk.sign(msg);
        let mut auth = vec![12, 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
        auth.extend_from_slice(der_sig.as_bytes());
        assert!(verify_ike_auth_signature(&leaf_der, 14, &auth, msg));
        auth[12] = 0x03; // claims SHA-384
        assert!(!verify_ike_auth_signature(&leaf_der, 14, &auth, msg));
        assert!(!verify_ike_auth_signature(&leaf_der, 14, &[], msg));
    }
}
