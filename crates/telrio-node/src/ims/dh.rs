//! Diffie-Hellman for IKEv2 over the RFC 3526 MODP-2048 (group 14) and RFC 2409 MODP-1024
//! (group 2) primes, with constant-time exponentiation (`crypto-bigint`).

use crypto_bigint::modular::{ConstMontyForm, ConstMontyParams};
use crypto_bigint::{const_monty_params, U1024, U2048, U256};

pub const IKE_DH_MODP_1024: u16 = 2;
pub const IKE_DH_MODP_2048: u16 = 14;

const_monty_params!(
    Modp1024,
    U1024,
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74\
     020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437\
     4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
     EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF"
);
const_monty_params!(
    Modp2048,
    U2048,
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74\
     020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437\
     4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
     EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05\
     98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB\
     9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B\
     E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718\
     3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
);

/// Private exponents are 256 bits: twice the strength the 2048-bit group gives anyway.
const EXPONENT_BITS: u32 = 256;

/// `base ^ exponent mod p` for the group's prime; `base` and the result are big-endian and as
/// long as the prime. `None` when `base` is not in `2..=p-2`.
fn modexp(group: u16, base: &[u8], exponent: &U256) -> Option<Vec<u8>> {
    macro_rules! pow {
        ($params:ty, $uint:ty) => {{
            let base = <$uint>::from_be_slice(base);
            let p_minus_1 = <$params>::PARAMS.modulus().as_ref().wrapping_sub(&<$uint>::ONE);
            if base <= <$uint>::ONE || base >= p_minus_1 {
                return None;
            }
            ConstMontyForm::<$params, { <$uint>::LIMBS }>::new(&base)
                .pow_bounded_exp(exponent, EXPONENT_BITS)
                .retrieve()
                .to_be_bytes()
                .to_vec()
        }};
    }
    Some(match group {
        IKE_DH_MODP_1024 if base.len() == 128 => pow!(Modp1024, U1024),
        IKE_DH_MODP_2048 if base.len() == 256 => pow!(Modp2048, U2048),
        _ => return None,
    })
}

fn group_len(group: u16) -> Result<usize, String> {
    match group {
        IKE_DH_MODP_1024 => Ok(128),
        IKE_DH_MODP_2048 => Ok(256),
        _ => Err(format!("unsupported DH group {group}")),
    }
}

pub struct IkeDh {
    pub group: u16,
    exponent: U256,
    pub public_key: Vec<u8>,
}

impl IkeDh {
    pub fn generate(group: u16) -> Result<Self, String> {
        let mut priv_bytes = [0u8; 32];
        telrio_proto::random::fill(&mut priv_bytes);
        priv_bytes[0] |= 0x80;
        Self::from_private_bytes(group, &priv_bytes)
    }

    pub fn from_private_bytes(group: u16, priv_bytes: &[u8; 32]) -> Result<Self, String> {
        let exponent = U256::from_be_slice(priv_bytes);
        if exponent == U256::ZERO {
            return Err("zero DH private key".into());
        }
        let mut generator = vec![0u8; group_len(group)?];
        if let Some(last) = generator.last_mut() {
            *last = 2;
        }
        let public_key = modexp(group, &generator, &exponent).ok_or("DH key generation failed")?;
        Ok(Self {
            group,
            exponent,
            public_key,
        })
    }

    pub fn compute_shared(&self, peer_pub: &[u8]) -> Result<Vec<u8>, String> {
        let len = group_len(self.group)?;
        if peer_pub.len() != len {
            return Err(format!("invalid DH peer length {} (expected {len})", peer_pub.len()));
        }
        modexp(self.group, peer_pub, &self.exponent)
            .ok_or_else(|| "trivial or out-of-range peer DH public value".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::encode_upper as hex_encode_upper;

    #[test]
    fn kat_rfc3526_modp_dh_agreement() {
        let a = IkeDh::from_private_bytes(IKE_DH_MODP_2048, &[0x42; 32]).unwrap();
        let b = IkeDh::from_private_bytes(IKE_DH_MODP_2048, &[0x24; 32]).unwrap();
        let s1 = a.compute_shared(&b.public_key).unwrap();
        let s2 = b.compute_shared(&a.public_key).unwrap();
        assert_eq!(s1.len(), 256);
        assert_eq!(s1, s2);

        // Values computed independently (Python `pow`): 2^x mod p and the shared secret.
        assert_eq!(hex_encode_upper(&a.public_key[..16]), "6F7323C6A828F4F4C83287194910282A");
        assert_eq!(hex_encode_upper(&a.public_key[240..]), "75A655540A40E7638278B51E96C644C0");
        assert_eq!(hex_encode_upper(&s1[..16]), "547B49034A03F8D68201EBFA524407BA");
        assert_eq!(hex_encode_upper(&s1[240..]), "6F27F6F63FA9385236A864979B7B6B26");
        let legacy = IkeDh::from_private_bytes(IKE_DH_MODP_1024, &[0x42; 32]).unwrap();
        assert_eq!(hex_encode_upper(&legacy.public_key[..16]), "C8CCE43E62E0D2452A51CB597B9EC5AA");
        assert_eq!(hex_encode_upper(&legacy.public_key[112..]), "A32CB9F21A377AB39B716DB549BA3CCA");

        // 0, 1 and p-1 are not public values anyone honest sends.
        assert!(a.compute_shared(&[0u8; 256]).is_err());
        let mut one = [0u8; 256];
        one[255] = 1;
        assert!(a.compute_shared(&one).is_err());
        let p_minus_1 = Modp2048::PARAMS.modulus().as_ref().wrapping_sub(&U2048::ONE).to_be_bytes();
        assert!(a.compute_shared(p_minus_1.as_ref()).is_err());
        assert!(a.compute_shared(&[0u8; 128]).is_err());
    }
}
