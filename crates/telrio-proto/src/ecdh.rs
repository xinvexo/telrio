//! Ephemeral Diffie-Hellman on NIST P-256, for the links that agree on a key that way.

use p256::elliptic_curve::point::AffineCoordinates;
use p256::{ProjectivePoint, PublicKey, SecretKey};

/// An uncompressed SEC1 point: `04 | x | y`.
pub const POINT_LEN: usize = 65;

/// A key pair made for one exchange.
pub struct EphemeralKey(SecretKey);

impl EphemeralKey {
    pub fn generate() -> Self {
        loop {
            let mut bytes = [0u8; 32];
            crate::random::fill(&mut bytes);
            // All but a 2^-32 sliver of 32-byte strings are valid scalars.
            if let Ok(key) = SecretKey::from_slice(&bytes) {
                return Self(key);
            }
        }
    }

    /// The key pair of a given private scalar (for known-answer tests).
    pub fn from_bytes(scalar: &[u8; 32]) -> Option<Self> {
        SecretKey::from_slice(scalar).ok().map(Self)
    }

    /// The public key, to be sent to the other side.
    pub fn public(&self) -> [u8; POINT_LEN] {
        let bytes = self.0.public_key().to_sec1_bytes();
        bytes[..].try_into().expect("uncompressed P-256 point")
    }

    /// The shared secret with the holder of `their_public`: the x coordinate of the common
    /// point. `None` when that is not a point on the curve.
    pub fn shared_secret(&self, their_public: &[u8]) -> Option<[u8; 32]> {
        let theirs = PublicKey::from_sec1_bytes(their_public).ok()?;
        let common = (ProjectivePoint::from(*theirs.as_affine()) * *self.0.to_nonzero_scalar()).to_affine();
        Some(common.x().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_arrive_at_the_same_secret() {
        let (a, b) = (EphemeralKey::generate(), EphemeralKey::generate());
        let secret = a.shared_secret(&b.public()).unwrap();
        assert_eq!(b.shared_secret(&a.public()), Some(secret));
        assert_ne!(EphemeralKey::generate().shared_secret(&b.public()), Some(secret));
        // Not a point on the curve.
        let mut off = b.public();
        off[40] ^= 0xFF;
        assert_eq!(a.shared_secret(&off), None);
        assert_eq!(a.shared_secret(&[4; 10]), None);
        assert!(EphemeralKey::from_bytes(&[0; 32]).is_none());
    }
}
