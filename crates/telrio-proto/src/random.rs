//! Random bytes from the operating system, for keys, nonces, identifiers and jitter.
//!
//! Everything the workspace draws is small and rare enough (a nonce per packet at the most)
//! to be asked of the system each time: no generator of our own is seeded or kept.

/// Fill `buf` with random bytes.
pub fn fill(buf: &mut [u8]) {
    getrandom::fill(buf).expect("the operating system has no random source");
}

/// What can be drawn at random as a whole.
pub trait Random: Sized {
    fn random() -> Self;
}

impl<const N: usize> Random for [u8; N] {
    fn random() -> Self {
        let mut bytes = [0u8; N];
        fill(&mut bytes);
        bytes
    }
}

macro_rules! random_integer {
    ($($int:ty),*) => {$(
        impl Random for $int {
            fn random() -> Self {
                <$int>::from_ne_bytes(Random::random())
            }
        }
    )*};
}
random_integer!(u8, u16, u32, u64);

/// A random integer or byte array.
pub fn random<T: Random>() -> T {
    T::random()
}

/// A random number below `n`, each as likely as any other.
pub fn below(n: u32) -> u32 {
    assert!(n > 0, "nothing lies below zero");
    // What is left of the 32-bit range after its last whole multiple of `n` is drawn again.
    let whole = u32::MAX - u32::MAX % n;
    loop {
        let value: u32 = random();
        if value < whole {
            return value % n;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draws_differ_and_stay_below_their_bound() {
        assert_ne!(random::<[u8; 16]>(), random::<[u8; 16]>());
        assert_ne!(random::<u64>(), random::<u64>());
        let mut seen = [false; 62];
        for _ in 0..4_000 {
            seen[below(62) as usize] = true;
        }
        assert!(seen.iter().all(|&hit| hit));
        assert_eq!(below(1), 0);
    }
}
