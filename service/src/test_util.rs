//! Shared helpers for the randomized (fuzz-style) unit tests of the service.
//!
//! Everything here is deterministic: a test seeds [`Rng`] with a constant, so a
//! failure reproduces exactly and CI never flakes. No external crates.
//!
//! The generator is a plain xorshift64* and is **not** cryptographically secure;
//! it exists only to shuffle inputs for property-style tests.

/// xorshift64* pseudo-random generator. Not cryptographic; only for tests.
///
/// Two generators created with the same seed produce the same sequence, which
/// is what makes randomized tests reproducible. A seed of `0` is remapped to a
/// fixed non-zero constant so the state can never get stuck at zero.
pub(crate) struct Rng(u64);

impl Rng {
    /// Creates a generator from `seed`.
    ///
    /// A zero seed would stay zero forever, so it is replaced with a fixed
    /// non-zero constant; any other seed is used verbatim.
    pub(crate) fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    /// Advances the state and returns the next 64-bit value.
    ///
    /// The output is uniform enough for test shuffling but must not be used
    /// for anything security-sensitive.
    pub(crate) fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniform-enough value in `0..bound` (`bound` must be non-zero).
    ///
    /// # Panics
    ///
    /// Panics if `bound == 0`, because the modulo operation would divide by
    /// zero. Callers are expected to pass a non-empty range.
    pub(crate) fn below(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound
    }

    /// Uniform-enough index in `0..len`.
    ///
    /// # Panics
    ///
    /// Panics if `len == 0`, since there is no valid index to return.
    pub(crate) fn index(&mut self, len: usize) -> usize {
        usize::try_from(self.below(len as u64)).expect("index fits usize")
    }

    /// Returns `true` with probability `1 / one_in`.
    ///
    /// # Panics
    ///
    /// Panics if `one_in == 0`; use a positive denominator.
    pub(crate) fn chance(&mut self, one_in: u64) -> bool {
        self.below(one_in) == 0
    }

    /// Random string of `len` characters drawn from `alphabet`.
    ///
    /// `len` counts `char`s, not bytes. The alphabet must be non-empty, or
    /// [`Rng::index`] will panic.
    pub(crate) fn string_from(&mut self, alphabet: &[char], len: usize) -> String {
        (0..len)
            .map(|_| alphabet[self.index(alphabet.len())])
            .collect()
    }

    /// Nasty text: ASCII, control characters, separators, non-ASCII and emoji.
    ///
    /// The returned string has a random character count in `0..=max_len`
    /// (inclusive of `max_len`) drawn from a pool of characters that are
    /// hostile to parsers, normalizers, and encoders: NUL, newlines, quotes,
    /// path separators, bidi/zero-width controls, and multi-byte emoji.
    pub(crate) fn hostile_string(&mut self, max_len: usize) -> String {
        const POOL: &[char] = &[
            'a', 'Z', '0', '9', '-', '_', '.', '/', '\\', ':', ';', ',', '?', '#', '%', '@', '*',
            ' ', '\t', '\r', '\n', '\0', '\u{7f}', '"', '\'', '<', '>', '[', ']', '{', '}', '=',
            '&', '+', 'é', 'ß', 'İ', 'ǅ', '中', '\u{202e}', '\u{200b}', '😀',
        ];
        let len = self.index(max_len + 1);
        self.string_from(POOL, len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_generator_is_deterministic_and_spreads_values() {
        let (mut a, mut b) = (Rng::new(7), Rng::new(7));
        let first: Vec<u64> = (0..64).map(|_| a.next_u64()).collect();
        let second: Vec<u64> = (0..64).map(|_| b.next_u64()).collect();
        assert_eq!(first, second);
        assert_ne!(Rng::new(7).next_u64(), Rng::new(8).next_u64());
        assert_ne!(Rng::new(0).next_u64(), 0);

        let mut buckets = [0u32; 8];
        let mut rng = Rng::new(1);
        for _ in 0..8000 {
            buckets[rng.index(8)] += 1;
        }
        assert!(
            buckets.iter().all(|&n| (700..1300).contains(&n)),
            "{buckets:?}"
        );

        let mut rng = Rng::new(2);
        let hits = (0..10_000).filter(|_| rng.chance(10)).count();
        assert!(
            (700..1300).contains(&hits),
            "{hits} hits for a 1-in-10 chance"
        );
    }

    #[test]
    fn hostile_strings_respect_the_length_bound_in_characters() {
        let mut rng = Rng::new(3);
        for _ in 0..2000 {
            assert!(rng.hostile_string(12).chars().count() <= 12);
        }
    }
}
