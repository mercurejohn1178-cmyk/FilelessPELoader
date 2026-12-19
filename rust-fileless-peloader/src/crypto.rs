//! AES decryption compatible with the original C++ implementation.
//!
//! The original loader used Windows CryptoAPI:
//!   CryptAcquireContextW(PROV_RSA_AES) -> CryptCreateHash(CALG_SHA_256)
//!   -> CryptHashData(key) -> CryptDeriveKey(CALG_AES_256) -> CryptDecrypt.
//!
//! `CryptDeriveKey` derives an AES-256 key by hashing the raw key blob with
//! SHA-256 (the hash length already matches the 32-byte AES-256 key, so no
//! truncation occurs), and `CryptDecrypt` uses a zero IV plus PKCS#7 padding.
//! This module reproduces that wire format exactly using pure-Rust crates:
//!   aes + cbc + sha2.
//!
//! Compatibility notes vs. the original:
//! * The original silently returned on decryption failure and continued to
//!   run `PELoader` on the still-encrypted buffer (which then failed PE
//!   header validation and called `exit(0)`). We propagate errors instead;
//!   the observable outcome (no loaded PE) is identical, but without
//!   relying on undefined behavior.
//! * A ciphertext whose length is not a positive multiple of 16 made the
//!   original read past the malloc'd buffer (UB); we return an error.

use aes::Aes256;
use cbc::cipher::{block_padding::Pkcs7, BlockModeDecrypt};
use sha2::{Digest, Sha256};

/// AES block size in bytes.
const BLOCK_SIZE: usize = 16;

/// Derives the AES-256 key from the raw key blob exactly like CryptoAPI's
/// `CryptDeriveKey(CALG_AES_256)` combined with `CryptHashData`: SHA-256 of
/// the raw key bytes.
pub fn derive_key(raw_key: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(raw_key);
    hasher.finalize().into()
}

/// Decrypts `ciphertext` in place-compatible fashion: AES-256-CBC with a
/// zero IV and PKCS#7 unpadding, returning the plaintext.
///
/// Mirrors the semantics of the original `DecryptAES`, which passed the
/// ciphertext buffer straight to `CryptDecrypt` (zero IV implicit, PKCS#7
/// stripped automatically).
pub fn decrypt_aes(ciphertext: &[u8], raw_key: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if ciphertext.is_empty() {
        return Err(CryptoError::EmptyCiphertext);
    }
    if ciphertext.len() % BLOCK_SIZE != 0 {
        return Err(CryptoError::InvalidLength(ciphertext.len()));
    }

    let key = derive_key(raw_key);
    // The cipher key is derived deterministically from the input; zeroizing
    // the intermediate is cheap insurance.
    let iv = [0u8; BLOCK_SIZE];

    let mut buf = Vec::with_capacity(ciphertext.len());
    buf.extend_from_slice(ciphertext);

    let mut decryptor = new_decryptor(&key, &iv)?;
    // decrypt_padded_vec consumes the decryptor and strips PKCS#7.
    let plaintext = decryptor
        .decrypt_padded_vec::<Pkcs7>(&buf)
        .map_err(|_| CryptoError::InvalidPadding)?;

    // Zeroize the working copy of the ciphertext and the derived key.
    buf.zeroize_explicit();
    key.zeroize_explicit();

    Ok(plaintext)
}

/// Constructs the CBC decryptor with an explicit IV.
fn new_decryptor(key: &[u8], iv: &[u8]) -> Result<cbc::Decryptor<Aes256>, CryptoError> {
    use cbc::cipher::{KeyIvInit, TryIntoArray};
    if key.len() != 32 {
        return Err(CryptoError::InvalidKeyLength(key.len()));
    }
    if iv.len() != BLOCK_SIZE {
        return Err(CryptoError::InvalidIvLength(iv.len()));
    }
    Ok(cbc::Decryptor::<Aes256>::new(
        key.try_into_array(),
        iv.try_into_array(),
    ))
}

/// Errors that can occur while decrypting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    EmptyCiphertext,
    /// Ciphertext length is not a multiple of the AES block size.
    InvalidLength(usize),
    InvalidKeyLength(usize),
    InvalidIvLength(usize),
    /// PKCS#7 padding is malformed (almost always a wrong key).
    InvalidPadding,
}

impl core::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CryptoError::EmptyCiphertext => write!(f, "ciphertext is empty"),
            CryptoError::InvalidLength(n) => {
                write!(f, "ciphertext length {n} is not a multiple of 16")
            }
            CryptoError::InvalidKeyLength(n) => {
                write!(f, "derived key length {n} is invalid (expected 32)")
            }
            CryptoError::InvalidIvLength(n) => {
                write!(f, "IV length {n} is invalid (expected 16)")
            }
            CryptoError::InvalidPadding => write!(f, "invalid PKCS#7 padding (wrong key?)"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Small helper trait so we can zeroize byte buffers/arrays without pulling
/// in the zeroize crate at the top level (aes re-exports it when enabled).
trait ZeroizeExplicit {
    fn zeroize_explicit(&mut self);
}

impl ZeroizeExplicit for Vec<u8> {
    fn zeroize_explicit(&mut self) {
        for b in self.iter_mut() {
            *b = 0;
        }
    }
}

impl ZeroizeExplicit for [u8; 32] {
    fn zeroize_explicit(&mut self) {
        for b in self.iter_mut() {
            *b = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_key_matches_sha256() {
        let key = derive_key(b"1234567890abcdef");
        let expected: [u8; 32] = Sha256::digest(b"1234567890abcdef").into();
        assert_eq!(key, expected);
    }

    #[test]
    fn rejects_bad_lengths() {
        assert_eq!(
            decrypt_aes(&[], b"k").unwrap_err(),
            CryptoError::EmptyCiphertext
        );
        assert_eq!(
            decrypt_aes(&[0u8; 17], b"k").unwrap_err(),
            CryptoError::InvalidLength(17)
        );
    }

    #[test]
    fn rejects_wrong_key_padding_error() {
        // 16 zero bytes encrypted under one key must fail to unpad under another.
        let ct = [0u8; 16];
        assert!(matches!(
            decrypt_aes(&ct, b"definitely-not-the-key"),
            Err(CryptoError::InvalidPadding)
        ));
    }
}
