#![no_std]
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/media/6ee8e381/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/media/6ee8e381/logo.svg"
)]
#![cfg_attr(docsrs, feature(doc_cfg))]

use core::fmt;
use digest::{Digest, FixedOutputReset, Update, array::typenum::Unsigned};

#[cfg(feature = "kdf")]
pub use kdf::{self, Kdf};

/// One-Step KDF using the digest `D`.
///
/// The [`Kdf`] implementation maps `secret` to the shared secret and `non_secret` to
/// `other_info`. It returns [`kdf::Error`] for inputs rejected by [`derive_key_into`].
#[cfg(feature = "kdf")]
#[derive(Clone, Copy, Debug)]
pub struct OneStepKdf<D> {
    _marker: core::marker::PhantomData<D>,
}

#[cfg(feature = "kdf")]
impl<D> Default for OneStepKdf<D> {
    fn default() -> Self {
        Self {
            _marker: core::marker::PhantomData,
        }
    }
}

#[cfg(feature = "kdf")]
impl<D: Digest + FixedOutputReset> Kdf for OneStepKdf<D> {
    fn derive_key(&self, secret: &[u8], non_secret: &[u8], out: &mut [u8]) -> kdf::Result<()> {
        derive_key_into::<D>(secret, non_secret, out).map_err(|_| kdf::Error)
    }
}

/// Derives `key` in-place from `secret` and `other_info`.
///
/// # Example
/// ```rust
/// use hex_literal::hex;
/// use sha2::Sha256;
///
/// let mut key = [0u8; 16];
/// one_step_kdf::derive_key_into::<Sha256>(b"secret", b"shared-info", &mut key).unwrap();
/// assert_eq!(key, hex!("960db2c549ab16d71a7b008e005c2bdc"));
/// ```
///
/// # Errors
/// - Returns [`Error::NoSecret`] if `secret` is empty.
/// - Returns [`Error::NoOutput`] if `output` is empty.
/// - Returns [`Error::CounterOverflow`] if `key` is too large.
pub fn derive_key_into<D>(secret: &[u8], other_info: &[u8], key: &mut [u8]) -> Result<(), Error>
where
    D: Digest + FixedOutputReset,
{
    if secret.is_empty() {
        return Err(Error::NoSecret);
    }

    if key.is_empty() {
        return Err(Error::NoOutput);
    }

    // Key length shall be less than or equal to hash output length * (2^32 - 1).
    if (key.len() as u64) >= D::OutputSize::U64 * u64::from(u32::MAX) {
        return Err(Error::CounterOverflow);
    }

    let mut digest = D::new();
    let key_chunks = key.chunks_mut(D::OutputSize::USIZE);

    for (counter, chunk) in (1u32..).zip(key_chunks) {
        Update::update(&mut digest, &counter.to_be_bytes());
        Update::update(&mut digest, secret);
        Update::update(&mut digest, other_info);
        chunk.copy_from_slice(&digest.finalize_reset()[..chunk.len()]);
    }

    Ok(())
}

/// One-Step KDF errors.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Error {
    /// The length of the secret is zero.
    NoSecret,
    /// The length of the output is zero.
    NoOutput,
    /// The length of the output is too big.
    CounterOverflow,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        f.write_str(match self {
            Error::NoSecret => "Buffer for secret has zero length.",
            Error::NoOutput => "Buffer for key has zero length.",
            Error::CounterOverflow => "Requested key length is to big.",
        })
    }
}

impl core::error::Error for Error {}
