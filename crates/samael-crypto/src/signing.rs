//! Internal digest, constant-time equality, and asymmetric signing/verification primitives.

use sha2::{Digest as _, Sha224, Sha256, Sha384, Sha512};
use signature::hazmat::{PrehashSigner as _, PrehashVerifier as _};
use subtle::ConstantTimeEq as _;

use samael_core::algorithms::{DigestAlgorithm, SignatureAlgorithm};

use crate::error::CryptoError;
use crate::keys::{KeyAlgorithm, PrivateKey, PrivateKeyInner, PublicKey, PublicKeyInner};
#[cfg(test)]
use crate::rng::SystemRng;
use crate::rng::{EntropySource, RandCoreAdapter};

/// Stack-allocated digest output holding up to SHA-512 (64 bytes).
#[derive(Clone, Copy)]
pub(crate) struct DigestBytes {
    buf: [u8; 64],
    len: usize,
}

impl DigestBytes {
    pub(crate) fn try_from_slice(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > 64 {
            return None;
        }
        let mut buf = [0u8; 64];
        buf[..bytes.len()].copy_from_slice(bytes);
        Some(Self {
            buf,
            len: bytes.len(),
        })
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

fn finish_digest(h: impl sha2::digest::Digest) -> DigestBytes {
    let out = h.finalize();
    let mut buf = [0u8; 64];
    buf[..out.len()].copy_from_slice(&out);
    DigestBytes {
        buf,
        len: out.len(),
    }
}

/// Streaming hash state over supported XMLDSig digest algorithms.
pub(crate) enum Hasher {
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
    Sha224(Sha224),
    #[cfg(feature = "sha1")]
    Sha1(sha1::Sha1),
}

impl Hasher {
    pub(crate) fn new(alg: DigestAlgorithm) -> Result<Self, CryptoError> {
        match alg {
            DigestAlgorithm::Sha256 => Ok(Self::Sha256(Sha256::new())),
            DigestAlgorithm::Sha384 => Ok(Self::Sha384(Sha384::new())),
            DigestAlgorithm::Sha512 => Ok(Self::Sha512(Sha512::new())),
            DigestAlgorithm::Sha224 => Ok(Self::Sha224(Sha224::new())),
            #[cfg(feature = "sha1")]
            DigestAlgorithm::Sha1 => Ok(Self::Sha1(sha1::Sha1::new())),
            other => Err(CryptoError::DigestAlgorithmNotAllowed {
                algorithm: other.uri().to_owned(),
            }),
        }
    }

    #[inline]
    pub(crate) fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) => h.update(data),
            Self::Sha512(h) => h.update(data),
            Self::Sha224(h) => h.update(data),
            #[cfg(feature = "sha1")]
            Self::Sha1(h) => h.update(data),
        }
    }

    pub(crate) fn finalize(self) -> DigestBytes {
        match self {
            Self::Sha256(h) => finish_digest(h),
            Self::Sha384(h) => finish_digest(h),
            Self::Sha512(h) => finish_digest(h),
            Self::Sha224(h) => finish_digest(h),
            #[cfg(feature = "sha1")]
            Self::Sha1(h) => finish_digest(h),
        }
    }
}

/// Constant-time byte slice comparison.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Returns `Ok(())` if `key_alg` and `sig_alg` match strictly (1:1 curve binding for ECDSA).
pub(crate) fn check_key_algorithm_matches(
    key_alg: KeyAlgorithm,
    sig_alg: SignatureAlgorithm,
) -> Result<(), CryptoError> {
    let matches = match key_alg {
        KeyAlgorithm::Rsa => sig_alg.is_rsa(),
        KeyAlgorithm::EcP256 => sig_alg == SignatureAlgorithm::EcdsaSha256,
        KeyAlgorithm::EcP384 => sig_alg == SignatureAlgorithm::EcdsaSha384,
        KeyAlgorithm::EcP521 => sig_alg == SignatureAlgorithm::EcdsaSha512,
    };
    if matches {
        Ok(())
    } else {
        Err(CryptoError::KeyAlgorithmMismatch)
    }
}

fn rsa_sign_prehash<D>(
    key: &rsa::PrivateKey,
    digest: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<Vec<u8>, CryptoError>
where
    D: sha2::digest::Digest + pkcs8::AssociatedOid,
{
    let mut adapter = RandCoreAdapter::new(rng);
    key.pkcs1v15_sign_prehash_with_rng::<D, _>(&mut adapter, digest)
        .map_err(|err| match err {
            rsa::Error::Rng => adapter.take_error().into(),
            _ => CryptoError::SigningFailed,
        })
}

fn rsa_verify_prehash<D>(key: &rsa::PublicKey, digest: &[u8], sig: &[u8]) -> bool
where
    D: sha2::digest::Digest + pkcs8::AssociatedOid,
{
    key.pkcs1v15_verify_prehash::<D>(digest, sig).is_ok()
}

macro_rules! ecdsa_sign_prehash {
    ($sk:expr, $sig_ty:ty, $digest:expr) => {{
        let sig: $sig_ty = $sk
            .sign_prehash($digest)
            .map_err(|_| CryptoError::SigningFailed)?;
        Ok(sig.to_bytes().to_vec())
    }};
}

macro_rules! ecdsa_verify_prehash {
    ($pk:expr, $vk_ty:ty, $sig_ty:ty, $digest:expr, $sig:expr, $allow_der:expr) => {{
        let vk = <$vk_ty>::from($pk);
        if let Ok(parsed) = <$sig_ty>::from_slice($sig)
            && vk.verify_prehash($digest, &parsed).is_ok()
        {
            return Ok(true);
        }
        // A DER sequence can have the same length as a fixed-width signature.
        Ok($allow_der
            && <$sig_ty>::from_der($sig).is_ok_and(|parsed| {
                parsed.to_der().as_bytes() == $sig && vk.verify_prehash($digest, &parsed).is_ok()
            }))
    }};
}

#[cfg(test)]
fn hash_for_signature(
    key_alg: KeyAlgorithm,
    alg: SignatureAlgorithm,
    data: &[u8],
) -> Result<DigestBytes, CryptoError> {
    #[cfg(not(feature = "sha1"))]
    if alg == SignatureAlgorithm::RsaSha1 {
        return Err(CryptoError::SignatureAlgorithmNotAllowed {
            algorithm: alg.uri().to_owned(),
        });
    }
    check_key_algorithm_matches(key_alg, alg)?;
    let mut hasher = Hasher::new(alg.digest())?;
    hasher.update(data);
    Ok(hasher.finalize())
}

/// Signs `data` using RSA PKCS#1 v1.5 (with DigestInfo prefix and RNG blinding) or
/// deterministic RFC 6979 ECDSA encoded as fixed-width IEEE P1363 `r || s`.
#[cfg(test)]
pub(crate) fn sign(
    key: &PrivateKey,
    alg: SignatureAlgorithm,
    data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let digest = hash_for_signature(key.key_algorithm(), alg, data)?;
    sign_prehash(key, alg, digest.as_slice(), &mut SystemRng)
}

/// Signs a precomputed message `digest` matching `alg.digest()` using RSA PKCS#1 v1.5
/// (DigestInfo-prefixed with RNG blinding) or deterministic RFC 6979 ECDSA encoded as
/// fixed-width IEEE P1363 `r || s`.
///
/// For `EcdsaSha512` (P-521), callers must pass the raw 64-byte SHA-512 digest without
/// left-padding (safe on `p521 >= 0.14.1` / `ecdsa >= 0.17.1`).
///
/// Upstream zeroization caveats: `rfc6979` 0.6.0 / `ecdsa` 0.17.1 leave the ECDSA signing nonce
/// `k` and `HmacDrbg` state unzeroized on the stack, and `rsa` 0.10.0 leaves transient
/// `BoxedUint` / Montgomery intermediates unzeroized on the heap.
pub(crate) fn sign_prehash(
    key: &PrivateKey,
    alg: SignatureAlgorithm,
    digest: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<Vec<u8>, CryptoError> {
    assert_eq!(
        digest.len(),
        alg.digest().output_len(),
        "prehash digest length must match signature algorithm digest"
    );
    match (key.inner(), alg) {
        (PrivateKeyInner::Rsa(k), SignatureAlgorithm::RsaSha256) => {
            rsa_sign_prehash::<Sha256>(k, digest, rng)
        }
        (PrivateKeyInner::Rsa(k), SignatureAlgorithm::RsaSha384) => {
            rsa_sign_prehash::<Sha384>(k, digest, rng)
        }
        (PrivateKeyInner::Rsa(k), SignatureAlgorithm::RsaSha512) => {
            rsa_sign_prehash::<Sha512>(k, digest, rng)
        }
        (PrivateKeyInner::Rsa(k), SignatureAlgorithm::RsaSha224) => {
            rsa_sign_prehash::<Sha224>(k, digest, rng)
        }
        #[cfg(feature = "sha1")]
        (PrivateKeyInner::Rsa(k), SignatureAlgorithm::RsaSha1) => {
            rsa_sign_prehash::<sha1::Sha1>(k, digest, rng)
        }
        #[cfg(not(feature = "sha1"))]
        (_, SignatureAlgorithm::RsaSha1) => Err(CryptoError::SignatureAlgorithmNotAllowed {
            algorithm: alg.uri().to_owned(),
        }),
        (PrivateKeyInner::P256(k), SignatureAlgorithm::EcdsaSha256) => {
            ecdsa_sign_prehash!(k, p256::ecdsa::Signature, digest)
        }
        (PrivateKeyInner::P384(k), SignatureAlgorithm::EcdsaSha384) => {
            ecdsa_sign_prehash!(k, p384::ecdsa::Signature, digest)
        }
        (PrivateKeyInner::P521(k), SignatureAlgorithm::EcdsaSha512) => {
            ecdsa_sign_prehash!(k, p521::ecdsa::Signature, digest)
        }
        _ => Err(CryptoError::KeyAlgorithmMismatch),
    }
}

/// Verifies `sig` over `data` using RSA PKCS#1 v1.5 (DigestInfo-prefixed) or fixed-width
/// IEEE P1363 ECDSA (accepting both low-S and high-S signatures).
///
/// Returns `Err(CryptoError::KeyAlgorithmMismatch)` when the key algorithm or curve does not
/// match `alg`, `Ok(false)` on invalid signature length or value, and `Ok(true)` when valid.
#[cfg(test)]
pub(crate) fn verify(
    key: &PublicKey,
    alg: SignatureAlgorithm,
    data: &[u8],
    sig: &[u8],
) -> Result<bool, CryptoError> {
    let digest = hash_for_signature(key.key_algorithm(), alg, data)?;
    verify_prehash(key, alg, digest.as_slice(), sig)
}

/// Verifies `sig` over a precomputed message `digest` matching `alg.digest()` using RSA
/// PKCS#1 v1.5 (DigestInfo-prefixed) or fixed-width IEEE P1363 ECDSA (accepting both low-S
/// and high-S signatures).
///
/// For `EcdsaSha512` (P-521), callers must pass the raw 64-byte SHA-512 digest without
/// left-padding (safe on `p521 >= 0.14.1` / `ecdsa >= 0.17.1`).
pub(crate) fn verify_prehash(
    key: &PublicKey,
    alg: SignatureAlgorithm,
    digest: &[u8],
    sig: &[u8],
) -> Result<bool, CryptoError> {
    verify_prehash_inner(key, alg, digest, sig, false)
}

/// Only HTTP-Redirect accepts strict DER as well as IEEE P1363 ECDSA signatures.
pub(crate) fn verify_redirect_prehash(
    key: &PublicKey,
    alg: SignatureAlgorithm,
    digest: &[u8],
    sig: &[u8],
) -> Result<bool, CryptoError> {
    verify_prehash_inner(key, alg, digest, sig, true)
}

fn verify_prehash_inner(
    key: &PublicKey,
    alg: SignatureAlgorithm,
    digest: &[u8],
    sig: &[u8],
    allow_der: bool,
) -> Result<bool, CryptoError> {
    assert_eq!(
        digest.len(),
        alg.digest().output_len(),
        "prehash digest length must match signature algorithm digest"
    );
    match (key.inner(), alg) {
        (PublicKeyInner::Rsa(k), SignatureAlgorithm::RsaSha256) => {
            Ok(rsa_verify_prehash::<Sha256>(k, digest, sig))
        }
        (PublicKeyInner::Rsa(k), SignatureAlgorithm::RsaSha384) => {
            Ok(rsa_verify_prehash::<Sha384>(k, digest, sig))
        }
        (PublicKeyInner::Rsa(k), SignatureAlgorithm::RsaSha512) => {
            Ok(rsa_verify_prehash::<Sha512>(k, digest, sig))
        }
        (PublicKeyInner::Rsa(k), SignatureAlgorithm::RsaSha224) => {
            Ok(rsa_verify_prehash::<Sha224>(k, digest, sig))
        }
        #[cfg(feature = "sha1")]
        (PublicKeyInner::Rsa(k), SignatureAlgorithm::RsaSha1) => {
            Ok(rsa_verify_prehash::<sha1::Sha1>(k, digest, sig))
        }
        #[cfg(not(feature = "sha1"))]
        (_, SignatureAlgorithm::RsaSha1) => Err(CryptoError::SignatureAlgorithmNotAllowed {
            algorithm: alg.uri().to_owned(),
        }),
        (PublicKeyInner::P256(k), SignatureAlgorithm::EcdsaSha256) => {
            ecdsa_verify_prehash!(
                k,
                p256::ecdsa::VerifyingKey,
                p256::ecdsa::Signature,
                digest,
                sig,
                allow_der
            )
        }
        (PublicKeyInner::P384(k), SignatureAlgorithm::EcdsaSha384) => {
            ecdsa_verify_prehash!(
                k,
                p384::ecdsa::VerifyingKey,
                p384::ecdsa::Signature,
                digest,
                sig,
                allow_der
            )
        }
        (PublicKeyInner::P521(k), SignatureAlgorithm::EcdsaSha512) => {
            ecdsa_verify_prehash!(
                k,
                p521::ecdsa::VerifyingKey,
                p521::ecdsa::Signature,
                digest,
                sig,
                allow_der
            )
        }
        _ => Err(CryptoError::KeyAlgorithmMismatch),
    }
}
