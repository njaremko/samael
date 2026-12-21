//! Backend-agnostic asymmetric key types and strict PEM/DER codecs.

use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose};
use der::Decode as _;
use p256::elliptic_curve::Generate as _;
use pkcs1::{DecodeRsaPublicKey as _, RsaPrivateKeyRef};
use pkcs8::{EncodePrivateKey as _, ObjectIdentifier, PrivateKeyInfoRef};
use rsa::traits::PublicKeyParts as _;
use rsa::{PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};
use sec1::{EcParameters, EcPrivateKey};
use spki::{EncodePublicKey as _, SubjectPublicKeyInfoRef};
use zeroize::Zeroizing;

use samael_core::algorithms::SignatureAlgorithm;

use crate::error::CryptoError;
use crate::rng::{EntropySource, RandCoreAdapter, SystemRng};
use crate::secrets::{SecretBytes, SecretString};

const MAX_KEY_PEM_BYTES: usize = 64 * 1024;
const MAX_KEY_DER_BYTES: usize = 64 * 1024;
/// Minimum accepted RSA public exponent (`65537`, Fermat prime F4).
const MIN_RSA_PUBLIC_EXPONENT: u32 = 65_537;
const RSA_SMALL_EXPONENT_REASON: &str = "RSA public exponent must be at least 65537";

const OID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_SECP521R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");

fn check_private_key_der_len(der: &[u8]) -> Result<(), CryptoError> {
    if der.len() > MAX_KEY_DER_BYTES {
        return Err(CryptoError::InvalidPrivateKey {
            reason: "private key DER exceeds maximum size",
        });
    }
    Ok(())
}

fn unsigned_bit_len(bytes: &[u8]) -> usize {
    let Some(first) = bytes.iter().position(|&b| b != 0) else {
        return 0;
    };
    let rest = &bytes[first..];
    (rest.len() - 1) * 8 + (8 - rest[0].leading_zeros() as usize)
}

fn validate_rsa_modulus_bits(pkcs1_key: &RsaPrivateKeyRef<'_>) -> Result<(), CryptoError> {
    let bits = unsigned_bit_len(pkcs1_key.modulus.as_bytes());
    if !(RsaPublicKey::MIN_SIZE..=RsaPublicKey::MAX_SIZE).contains(&bits) {
        return Err(CryptoError::InvalidPrivateKey {
            reason: "RSA private key modulus size is outside 1024..=8192 bits",
        });
    }
    Ok(())
}

fn is_valid_rsa_public_exponent_be(bytes: &[u8]) -> bool {
    let Some(first) = bytes.iter().position(|&b| b != 0) else {
        return false;
    };
    let rest = &bytes[first..];
    match rest.len() {
        0..=2 => false,
        3 => u32::from_be_bytes([0, rest[0], rest[1], rest[2]]) >= MIN_RSA_PUBLIC_EXPONENT,
        _ => true,
    }
}

fn validate_rsa_public_exponent(key: &RsaPublicKey) -> Result<(), CryptoError> {
    if key.e() < &rsa::BoxedUint::from(MIN_RSA_PUBLIC_EXPONENT) {
        return Err(CryptoError::InvalidPublicKey {
            reason: RSA_SMALL_EXPONENT_REASON,
        });
    }
    Ok(())
}

fn parse_rsa_pkcs1_der(der: &[u8], reason: &'static str) -> Result<RsaPrivateKey, CryptoError> {
    let pkcs1_key =
        RsaPrivateKeyRef::from_der(der).map_err(|_| CryptoError::InvalidPrivateKey { reason })?;
    validate_rsa_modulus_bits(&pkcs1_key)?;
    if !is_valid_rsa_public_exponent_be(pkcs1_key.public_exponent.as_bytes()) {
        return Err(CryptoError::InvalidPrivateKey {
            reason: RSA_SMALL_EXPONENT_REASON,
        });
    }
    RsaPrivateKey::try_from(pkcs1_key).map_err(|_| CryptoError::InvalidPrivateKey { reason })
}

fn is_standard_sec1_point_tag(raw: &[u8]) -> bool {
    matches!(raw.first(), Some(0x02..=0x04))
}

fn ec_field_bytes(curve: ObjectIdentifier) -> Option<usize> {
    match curve {
        OID_SECP256R1 => Some(32),
        OID_SECP384R1 => Some(48),
        OID_SECP521R1 => Some(66),
        _ => None,
    }
}

fn validate_ec_private_key(
    curve: ObjectIdentifier,
    ec_key: &EcPrivateKey<'_>,
) -> Result<(), CryptoError> {
    let Some(expected_len) = ec_field_bytes(curve) else {
        return Err(CryptoError::UnsupportedKeyAlgorithm {
            oid: curve.to_string(),
        });
    };
    if ec_key.private_key.len() != expected_len {
        return Err(CryptoError::InvalidPrivateKey {
            reason: "EC private key scalar has invalid length",
        });
    }
    if let Some(pk) = ec_key.public_key
        && !is_standard_sec1_point_tag(pk)
    {
        return Err(CryptoError::InvalidPrivateKey {
            reason: "EC private key contains unsupported SEC1 point encoding",
        });
    }
    Ok(())
}

macro_rules! parse_ec_key {
    ($curve:expr, $input:expr, $inner:ident, $p256:ty, $p384:ty, $p521:ty, $err:ident, $fmt:literal) => {
        match $curve {
            OID_SECP256R1 => {
                $inner::P256(<$p256>::try_from($input).map(Into::into).map_err(|_| {
                    CryptoError::$err {
                        reason: concat!("invalid P-256 ", $fmt),
                    }
                })?)
            }
            OID_SECP384R1 => {
                $inner::P384(<$p384>::try_from($input).map(Into::into).map_err(|_| {
                    CryptoError::$err {
                        reason: concat!("invalid P-384 ", $fmt),
                    }
                })?)
            }
            OID_SECP521R1 => {
                $inner::P521(<$p521>::try_from($input).map(Into::into).map_err(|_| {
                    CryptoError::$err {
                        reason: concat!("invalid P-521 ", $fmt),
                    }
                })?)
            }
            other => {
                return Err(CryptoError::UnsupportedKeyAlgorithm {
                    oid: other.to_string(),
                });
            }
        }
    };
}

/// Asymmetric key algorithm family and curve.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyAlgorithm {
    /// RSA key.
    Rsa,
    /// NIST P-256 (`secp256r1`) elliptic-curve key.
    EcP256,
    /// NIST P-384 (`secp384r1`) elliptic-curve key.
    EcP384,
    /// NIST P-521 (`secp521r1`) elliptic-curve key.
    EcP521,
}

impl fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Rsa => "RSA",
            Self::EcP256 => "ECDSA P-256",
            Self::EcP384 => "ECDSA P-384",
            Self::EcP521 => "ECDSA P-521",
        })
    }
}

/// Key generation parameters for [`PrivateKey::generate`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeySpec {
    /// 2048-bit RSA key.
    Rsa2048,
    /// 3072-bit RSA key.
    Rsa3072,
    /// 4096-bit RSA key.
    Rsa4096,
    /// NIST P-256 (`secp256r1`) elliptic-curve key.
    EcP256,
    /// NIST P-384 (`secp384r1`) elliptic-curve key.
    EcP384,
    /// NIST P-521 (`secp521r1`) elliptic-curve key.
    EcP521,
}

pub(crate) enum PrivateKeyInner {
    Rsa(RsaPrivateKey),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    P521(p521::ecdsa::SigningKey),
}

/// An asymmetric private key (RSA or NIST ECDSA P-256/P-384/P-521).
///
/// Cloning is `O(1)` via an internal `Arc`. Dropping the final clone releases the
/// underlying key; zeroization is subject to the upstream caveats below.
/// [`fmt::Debug`] is redacted, and equality is intentionally omitted (compare
/// [`Self::public_key`] instead).
///
/// PEM and DER inputs are limited to 64 KiB each. RSA keys must have a modulus of
/// `1024..=8192` bits and a public exponent `e >= 65537`. These parse-time limits are
/// fixed. The configurable [`crate::SignaturePolicy::min_rsa_bits`] applies at signing
/// and verification time.
///
/// # Upstream zeroization caveats
/// - In `rsa` 0.10.0, `PrecomputedValues::zeroize` omits `qinv` (and the secret prime `p`
///   retained inside `BoxedMontyParams`), so those CRT precomputation values may remain in
///   memory after an RSA `PrivateKey` is dropped, and RSA operations leave transient
///   `BoxedUint` / Montgomery intermediates unzeroized on the heap.
/// - In `rfc6979` 0.6.0 / `ecdsa` 0.17.1, ECDSA signing leaves the deterministic nonce `k` and
///   `HmacDrbg` state unzeroized on the stack.
#[derive(Clone)]
pub struct PrivateKey(Arc<PrivateKeyInner>);

impl PrivateKey {
    pub(crate) fn inner(&self) -> &PrivateKeyInner {
        &self.0
    }

    #[cfg(feature = "xmlenc")]
    pub(crate) fn as_rsa(&self) -> Option<&RsaPrivateKey> {
        match &*self.0 {
            PrivateKeyInner::Rsa(key) => Some(key),
            _ => None,
        }
    }

    /// Parses a single unencrypted private key from PEM bytes.
    ///
    /// Accepts `PRIVATE KEY` (PKCS#8), `RSA PRIVATE KEY` (PKCS#1), and `EC PRIVATE KEY` (SEC1).
    /// A single `EC PARAMETERS` block is accepted only when it encodes a valid `NamedCurve` OID
    /// matching an immediately following `EC PRIVATE KEY` block (or supplying the curve when the
    /// `EC PRIVATE KEY` omits its optional inline `[0] parameters` field). Rejects encrypted keys,
    /// unknown labels, duplicate key blocks, leading text / OpenSSL bag attributes outside PEM
    /// markers, trailing garbage, and inputs larger than 64 KiB.
    pub fn from_pem(pem: &[u8]) -> Result<Self, CryptoError> {
        let blocks = parse_pem_blocks(pem, MAX_KEY_PEM_BYTES, 2)?;
        let mut found: Option<Self> = None;
        let mut ec_params_curve: Option<ObjectIdentifier> = None;

        for block in blocks {
            if block.label == "EC PARAMETERS" {
                if found.is_some() || ec_params_curve.is_some() {
                    return Err(CryptoError::InvalidPem {
                        reason: "unexpected EC PARAMETERS block",
                    });
                }
                let EcParameters::NamedCurve(oid) =
                    EcParameters::from_der(&block.der).map_err(|_| CryptoError::InvalidPem {
                        reason: "invalid EC PARAMETERS DER encoding",
                    })?;
                ec_params_curve = Some(oid);
                continue;
            }

            if found.is_some() {
                return Err(CryptoError::InvalidPem {
                    reason: "multiple private keys in PEM input",
                });
            }

            let expected_curve = ec_params_curve.take();
            if expected_curve.is_some() && block.label != "EC PRIVATE KEY" {
                return Err(CryptoError::InvalidPem {
                    reason: "EC PARAMETERS must be followed by EC PRIVATE KEY",
                });
            }

            let parsed = match block.label {
                "PRIVATE KEY" => Self::from_pkcs8_der(&block.der)?,
                "RSA PRIVATE KEY" => Self::from_rsa_pkcs1_der(&block.der)?,
                "EC PRIVATE KEY" => Self::from_ec_sec1_der_with_curve(&block.der, expected_curve)?,
                "ENCRYPTED PRIVATE KEY" => {
                    return Err(CryptoError::UnsupportedKeyFormat {
                        reason: "encrypted PKCS#8 private keys are not supported",
                    });
                }
                _ => {
                    return Err(CryptoError::UnsupportedKeyFormat {
                        reason: "unsupported PEM block label for private key",
                    });
                }
            };

            found = Some(parsed);
        }

        if ec_params_curve.is_some() {
            return Err(CryptoError::InvalidPem {
                reason: "EC PARAMETERS block not followed by EC PRIVATE KEY",
            });
        }

        found.ok_or(CryptoError::InvalidPem {
            reason: "no private key block found in PEM input",
        })
    }

    /// Parses an unencrypted PKCS#8 `PrivateKeyInfo` DER private key.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, CryptoError> {
        check_private_key_der_len(der)?;
        let info =
            PrivateKeyInfoRef::try_from(der).map_err(|_| CryptoError::InvalidPrivateKey {
                reason: "invalid PKCS#8 DER encoding",
            })?;
        let pkcs8_public_key = info.public_key;

        let inner = match info.algorithm.oid {
            OID_RSA_ENCRYPTION => {
                if info.algorithm.parameters_any().ok() != Some(der::AnyRef::NULL) {
                    return Err(CryptoError::InvalidPrivateKey {
                        reason: "invalid RSA PKCS#8 private key",
                    });
                }
                let key = parse_rsa_pkcs1_der(
                    info.private_key.as_bytes(),
                    "invalid RSA PKCS#8 private key",
                )?;
                PrivateKeyInner::Rsa(key)
            }
            OID_EC_PUBLIC_KEY => {
                let curve = info.algorithm.parameters_oid().map_err(|_| {
                    CryptoError::InvalidPrivateKey {
                        reason: "missing or invalid EC curve OID in PKCS#8 key",
                    }
                })?;
                if ec_field_bytes(curve).is_none() {
                    return Err(CryptoError::UnsupportedKeyAlgorithm {
                        oid: curve.to_string(),
                    });
                }
                let ec_key = EcPrivateKey::try_from(info.private_key.as_bytes()).map_err(|_| {
                    CryptoError::InvalidPrivateKey {
                        reason: "invalid EC PKCS#8 private key",
                    }
                })?;
                validate_ec_private_key(curve, &ec_key)?;
                parse_ec_key!(
                    curve,
                    ec_key,
                    PrivateKeyInner,
                    p256::SecretKey,
                    p384::SecretKey,
                    p521::SecretKey,
                    InvalidPrivateKey,
                    "PKCS#8 private key"
                )
            }
            other => {
                return Err(CryptoError::UnsupportedKeyAlgorithm {
                    oid: other.to_string(),
                });
            }
        };

        if let Some(pub_bits) = pkcs8_public_key {
            const MISMATCH: CryptoError = CryptoError::InvalidPrivateKey {
                reason: "PKCS#8 public key does not match private key",
            };
            let raw = pub_bits.as_bytes().ok_or(MISMATCH)?;
            let matches = match &inner {
                PrivateKeyInner::Rsa(key) => RsaPublicKey::from_pkcs1_der(raw)
                    .is_ok_and(|parsed| parsed == key.to_public_key()),
                PrivateKeyInner::P256(key) => {
                    is_standard_sec1_point_tag(raw)
                        && p256::PublicKey::from_sec1_bytes(raw).is_ok_and(|parsed| {
                            parsed == p256::PublicKey::from(key.verifying_key())
                        })
                }
                PrivateKeyInner::P384(key) => {
                    is_standard_sec1_point_tag(raw)
                        && p384::PublicKey::from_sec1_bytes(raw).is_ok_and(|parsed| {
                            parsed == p384::PublicKey::from(key.verifying_key())
                        })
                }
                PrivateKeyInner::P521(key) => {
                    is_standard_sec1_point_tag(raw)
                        && p521::PublicKey::from_sec1_bytes(raw).is_ok_and(|parsed| {
                            parsed == p521::PublicKey::from(key.verifying_key())
                        })
                }
            };
            if !matches {
                return Err(MISMATCH);
            }
        }

        Ok(Self(Arc::new(inner)))
    }

    /// Parses a PKCS#1 `RSAPrivateKey` DER private key.
    pub fn from_rsa_pkcs1_der(der: &[u8]) -> Result<Self, CryptoError> {
        check_private_key_der_len(der)?;
        let key = parse_rsa_pkcs1_der(der, "invalid RSA PKCS#1 private key")?;
        Ok(Self(Arc::new(PrivateKeyInner::Rsa(key))))
    }

    /// Parses a SEC1 `ECPrivateKey` DER private key.
    ///
    /// Requires explicit `NamedCurve` parameters identifying P-256, P-384, or P-521.
    pub fn from_ec_sec1_der(der: &[u8]) -> Result<Self, CryptoError> {
        Self::from_ec_sec1_der_with_curve(der, None)
    }

    fn from_ec_sec1_der_with_curve(
        der: &[u8],
        expected_curve: Option<ObjectIdentifier>,
    ) -> Result<Self, CryptoError> {
        check_private_key_der_len(der)?;
        let parsed = EcPrivateKey::try_from(der).map_err(|_| CryptoError::InvalidPrivateKey {
            reason: "invalid SEC1 EC private key DER",
        })?;
        let curve = match (parsed.parameters, expected_curve) {
            (Some(EcParameters::NamedCurve(inline)), Some(expected)) => {
                if inline != expected {
                    return Err(CryptoError::InvalidPrivateKey {
                        reason: "EC PARAMETERS curve OID does not match EC PRIVATE KEY",
                    });
                }
                inline
            }
            (Some(EcParameters::NamedCurve(inline)), None) => inline,
            (None, Some(expected)) => expected,
            (None, None) => {
                return Err(CryptoError::InvalidPrivateKey {
                    reason: "SEC1 EC private key is missing NamedCurve parameters",
                });
            }
        };
        validate_ec_private_key(curve, &parsed)?;
        let inner = parse_ec_key!(
            curve,
            parsed,
            PrivateKeyInner,
            p256::SecretKey,
            p384::SecretKey,
            p521::SecretKey,
            InvalidPrivateKey,
            "SEC1 private key"
        );
        Ok(Self(Arc::new(inner)))
    }

    /// Generates a new private key according to `spec` using the operating system CSPRNG.
    pub fn generate(spec: KeySpec) -> Result<Self, CryptoError> {
        Self::generate_inner(spec, &mut SystemRng)
    }

    /// Generates a new private key according to `spec` using `rng`.
    ///
    /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
    pub fn generate_with_rng<R: EntropySource + ?Sized>(
        spec: KeySpec,
        mut rng: &mut R,
    ) -> Result<Self, CryptoError> {
        Self::generate_inner(spec, &mut rng)
    }

    fn generate_inner(spec: KeySpec, rng: &mut dyn EntropySource) -> Result<Self, CryptoError> {
        let mut adapter = RandCoreAdapter::new(rng);
        let map_rsa = |err, adapter: &mut RandCoreAdapter<'_, dyn EntropySource>| match err {
            rsa::Error::Rng => CryptoError::from(adapter.take_error()),
            _ => CryptoError::KeyGenerationFailed,
        };
        macro_rules! generate_ec_key {
            ($secret_key:ty, $variant:ident) => {
                'generate: {
                    // `elliptic-curve` 0.14.3's `SecretKey::try_generate_from_rng` delegates to
                    // `crypto-bigint::try_random_mod_vartime`, which accepts `0 < n` (panicking in
                    // debug builds or yielding a degenerate `d = 0` keypair in release builds).
                    for _ in 0..64 {
                        let sk = <$secret_key>::try_generate_from_rng(&mut adapter)
                            .map_err(|_| CryptoError::from(adapter.take_error()))?;
                        if !bool::from(sk.as_scalar_value().is_zero()) {
                            break 'generate PrivateKeyInner::$variant(sk.into());
                        }
                    }
                    return Err(CryptoError::KeyGenerationFailed);
                }
            };
        }
        let inner = match spec {
            KeySpec::Rsa2048 => PrivateKeyInner::Rsa(
                RsaPrivateKey::new(&mut adapter, 2048).map_err(|err| map_rsa(err, &mut adapter))?,
            ),
            KeySpec::Rsa3072 => PrivateKeyInner::Rsa(
                RsaPrivateKey::new(&mut adapter, 3072).map_err(|err| map_rsa(err, &mut adapter))?,
            ),
            KeySpec::Rsa4096 => PrivateKeyInner::Rsa(
                RsaPrivateKey::new(&mut adapter, 4096).map_err(|err| map_rsa(err, &mut adapter))?,
            ),
            KeySpec::EcP256 => generate_ec_key!(p256::SecretKey, P256),
            KeySpec::EcP384 => generate_ec_key!(p384::SecretKey, P384),
            KeySpec::EcP521 => generate_ec_key!(p521::SecretKey, P521),
        };
        Ok(Self(Arc::new(inner)))
    }

    /// Serializes this private key as unencrypted PKCS#8 DER wrapped in [`SecretBytes`].
    pub fn to_pkcs8_der(&self) -> Result<SecretBytes, CryptoError> {
        let doc = match &*self.0 {
            PrivateKeyInner::Rsa(key) => key.to_pkcs8_der(),
            PrivateKeyInner::P256(key) => key.to_pkcs8_der(),
            PrivateKeyInner::P384(key) => key.to_pkcs8_der(),
            PrivateKeyInner::P521(key) => key.to_pkcs8_der(),
        }
        .map_err(|_| CryptoError::KeyEncodingFailed)?;
        Ok(SecretBytes::from_zeroizing(doc.to_bytes()))
    }

    /// Serializes this private key as unencrypted PKCS#8 PEM with LF line endings, wrapped in
    /// [`SecretString`].
    pub fn to_pkcs8_pem(&self) -> Result<SecretString, CryptoError> {
        const LABEL: &str = "PRIVATE KEY";
        let der = self.to_pkcs8_der()?;
        let encoded_len = der::pem::encoded_len(LABEL, der::pem::LineEnding::LF, der.as_slice())
            .map_err(|_| CryptoError::KeyEncodingFailed)?;
        let mut buf = Zeroizing::new(vec![0u8; encoded_len]);
        let written_len =
            der::pem::encode(LABEL, der::pem::LineEnding::LF, der.as_slice(), &mut buf)
                .map_err(|_| CryptoError::KeyEncodingFailed)?
                .len();
        if written_len != encoded_len {
            return Err(CryptoError::KeyEncodingFailed);
        }
        SecretString::try_from_bytes(SecretBytes::from_zeroizing(buf))
            .map_err(|_| CryptoError::KeyEncodingFailed)
    }

    /// Derives the corresponding public key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        let inner = match &*self.0 {
            PrivateKeyInner::Rsa(key) => PublicKeyInner::Rsa(key.to_public_key()),
            PrivateKeyInner::P256(key) => {
                PublicKeyInner::P256(p256::PublicKey::from(key.verifying_key()))
            }
            PrivateKeyInner::P384(key) => {
                PublicKeyInner::P384(p384::PublicKey::from(key.verifying_key()))
            }
            PrivateKeyInner::P521(key) => {
                PublicKeyInner::P521(p521::PublicKey::from(key.verifying_key()))
            }
        };
        PublicKey(Arc::new(inner))
    }

    /// Returns the algorithm family and curve of this key.
    #[must_use]
    pub fn key_algorithm(&self) -> KeyAlgorithm {
        match &*self.0 {
            PrivateKeyInner::Rsa(_) => KeyAlgorithm::Rsa,
            PrivateKeyInner::P256(_) => KeyAlgorithm::EcP256,
            PrivateKeyInner::P384(_) => KeyAlgorithm::EcP384,
            PrivateKeyInner::P521(_) => KeyAlgorithm::EcP521,
        }
    }

    /// Returns the RSA modulus length in bits, or `None` for elliptic-curve keys.
    #[must_use]
    pub fn rsa_bits(&self) -> Option<usize> {
        match &*self.0 {
            PrivateKeyInner::Rsa(key) => Some(key.n().bit_width() as usize),
            _ => None,
        }
    }

    /// Returns the default XMLDSig signature algorithm for this private key.
    #[must_use]
    pub fn default_signature_algorithm(&self) -> SignatureAlgorithm {
        match &*self.0 {
            PrivateKeyInner::Rsa(_) => SignatureAlgorithm::RsaSha256,
            PrivateKeyInner::P256(_) => SignatureAlgorithm::EcdsaSha256,
            PrivateKeyInner::P384(_) => SignatureAlgorithm::EcdsaSha384,
            PrivateKeyInner::P521(_) => SignatureAlgorithm::EcdsaSha512,
        }
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.rsa_bits() {
            Some(bits) => write!(f, "PrivateKey(Rsa-{bits}, <redacted>)"),
            None => write!(f, "PrivateKey({:?}, <redacted>)", self.key_algorithm()),
        }
    }
}

#[derive(PartialEq, Eq)]
pub(crate) enum PublicKeyInner {
    Rsa(RsaPublicKey),
    P256(p256::PublicKey),
    P384(p384::PublicKey),
    P521(p521::PublicKey),
}

/// An asymmetric public key (RSA or NIST ECDSA P-256/P-384/P-521).
///
/// Cloning is `O(1)` via an internal `Arc`. Equality compares `(n, e)` for RSA keys and
/// affine curve points for EC keys.
///
/// PEM and DER inputs are limited to 64 KiB each. RSA keys must have a modulus of
/// `1024..=8192` bits and a public exponent `e >= 65537`. These parse-time limits are
/// fixed. The configurable [`crate::SignaturePolicy::min_rsa_bits`] applies at signing
/// and verification time.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(Arc<PublicKeyInner>);

impl PublicKey {
    pub(crate) fn inner(&self) -> &PublicKeyInner {
        &self.0
    }

    /// Parses a single public key from PEM bytes (`PUBLIC KEY` SPKI or `RSA PUBLIC KEY` PKCS#1).
    ///
    /// Leading text, trailing data, and OpenSSL bag attributes outside PEM markers are rejected.
    pub fn from_pem(pem: &[u8]) -> Result<Self, CryptoError> {
        let blocks = parse_pem_blocks(pem, MAX_KEY_PEM_BYTES, 1)?;
        let Some(block) = blocks.first() else {
            return Err(CryptoError::InvalidPem {
                reason: "no public key block found in PEM input",
            });
        };
        match block.label {
            "PUBLIC KEY" => Self::from_spki_der(&block.der),
            "RSA PUBLIC KEY" => Self::from_rsa_pkcs1_der(&block.der),
            _ => Err(CryptoError::UnsupportedKeyFormat {
                reason: "unsupported PEM block label for public key",
            }),
        }
    }

    pub(crate) fn from_spki_ref(spki: SubjectPublicKeyInfoRef<'_>) -> Result<Self, CryptoError> {
        let inner = match spki.algorithm.oid {
            OID_RSA_ENCRYPTION => {
                let key =
                    RsaPublicKey::try_from(spki).map_err(|_| CryptoError::InvalidPublicKey {
                        reason: "invalid RSA SPKI public key",
                    })?;
                validate_rsa_public_exponent(&key)?;
                PublicKeyInner::Rsa(key)
            }
            OID_EC_PUBLIC_KEY => {
                let curve =
                    spki.algorithm
                        .parameters_oid()
                        .map_err(|_| CryptoError::InvalidPublicKey {
                            reason: "missing or invalid EC curve OID in SPKI key",
                        })?;
                if ec_field_bytes(curve).is_none() {
                    return Err(CryptoError::UnsupportedKeyAlgorithm {
                        oid: curve.to_string(),
                    });
                }
                let raw =
                    spki.subject_public_key
                        .as_bytes()
                        .ok_or(CryptoError::InvalidPublicKey {
                            reason: "EC SPKI public key has non-zero unused bits",
                        })?;
                if !is_standard_sec1_point_tag(raw) {
                    return Err(CryptoError::InvalidPublicKey {
                        reason: "unsupported EC SEC1 point encoding",
                    });
                }
                parse_ec_key!(
                    curve,
                    spki,
                    PublicKeyInner,
                    p256::PublicKey,
                    p384::PublicKey,
                    p521::PublicKey,
                    InvalidPublicKey,
                    "SPKI public key"
                )
            }
            other => {
                return Err(CryptoError::UnsupportedKeyAlgorithm {
                    oid: other.to_string(),
                });
            }
        };

        Ok(Self(Arc::new(inner)))
    }

    /// Parses a `SubjectPublicKeyInfo` (SPKI) DER-encoded public key.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, CryptoError> {
        if der.len() > MAX_KEY_DER_BYTES {
            return Err(CryptoError::InvalidPublicKey {
                reason: "public key DER exceeds maximum size",
            });
        }
        let info =
            SubjectPublicKeyInfoRef::from_der(der).map_err(|_| CryptoError::InvalidPublicKey {
                reason: "invalid SPKI DER encoding",
            })?;
        Self::from_spki_ref(info)
    }

    /// Parses a PKCS#1 `RSAPublicKey` DER-encoded public key.
    pub fn from_rsa_pkcs1_der(der: &[u8]) -> Result<Self, CryptoError> {
        if der.len() > MAX_KEY_DER_BYTES {
            return Err(CryptoError::InvalidPublicKey {
                reason: "public key DER exceeds maximum size",
            });
        }
        let key = RsaPublicKey::from_pkcs1_der(der).map_err(|_| CryptoError::InvalidPublicKey {
            reason: "invalid RSA PKCS#1 public key",
        })?;
        validate_rsa_public_exponent(&key)?;
        Ok(Self(Arc::new(PublicKeyInner::Rsa(key))))
    }

    /// Serializes this public key as `SubjectPublicKeyInfo` (SPKI) DER.
    pub fn to_spki_der(&self) -> Result<Vec<u8>, CryptoError> {
        let doc = match &*self.0 {
            PublicKeyInner::Rsa(key) => key.to_public_key_der(),
            PublicKeyInner::P256(key) => key.to_public_key_der(),
            PublicKeyInner::P384(key) => key.to_public_key_der(),
            PublicKeyInner::P521(key) => key.to_public_key_der(),
        }
        .map_err(|_| CryptoError::KeyEncodingFailed)?;
        Ok(doc.into_vec())
    }

    /// Serializes this public key as `SubjectPublicKeyInfo` (SPKI) PEM (`PUBLIC KEY`) with LF
    /// line endings.
    pub fn to_spki_pem(&self) -> Result<String, CryptoError> {
        let der = self.to_spki_der()?;
        der::pem::encode_string("PUBLIC KEY", der::pem::LineEnding::LF, &der)
            .map_err(|_| CryptoError::KeyEncodingFailed)
    }

    /// Returns the algorithm family and curve of this key.
    #[must_use]
    pub fn key_algorithm(&self) -> KeyAlgorithm {
        match &*self.0 {
            PublicKeyInner::Rsa(_) => KeyAlgorithm::Rsa,
            PublicKeyInner::P256(_) => KeyAlgorithm::EcP256,
            PublicKeyInner::P384(_) => KeyAlgorithm::EcP384,
            PublicKeyInner::P521(_) => KeyAlgorithm::EcP521,
        }
    }

    /// Returns the RSA modulus length in bits, or `None` for elliptic-curve keys.
    #[must_use]
    pub fn rsa_bits(&self) -> Option<usize> {
        match &*self.0 {
            PublicKeyInner::Rsa(key) => Some(key.n().bit_width() as usize),
            _ => None,
        }
    }
}

impl Hash for PublicKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key_algorithm().hash(state);
        match &*self.0 {
            PublicKeyInner::Rsa(key) => {
                key.n().to_be_bytes_trimmed_vartime().hash(state);
                key.e().to_be_bytes_trimmed_vartime().hash(state);
            }
            PublicKeyInner::P256(key) => key.to_sec1_bytes().hash(state),
            PublicKeyInner::P384(key) => key.to_sec1_bytes().hash(state),
            PublicKeyInner::P521(key) => key.to_sec1_bytes().hash(state),
        }
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.rsa_bits() {
            Some(bits) => write!(f, "PublicKey(Rsa-{bits})"),
            None => write!(f, "PublicKey({:?})", self.key_algorithm()),
        }
    }
}

pub(crate) struct PemBlock<'a> {
    pub(crate) label: &'a str,
    pub(crate) der: Zeroizing<Vec<u8>>,
}

fn is_valid_pem_label(label: &str) -> bool {
    !label.is_empty()
        && !label.starts_with(' ')
        && !label.ends_with(' ')
        && !label.contains("  ")
        && label
            .bytes()
            .all(|b| b == b' ' || (b.is_ascii_graphic() && b != b'-'))
}

// RFC 7468 §3: consume CRLF as one line ending before splitting on standalone CR.
fn pem_lines(text: &str) -> impl Iterator<Item = &str> {
    text.split_terminator('\n')
        .flat_map(|line| line.strip_suffix('\r').unwrap_or(line).split('\r'))
}

pub(crate) fn parse_pem_blocks(
    pem: &[u8],
    max_bytes: usize,
    max_blocks: usize,
) -> Result<Vec<PemBlock<'_>>, CryptoError> {
    if pem.len() > max_bytes {
        return Err(CryptoError::InvalidPem {
            reason: "PEM input exceeds maximum size",
        });
    }
    let text = std::str::from_utf8(pem).map_err(|_| CryptoError::InvalidPem {
        reason: "PEM input is not valid UTF-8",
    })?;

    let mut blocks = Vec::new();
    let mut current_label: Option<&str> = None;
    let mut b64 = Zeroizing::new(Vec::new());

    for line in pem_lines(text) {
        match current_label {
            None => {
                if line.bytes().all(|b| b == b' ' || b == b'\t') {
                    continue;
                }
                let Some(rest) = line.strip_prefix("-----BEGIN ") else {
                    return Err(CryptoError::InvalidPem {
                        reason: "unexpected data outside PEM block",
                    });
                };
                let Some(label) = rest.trim_end_matches([' ', '\t']).strip_suffix("-----") else {
                    return Err(CryptoError::InvalidPem {
                        reason: "malformed PEM BEGIN boundary",
                    });
                };
                if !is_valid_pem_label(label) {
                    return Err(CryptoError::InvalidPem {
                        reason: "invalid PEM block label",
                    });
                }
                if blocks.len() >= max_blocks {
                    return Err(CryptoError::InvalidPem {
                        reason: "too many PEM blocks",
                    });
                }
                if b64.capacity() == 0 {
                    b64 = Zeroizing::new(Vec::with_capacity(pem.len()));
                }
                current_label = Some(label);
                b64.clear();
            }
            Some(label) => {
                if let Some(rest) = line.strip_prefix("-----END ") {
                    let Some(end_label) = rest.trim_end_matches([' ', '\t']).strip_suffix("-----")
                    else {
                        return Err(CryptoError::InvalidPem {
                            reason: "malformed PEM END boundary",
                        });
                    };
                    if end_label != label {
                        return Err(CryptoError::InvalidPem {
                            reason: "mismatched PEM END label",
                        });
                    }
                    if b64.is_empty() {
                        return Err(CryptoError::InvalidPem {
                            reason: "empty PEM block body",
                        });
                    }
                    let mut der =
                        Zeroizing::new(vec![0u8; base64::decoded_len_estimate(b64.len())]);
                    let written = general_purpose::STANDARD
                        .decode_slice(&b64, &mut der)
                        .map_err(|_| CryptoError::InvalidPem {
                            reason: "invalid base64 in PEM block",
                        })?;
                    der.truncate(written);
                    blocks.push(PemBlock { label, der });
                    current_label = None;
                    b64.clear();
                    continue;
                }
                if line.contains(':') {
                    if label.contains("PRIVATE KEY") {
                        return Err(CryptoError::UnsupportedKeyFormat {
                            reason: "encrypted or header-bearing PEM private keys are not supported",
                        });
                    }
                    return Err(CryptoError::InvalidPem {
                        reason: "PEM encapsulated headers are not supported",
                    });
                }
                let trimmed = line.trim_end_matches([' ', '\t']);
                if trimmed.is_empty() {
                    return Err(CryptoError::InvalidPem {
                        reason: "blank line inside PEM block",
                    });
                }
                b64.extend_from_slice(trimmed.as_bytes());
            }
        }
    }

    if current_label.is_some() {
        return Err(CryptoError::InvalidPem {
            reason: "unterminated PEM block",
        });
    }

    Ok(blocks)
}

#[cfg(test)]
mod tests {
    use super::*;

    const IDP_RSA_KEY_DER: &[u8] = include_bytes!("../../../test_vectors/idp_private_key.der");
    const EC_PRIVATE_PEM: &[u8] = include_bytes!("../../../test_vectors/ec_private.pem");
    const EC_PRIVATE_DER: &[u8] = include_bytes!("../../../test_vectors/ec_private.der");
    const SP_PRIVATE_PEM: &[u8] = include_bytes!("../../../test_vectors/sp_private.pem");
    const PUBLIC_KEY_PEM: &[u8] = include_bytes!("../../../test_vectors/public_key.pem");
    const PUBLIC_KEY_DER: &[u8] = include_bytes!("../../../test_vectors/public_key.der");

    #[test]
    fn loads_rsa_and_ec_keys_and_round_trips_pkcs8_and_spki() {
        let rsa = PrivateKey::from_rsa_pkcs1_der(IDP_RSA_KEY_DER).unwrap();
        assert_eq!(rsa.key_algorithm(), KeyAlgorithm::Rsa);
        assert_eq!(rsa.rsa_bits(), Some(3072));
        assert_eq!(
            rsa.default_signature_algorithm(),
            SignatureAlgorithm::RsaSha256
        );
        assert_eq!(format!("{rsa:?}"), "PrivateKey(Rsa-3072, <redacted>)");
        let rsa_pkcs8 = rsa.to_pkcs8_der().unwrap();
        let rsa_reloaded = PrivateKey::from_pkcs8_der(&rsa_pkcs8).unwrap();
        assert_eq!(rsa.public_key(), rsa_reloaded.public_key());

        let ec_pem = PrivateKey::from_pem(EC_PRIVATE_PEM).unwrap();
        let ec_der = PrivateKey::from_pkcs8_der(EC_PRIVATE_DER).unwrap();
        assert_eq!(ec_pem.key_algorithm(), KeyAlgorithm::EcP256);
        assert_eq!(ec_pem.rsa_bits(), None);
        assert_eq!(ec_pem.public_key(), ec_der.public_key());
        assert_eq!(
            ec_pem.default_signature_algorithm(),
            SignatureAlgorithm::EcdsaSha256
        );
        assert_eq!(format!("{ec_pem:?}"), "PrivateKey(EcP256, <redacted>)");

        let sp = PrivateKey::from_pem(SP_PRIVATE_PEM).unwrap();
        assert_eq!(sp.rsa_bits(), Some(1024));

        let pub_pem = PublicKey::from_pem(PUBLIC_KEY_PEM).unwrap();
        let pub_der = PublicKey::from_spki_der(PUBLIC_KEY_DER).unwrap();
        assert_eq!(pub_pem, pub_der);
        assert_eq!(pub_der.to_spki_der().unwrap(), PUBLIC_KEY_DER);
        assert_eq!(pub_der.key_algorithm(), KeyAlgorithm::Rsa);
    }

    #[test]
    fn key_algorithm_display_names() {
        assert_eq!(KeyAlgorithm::Rsa.to_string(), "RSA");
        assert_eq!(KeyAlgorithm::EcP256.to_string(), "ECDSA P-256");
        assert_eq!(KeyAlgorithm::EcP384.to_string(), "ECDSA P-384");
        assert_eq!(KeyAlgorithm::EcP521.to_string(), "ECDSA P-521");
    }

    #[test]
    fn certificate_pem_accepts_rfc7468_line_endings() {
        let der = include_bytes!("../../../test_vectors/ec_cert.der");
        let cert = crate::Certificate::from_der(der.as_slice()).unwrap();
        let pem = cert.to_pem().unwrap();
        for eol in ["\n", "\r\n", "\r"] {
            let encoded = pem.replace('\n', eol);
            assert_eq!(
                crate::Certificate::from_pem(encoded.as_bytes()).unwrap(),
                cert
            );
        }
    }

    #[test]
    fn private_key_pem_accepts_rfc7468_line_endings() {
        let expected = PrivateKey::from_pkcs8_der(EC_PRIVATE_DER)
            .unwrap()
            .public_key();
        let pem = std::str::from_utf8(EC_PRIVATE_PEM).unwrap();
        for eol in ["\n", "\r\n", "\r"] {
            let encoded = pem.replace('\n', eol);
            let key = PrivateKey::from_pem(encoded.as_bytes()).unwrap();
            assert_eq!(key.public_key(), expected);
        }
    }

    #[test]
    fn pem_rejects_blank_lines_between_mixed_line_endings() {
        let pem = b"-----BEGIN PRIVATE KEY-----\r\r\nAAAA\n-----END PRIVATE KEY-----";
        assert!(matches!(
            PrivateKey::from_pem(pem),
            Err(CryptoError::InvalidPem {
                reason: "blank line inside PEM block"
            })
        ));
    }

    #[test]
    fn pem_rejects_misplaced_ec_params_encrypted_unknown_and_duplicates() {
        let ec_params =
            "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n";
        let sp_str = std::str::from_utf8(SP_PRIVATE_PEM).unwrap();

        // Dangling EC PARAMETERS at EOF.
        assert!(matches!(
            PrivateKey::from_pem(ec_params.as_bytes()),
            Err(CryptoError::InvalidPem { .. })
        ));
        // EC PARAMETERS followed by PRIVATE KEY (not EC PRIVATE KEY).
        assert!(matches!(
            PrivateKey::from_pem(format!("{ec_params}{sp_str}").as_bytes()),
            Err(CryptoError::InvalidPem { .. })
        ));
        // Duplicate private key blocks.
        assert!(matches!(
            PrivateKey::from_pem(format!("{sp_str}\n{sp_str}").as_bytes()),
            Err(CryptoError::InvalidPem { .. })
        ));
        // Encrypted PKCS#8 private key.
        assert!(matches!(
            PrivateKey::from_pem(
                b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"
            ),
            Err(CryptoError::UnsupportedKeyFormat { .. })
        ));
        // Unknown label.
        assert!(matches!(
            PrivateKey::from_pem(b"-----BEGIN BOGUS-----\nAAAA\n-----END BOGUS-----\n"),
            Err(CryptoError::UnsupportedKeyFormat { .. })
        ));
        // Oversized PEM.
        let huge = vec![b'A'; MAX_KEY_PEM_BYTES + 1];
        assert!(matches!(
            PrivateKey::from_pem(&huge),
            Err(CryptoError::InvalidPem { .. })
        ));
    }

    #[test]
    fn generates_ec_keys() {
        for (spec, alg) in [
            (KeySpec::EcP256, KeyAlgorithm::EcP256),
            (KeySpec::EcP384, KeyAlgorithm::EcP384),
            (KeySpec::EcP521, KeyAlgorithm::EcP521),
        ] {
            let key = PrivateKey::generate(spec).unwrap();
            assert_eq!(key.key_algorithm(), alg);
            let der = key.to_pkcs8_der().unwrap();
            let round = PrivateKey::from_pkcs8_der(&der).unwrap();
            assert_eq!(key.public_key(), round.public_key());
        }
    }

    #[test]
    fn rejects_out_of_range_rsa_private_key_modulus_sizes() {
        use der::Encode as _;
        use der::asn1::{OctetStringRef, UintRef};

        assert_eq!(unsigned_bit_len(&[]), 0);
        assert_eq!(unsigned_bit_len(&[0x00, 0x00]), 0);
        assert_eq!(unsigned_bit_len(&[0x00, 0x01]), 1);
        assert_eq!(unsigned_bit_len(&[0x00, 0x80, 0x00]), 16);

        let make_pkcs1_der = |modulus: &[u8]| -> Vec<u8> {
            let one = UintRef::new(&[1]).unwrap();
            let e = UintRef::new(&[0x01, 0x00, 0x01]).unwrap();
            RsaPrivateKeyRef {
                modulus: UintRef::new(modulus).unwrap(),
                public_exponent: e,
                private_exponent: one,
                prime1: one,
                prime2: one,
                exponent1: one,
                exponent2: one,
                coefficient: one,
                other_prime_infos: None,
            }
            .to_der()
            .unwrap()
        };
        let wrap_pkcs8 = |pkcs1_der: &[u8]| -> Vec<u8> {
            PrivateKeyInfoRef::new(pkcs1::ALGORITHM_ID, OctetStringRef::new(pkcs1_der).unwrap())
                .to_der()
                .unwrap()
        };

        let mut mod_512 = vec![0u8; 64];
        mod_512[0] = 0x80;
        let mut mod_1023 = vec![0xffu8; 128];
        mod_1023[0] = 0x7f;
        let mut mod_8193 = vec![0u8; 1025];
        mod_8193[0] = 0x01;

        for bad_mod in [mod_512, mod_1023, mod_8193] {
            let pkcs1_der = make_pkcs1_der(&bad_mod);
            let pkcs8_der = wrap_pkcs8(&pkcs1_der);
            assert!(matches!(
                PrivateKey::from_rsa_pkcs1_der(&pkcs1_der),
                Err(CryptoError::InvalidPrivateKey { reason }) if reason.contains("1024..=8192")
            ));
            assert!(matches!(
                PrivateKey::from_pkcs8_der(&pkcs8_der),
                Err(CryptoError::InvalidPrivateKey { reason }) if reason.contains("1024..=8192")
            ));
        }
    }

    #[test]
    fn validates_ec_parameters_pem_block() {
        use der::Encode as _;

        // Matching EC PARAMETERS (P-256) followed by P-256 EC PRIVATE KEY succeeds.
        let expected = PrivateKey::from_pem(EC_PRIVATE_PEM).unwrap();
        assert_eq!(expected.key_algorithm(), KeyAlgorithm::EcP256);

        let ec_pem_str = std::str::from_utf8(EC_PRIVATE_PEM).unwrap();
        let key_start = ec_pem_str.find("-----BEGIN EC PRIVATE KEY-----").unwrap();
        let ec_key_block = &ec_pem_str[key_start..];

        let with_params = |der_bytes: &[u8]| -> Vec<u8> {
            let b64 = general_purpose::STANDARD.encode(der_bytes);
            format!(
                "-----BEGIN EC PARAMETERS-----\n{b64}\n-----END EC PARAMETERS-----\n{ec_key_block}"
            )
            .into_bytes()
        };

        // Malformed DER (ASN.1 NULL and garbage) rejected as InvalidPem.
        for malformed in [
            &[0x05u8, 0x00][..],
            &[0x00, 0x00, 0x00][..],
            &[0x06, 0x01][..],
        ] {
            assert!(matches!(
                PrivateKey::from_pem(&with_params(malformed)),
                Err(CryptoError::InvalidPem { .. })
            ));
        }

        // Trailing byte after valid OID rejected as InvalidPem.
        let mut trailing = EcParameters::NamedCurve(OID_SECP256R1).to_der().unwrap();
        trailing.push(0x00);
        assert!(matches!(
            PrivateKey::from_pem(&with_params(&trailing)),
            Err(CryptoError::InvalidPem { .. })
        ));

        // Mismatched curve (P-384) and unknown OID rejected as InvalidPrivateKey.
        for wrong_oid in [OID_SECP384R1, ObjectIdentifier::new_unwrap("1.2.3.4")] {
            let der = EcParameters::NamedCurve(wrong_oid).to_der().unwrap();
            assert!(matches!(
                PrivateKey::from_pem(&with_params(&der)),
                Err(CryptoError::InvalidPrivateKey { .. })
            ));
        }

        // Duplicate EC PARAMETERS rejected.
        let p256_params_b64 = general_purpose::STANDARD
            .encode(EcParameters::NamedCurve(OID_SECP256R1).to_der().unwrap());
        let p256_params_block = format!(
            "-----BEGIN EC PARAMETERS-----\n{p256_params_b64}\n-----END EC PARAMETERS-----\n"
        );
        assert!(matches!(
            PrivateKey::from_pem(format!("{p256_params_block}{p256_params_block}").as_bytes()),
            Err(CryptoError::InvalidPem { .. })
        ));

        // EC PARAMETERS after EC PRIVATE KEY rejected.
        assert!(matches!(
            PrivateKey::from_pem(format!("{ec_key_block}\n{p256_params_block}").as_bytes()),
            Err(CryptoError::InvalidPem { .. })
        ));

        // EC PRIVATE KEY omitting inline [0] parameters uses preceding EC PARAMETERS OID.
        for (spec, curve_oid, wrong_oid) in [
            (KeySpec::EcP256, OID_SECP256R1, OID_SECP384R1),
            (KeySpec::EcP384, OID_SECP384R1, OID_SECP256R1),
            (KeySpec::EcP521, OID_SECP521R1, OID_SECP384R1),
        ] {
            let key = PrivateKey::generate(spec).unwrap();
            let pkcs8_der = key.to_pkcs8_der().unwrap();
            let info = PrivateKeyInfoRef::try_from(pkcs8_der.as_slice()).unwrap();
            let parsed_ec = EcPrivateKey::from_der(info.private_key.as_bytes()).unwrap();
            let stripped_der = EcPrivateKey {
                private_key: parsed_ec.private_key,
                parameters: None,
                public_key: parsed_ec.public_key,
            }
            .to_der()
            .unwrap();
            assert!(matches!(
                PrivateKey::from_ec_sec1_der(&stripped_der),
                Err(CryptoError::InvalidPrivateKey { .. })
            ));

            let stripped_b64 = general_purpose::STANDARD.encode(&stripped_der);
            let matching_params_b64 = general_purpose::STANDARD
                .encode(EcParameters::NamedCurve(curve_oid).to_der().unwrap());
            let matching_pem = format!(
                "-----BEGIN EC PARAMETERS-----\n{matching_params_b64}\n-----END EC PARAMETERS-----\n-----BEGIN EC PRIVATE KEY-----\n{stripped_b64}\n-----END EC PRIVATE KEY-----\n"
            );
            let loaded = PrivateKey::from_pem(matching_pem.as_bytes()).unwrap();
            assert_eq!(loaded.key_algorithm(), key.key_algorithm());
            assert_eq!(loaded.public_key(), key.public_key());

            let wrong_params_b64 = general_purpose::STANDARD
                .encode(EcParameters::NamedCurve(wrong_oid).to_der().unwrap());
            let wrong_pem = format!(
                "-----BEGIN EC PARAMETERS-----\n{wrong_params_b64}\n-----END EC PARAMETERS-----\n-----BEGIN EC PRIVATE KEY-----\n{stripped_b64}\n-----END EC PRIVATE KEY-----\n"
            );
            assert!(matches!(
                PrivateKey::from_pem(wrong_pem.as_bytes()),
                Err(CryptoError::InvalidPrivateKey { .. })
            ));
        }
    }

    #[test]
    fn to_pkcs8_pem_round_trips_rsa_and_ec_keys() {
        let keys = [
            PrivateKey::from_rsa_pkcs1_der(IDP_RSA_KEY_DER).unwrap(),
            PrivateKey::generate(KeySpec::EcP256).unwrap(),
            PrivateKey::generate(KeySpec::EcP384).unwrap(),
            PrivateKey::generate(KeySpec::EcP521).unwrap(),
        ];
        for key in keys {
            let pem = key.to_pkcs8_pem().unwrap();
            assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
            assert!(pem.ends_with("-----END PRIVATE KEY-----\n"));
            assert!(!pem.contains('\r'));
            let reloaded = PrivateKey::from_pem(pem.as_bytes()).unwrap();
            assert_eq!(reloaded.key_algorithm(), key.key_algorithm());
            assert_eq!(reloaded.public_key(), key.public_key());

            let pub_key = key.public_key();
            assert!(Arc::ptr_eq(&pub_key.0, &pub_key.clone().0));
            let spki_pem = pub_key.to_spki_pem().unwrap();
            assert!(spki_pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
            assert!(spki_pem.ends_with("-----END PUBLIC KEY-----\n"));
            assert!(!spki_pem.contains('\r'));
            let reloaded_pub = PublicKey::from_pem(spki_pem.as_bytes()).unwrap();
            assert_eq!(reloaded_pub, pub_key);
            assert_eq!(
                reloaded_pub.to_spki_der().unwrap(),
                pub_key.to_spki_der().unwrap()
            );
        }
    }

    #[test]
    fn validates_pkcs8_rsa_parameters_trailing_bytes_and_exact_modulus_bounds() {
        use der::Encode as _;
        use der::asn1::{OctetStringRef, UintRef};

        // Missing AlgorithmIdentifier.parameters rejected.
        let missing_params = PrivateKeyInfoRef::new(
            spki::AlgorithmIdentifierRef {
                oid: OID_RSA_ENCRYPTION,
                parameters: None,
            },
            OctetStringRef::new(IDP_RSA_KEY_DER).unwrap(),
        )
        .to_der()
        .unwrap();
        assert!(matches!(
            PrivateKey::from_pkcs8_der(&missing_params),
            Err(CryptoError::InvalidPrivateKey { .. })
        ));

        // Non-NULL AlgorithmIdentifier.parameters rejected.
        let non_null_params = PrivateKeyInfoRef::new(
            spki::AlgorithmIdentifierRef {
                oid: OID_RSA_ENCRYPTION,
                parameters: Some(der::AnyRef::new(der::Tag::Integer, &[0]).unwrap()),
            },
            OctetStringRef::new(IDP_RSA_KEY_DER).unwrap(),
        )
        .to_der()
        .unwrap();
        assert!(matches!(
            PrivateKey::from_pkcs8_der(&non_null_params),
            Err(CryptoError::InvalidPrivateKey { .. })
        ));

        // Trailing byte inside PKCS#8 private_key OCTET STRING rejected.
        let mut with_trailing = IDP_RSA_KEY_DER.to_vec();
        with_trailing.push(0x00);
        let trailing_pkcs8 = PrivateKeyInfoRef::new(
            pkcs1::ALGORITHM_ID,
            OctetStringRef::new(&with_trailing).unwrap(),
        )
        .to_der()
        .unwrap();
        assert!(matches!(
            PrivateKey::from_pkcs8_der(&trailing_pkcs8),
            Err(CryptoError::InvalidPrivateKey { .. })
        ));

        // Exact 1024-bit and 8192-bit bounds accepted.
        let mut mod_1024 = vec![0u8; 128];
        mod_1024[0] = 0x80;
        let mod_8192 = vec![0xffu8; 1024];
        assert_eq!(unsigned_bit_len(&mod_1024), 1024);
        assert_eq!(unsigned_bit_len(&mod_8192), 8192);

        let one = UintRef::new(&[1]).unwrap();
        let e = UintRef::new(&[0x01, 0x00, 0x01]).unwrap();
        for good_mod in [&mod_1024, &mod_8192] {
            let pkcs1_key = RsaPrivateKeyRef {
                modulus: UintRef::new(good_mod).unwrap(),
                public_exponent: e,
                private_exponent: one,
                prime1: one,
                prime2: one,
                exponent1: one,
                exponent2: one,
                coefficient: one,
                other_prime_infos: None,
            };
            assert!(validate_rsa_modulus_bits(&pkcs1_key).is_ok());
        }
    }

    #[test]
    fn validates_pkcs8_v2_public_key_and_pem_boundary_whitespace() {
        use der::Encode as _;
        use der::asn1::BitStringRef;
        use pkcs1::EncodeRsaPublicKey as _;

        // RFC 5958 v2 RSA publicKey: matching accepted, mismatched rejected.
        let rsa = PrivateKey::from_rsa_pkcs1_der(IDP_RSA_KEY_DER).unwrap();
        let rsa_pub_pkcs1 = match rsa.public_key().inner() {
            PublicKeyInner::Rsa(k) => k.to_pkcs1_der().unwrap(),
            _ => panic!("expected RSA public key"),
        };
        let rsa_pkcs8 = rsa.to_pkcs8_der().unwrap();
        let mut rsa_info = PrivateKeyInfoRef::try_from(rsa_pkcs8.as_slice()).unwrap();
        rsa_info.public_key = Some(BitStringRef::from_bytes(rsa_pub_pkcs1.as_bytes()).unwrap());
        let rsa_v2_ok = rsa_info.to_der().unwrap();
        assert_eq!(
            PrivateKey::from_pkcs8_der(&rsa_v2_ok).unwrap().public_key(),
            rsa.public_key()
        );

        let mut bad_rsa_pub = rsa_pub_pkcs1.as_bytes().to_vec();
        *bad_rsa_pub.last_mut().unwrap() ^= 0xff;
        rsa_info.public_key = Some(BitStringRef::from_bytes(&bad_rsa_pub).unwrap());
        let rsa_v2_bad = rsa_info.to_der().unwrap();
        assert!(matches!(
            PrivateKey::from_pkcs8_der(&rsa_v2_bad),
            Err(CryptoError::InvalidPrivateKey {
                reason: "PKCS#8 public key does not match private key",
            })
        ));

        // RFC 5958 v2 EC publicKey: matching accepted, other key rejected.
        let ec1 = PrivateKey::generate(KeySpec::EcP256).unwrap();
        let ec2 = PrivateKey::generate(KeySpec::EcP256).unwrap();
        let ec1_sec1 = match ec1.inner() {
            PrivateKeyInner::P256(k) => k.verifying_key().to_sec1_bytes(),
            _ => panic!("expected P-256 private key"),
        };
        let ec2_sec1 = match ec2.inner() {
            PrivateKeyInner::P256(k) => k.verifying_key().to_sec1_bytes(),
            _ => panic!("expected P-256 private key"),
        };
        let ec_pkcs8 = ec1.to_pkcs8_der().unwrap();
        let mut ec_info = PrivateKeyInfoRef::try_from(ec_pkcs8.as_slice()).unwrap();
        ec_info.public_key = Some(BitStringRef::from_bytes(&ec1_sec1).unwrap());
        let ec_v2_ok = ec_info.to_der().unwrap();
        assert_eq!(
            PrivateKey::from_pkcs8_der(&ec_v2_ok).unwrap().public_key(),
            ec1.public_key()
        );

        ec_info.public_key = Some(BitStringRef::from_bytes(&ec2_sec1).unwrap());
        let ec_v2_bad = ec_info.to_der().unwrap();
        assert!(matches!(
            PrivateKey::from_pkcs8_der(&ec_v2_bad),
            Err(CryptoError::InvalidPrivateKey {
                reason: "PKCS#8 public key does not match private key",
            })
        ));

        // Non-zero unused bits in publicKey BIT STRING rejected.
        ec_info.public_key = Some(BitStringRef::new(1, &[0x80]).unwrap());
        let ec_v2_unused = ec_info.to_der().unwrap();
        assert!(matches!(
            PrivateKey::from_pkcs8_der(&ec_v2_unused),
            Err(CryptoError::InvalidPrivateKey {
                reason: "PKCS#8 public key does not match private key",
            })
        ));

        // RFC 7468 trailing space/tab on BEGIN and END boundary lines accepted.
        let pem = ec1.to_pkcs8_pem().unwrap();
        let pem_ws = pem
            .replace(
                "-----BEGIN PRIVATE KEY-----",
                "-----BEGIN PRIVATE KEY----- \t ",
            )
            .replace("-----END PRIVATE KEY-----", "-----END PRIVATE KEY-----\t  ");
        assert_eq!(
            PrivateKey::from_pem(pem_ws.as_bytes())
                .unwrap()
                .public_key(),
            ec1.public_key()
        );

        // PublicKey Hash matches Eq.
        let hash_of = |k: &PublicKey| {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            k.hash(&mut h);
            h.finish()
        };
        assert_eq!(hash_of(&rsa.public_key()), hash_of(&rsa.public_key()));
        assert_eq!(hash_of(&ec1.public_key()), hash_of(&ec1.public_key()));
    }

    #[test]
    fn rejects_rsa_public_exponent_below_65537() {
        use der::Encode as _;
        use der::asn1::{OctetStringRef, UintRef};
        use pkcs1::EncodeRsaPublicKey as _;

        assert!(!is_valid_rsa_public_exponent_be(&[]));
        assert!(!is_valid_rsa_public_exponent_be(&[3]));
        assert!(!is_valid_rsa_public_exponent_be(&[0xff, 0xff]));
        assert!(!is_valid_rsa_public_exponent_be(&[0x01, 0x00, 0x00]));
        assert!(is_valid_rsa_public_exponent_be(&[0x01, 0x00, 0x01]));
        assert!(is_valid_rsa_public_exponent_be(&[0x00, 0x01, 0x00, 0x01]));
        assert!(is_valid_rsa_public_exponent_be(&[0x01, 0x00, 0x00, 0x00]));

        let rsa = PrivateKey::from_rsa_pkcs1_der(IDP_RSA_KEY_DER).unwrap();
        let modulus = match rsa.public_key().inner() {
            PublicKeyInner::Rsa(k) => k.n().clone(),
            _ => panic!("expected RSA public key"),
        };
        let idp_cert_der = include_bytes!("../../../test_vectors/idp_cert.der");

        for small_e in [3u32, 17, 65_535] {
            let small_pub =
                RsaPublicKey::new(modulus.clone().get(), rsa::BoxedUint::from(small_e)).unwrap();
            let spki_der = small_pub.to_public_key_der().unwrap();
            let pkcs1_pub_der = small_pub.to_pkcs1_der().unwrap();

            assert!(matches!(
                PublicKey::from_spki_der(spki_der.as_bytes()),
                Err(CryptoError::InvalidPublicKey { reason }) if reason.contains("65537")
            ));
            assert!(matches!(
                PublicKey::from_rsa_pkcs1_der(pkcs1_pub_der.as_bytes()),
                Err(CryptoError::InvalidPublicKey { reason }) if reason.contains("65537")
            ));

            let cert_der = crate::x509::tests::build_test_cert(
                idp_cert_der,
                None,
                Some(spki_der.as_bytes()),
                None,
            );
            let cert = crate::x509::Certificate::from_der(cert_der).unwrap();
            assert!(matches!(
                cert.public_key(),
                Err(CryptoError::InvalidPublicKey { reason }) if reason.contains("65537")
            ));
        }

        // Private keys (PKCS#1 and PKCS#8) with valid modulus length and e < 65537 are rejected.
        let mut mod_1024 = vec![0u8; 128];
        mod_1024[0] = 0x80;
        let one = UintRef::new(&[1]).unwrap();
        for bad_e in [&[3u8][..], &[0xff, 0xff][..]] {
            let pkcs1_der = RsaPrivateKeyRef {
                modulus: UintRef::new(&mod_1024).unwrap(),
                public_exponent: UintRef::new(bad_e).unwrap(),
                private_exponent: one,
                prime1: one,
                prime2: one,
                exponent1: one,
                exponent2: one,
                coefficient: one,
                other_prime_infos: None,
            }
            .to_der()
            .unwrap();
            let pkcs8_der = PrivateKeyInfoRef::new(
                pkcs1::ALGORITHM_ID,
                OctetStringRef::new(&pkcs1_der).unwrap(),
            )
            .to_der()
            .unwrap();
            assert!(matches!(
                PrivateKey::from_rsa_pkcs1_der(&pkcs1_der),
                Err(CryptoError::InvalidPrivateKey { reason }) if reason.contains("65537")
            ));
            assert!(matches!(
                PrivateKey::from_pkcs8_der(&pkcs8_der),
                Err(CryptoError::InvalidPrivateKey { reason }) if reason.contains("65537")
            ));
        }
    }

    #[test]
    fn generates_ec_keys_skipping_zero_scalar() {
        use crate::rng::EntropyError;
        use crate::signing::{sign, verify};

        struct ZeroThenOneRng {
            remaining_zeros: usize,
            total_bytes: usize,
        }

        impl EntropySource for ZeroThenOneRng {
            fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), EntropyError> {
                let zero_len = dest.len().min(self.remaining_zeros);
                dest[..zero_len].fill(0x00);
                dest[zero_len..].fill(0x01);
                self.remaining_zeros -= zero_len;
                self.total_bytes += dest.len();
                Ok(())
            }
        }

        for zeros in [63, 64] {
            let mut rng = ZeroThenOneRng {
                remaining_zeros: zeros * 32,
                total_bytes: 0,
            };
            let result = PrivateKey::generate_with_rng(KeySpec::EcP256, &mut rng);
            assert_eq!(rng.total_bytes, 64 * 32);
            if zeros == 64 {
                assert!(matches!(result, Err(CryptoError::KeyGenerationFailed)));
            } else {
                result.unwrap();
            }
        }

        for (spec, alg, sig_alg, scalar_bytes) in [
            (
                KeySpec::EcP256,
                KeyAlgorithm::EcP256,
                SignatureAlgorithm::EcdsaSha256,
                32,
            ),
            (
                KeySpec::EcP384,
                KeyAlgorithm::EcP384,
                SignatureAlgorithm::EcdsaSha384,
                48,
            ),
            (
                KeySpec::EcP521,
                KeyAlgorithm::EcP521,
                SignatureAlgorithm::EcdsaSha512,
                66,
            ),
        ] {
            let mut rng = ZeroThenOneRng {
                remaining_zeros: scalar_bytes,
                total_bytes: 0,
            };
            let key = PrivateKey::generate_with_rng(spec, &mut rng).unwrap();
            assert_eq!(key.key_algorithm(), alg);
            assert!(rng.total_bytes > scalar_bytes);

            let pkcs8 = key.to_pkcs8_der().unwrap();
            let reloaded = PrivateKey::from_pkcs8_der(&pkcs8).unwrap();
            assert_eq!(reloaded.public_key(), key.public_key());

            let msg = b"skip zero scalar";
            let sig = sign(&reloaded, sig_alg, msg).unwrap();
            assert!(verify(&reloaded.public_key(), sig_alg, msg, &sig).unwrap());
        }
    }

    #[test]
    fn rejects_compact_ec_point_and_short_ec_scalar() {
        use der::Encode as _;
        use der::asn1::{BitStringRef, OctetStringRef};

        let ec = PrivateKey::generate(KeySpec::EcP256).unwrap();
        let spki_der = ec.public_key().to_spki_der().unwrap();
        let mut spki = SubjectPublicKeyInfoRef::from_der(&spki_der).unwrap();
        let mut compact = [0u8; 33];
        compact[0] = 0x05;
        compact[1..].copy_from_slice(&spki.subject_public_key.as_bytes().unwrap()[1..33]);
        spki.subject_public_key = BitStringRef::from_bytes(&compact).unwrap();
        let compact_spki_der = spki.to_der().unwrap();
        assert!(matches!(
            PublicKey::from_spki_der(&compact_spki_der),
            Err(CryptoError::InvalidPublicKey { .. })
        ));

        let pkcs8_der = ec.to_pkcs8_der().unwrap();
        let mut info = PrivateKeyInfoRef::try_from(pkcs8_der.as_slice()).unwrap();
        info.public_key = Some(BitStringRef::from_bytes(&compact).unwrap());
        let compact_pkcs8_der = info.to_der().unwrap();
        assert!(matches!(
            PrivateKey::from_pkcs8_der(&compact_pkcs8_der),
            Err(CryptoError::InvalidPrivateKey { .. })
        ));

        let short_scalar = [0x01u8; 31];
        let short_sec1_der = EcPrivateKey {
            private_key: &short_scalar,
            parameters: Some(EcParameters::NamedCurve(OID_SECP256R1)),
            public_key: None,
        }
        .to_der()
        .unwrap();
        assert!(matches!(
            PrivateKey::from_ec_sec1_der(&short_sec1_der),
            Err(CryptoError::InvalidPrivateKey { .. })
        ));

        let short_pkcs8_inner = EcPrivateKey {
            private_key: &short_scalar,
            parameters: None,
            public_key: None,
        }
        .to_der()
        .unwrap();
        let curve_param_der = OID_SECP256R1.to_der().unwrap();
        let short_pkcs8_der = PrivateKeyInfoRef::new(
            spki::AlgorithmIdentifierRef {
                oid: OID_EC_PUBLIC_KEY,
                parameters: Some(der::AnyRef::from_der(&curve_param_der).unwrap()),
            },
            OctetStringRef::new(&short_pkcs8_inner).unwrap(),
        )
        .to_der()
        .unwrap();
        assert!(matches!(
            PrivateKey::from_pkcs8_der(&short_pkcs8_der),
            Err(CryptoError::InvalidPrivateKey { .. })
        ));
    }
}
