//! Validated X.509 certificate wrapper with lazy cached public key extraction and optional
//! self-signed certificate generation.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, OnceLock};

use der::Decode as _;
use jiff::Timestamp;

use samael_core::cert_encoding::{
    decode_base64_xml_bounded, encode_base64_compact, mime_encode_x509_cert,
};
use samael_core::ns::MAX_CERT_DER_BYTES;

use crate::error::CryptoError;
use crate::keys::{PrivateKey, PublicKey, parse_pem_blocks};
#[cfg(feature = "cert-builder")]
use crate::rng::{EntropySource, RandCoreAdapter, SystemRng};

/// Parameters for generating a self-signed X.509 v3 certificate.
///
/// Requires the `cert-builder` feature (enabled by the `idp` feature in the root `samael` crate).
#[cfg(feature = "cert-builder")]
#[cfg_attr(docsrs, doc(cfg(feature = "cert-builder")))]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CertificateParams<'a> {
    /// Subject common name (`CN`).
    pub common_name: &'a str,
    /// Issuer common name (`CN`).
    pub issuer_name: &'a str,
    /// Validity duration in whole days from the issuance timestamp.
    pub days_until_expiration: u32,
}

#[cfg(feature = "cert-builder")]
#[cfg_attr(docsrs, doc(cfg(feature = "cert-builder")))]
impl<'a> CertificateParams<'a> {
    /// Creates certificate generation parameters.
    #[must_use]
    pub const fn new(
        common_name: &'a str,
        issuer_name: &'a str,
        days_until_expiration: u32,
    ) -> Self {
        Self {
            common_name,
            issuer_name,
            days_until_expiration,
        }
    }
}

#[derive(Clone)]
enum CachedKeyError {
    UnsupportedAlgorithm(String),
    InvalidPublicKey(&'static str),
}

impl CachedKeyError {
    fn to_crypto_error(&self) -> CryptoError {
        match self {
            Self::UnsupportedAlgorithm(oid) => {
                CryptoError::UnsupportedKeyAlgorithm { oid: oid.clone() }
            }
            Self::InvalidPublicKey(reason) => CryptoError::InvalidPublicKey { reason },
        }
    }
}

fn parse_is_ca(tbs: &x509_cert::certificate::TbsCertificate) -> Result<bool, CryptoError> {
    use der::oid::AssociatedOid as _;
    use x509_cert::ext::pkix::BasicConstraints;

    let mut is_ca = None;
    if let Some(extensions) = tbs.extensions() {
        for ext in extensions {
            if ext.extn_id == BasicConstraints::OID {
                if is_ca.is_some() {
                    return Err(CryptoError::InvalidCertificate {
                        reason: "duplicate BasicConstraints extension",
                    });
                }
                let bc = BasicConstraints::from_der(ext.extn_value.as_bytes()).map_err(|_| {
                    CryptoError::InvalidCertificate {
                        reason: "invalid BasicConstraints extension",
                    }
                })?;
                if !bc.ca && bc.path_len_constraint.is_some() {
                    return Err(CryptoError::InvalidCertificate {
                        reason: "BasicConstraints pathLenConstraint set when cA is FALSE",
                    });
                }
                is_ca = Some(bc.ca);
            }
        }
    }
    Ok(is_ca.unwrap_or(false))
}

struct CertificateInner {
    der: Vec<u8>,
    not_before: Timestamp,
    not_after: Timestamp,
    is_ca: bool,
    public_key: OnceLock<Result<PublicKey, CachedKeyError>>,
}

/// A syntax-validated DER-encoded X.509 certificate.
///
/// Cloning is `O(1)` via an internal `Arc`. `from_der` eagerly validates ASN.1 DER syntax
/// and enforces [`MAX_CERT_DER_BYTES`], while [`Self::public_key`] extracts and caches the
/// public key lazily so metadata containing an unsupported rollover certificate (for example
/// Ed25519 alongside RSA) can still be parsed.
#[derive(Clone)]
pub struct Certificate(Arc<CertificateInner>);

impl Certificate {
    /// Parses and validates a DER-encoded X.509 certificate (bounded by [`MAX_CERT_DER_BYTES`]).
    ///
    /// Upstream `der` / `x509-cert` decoding accepts `UTCTime` values representing `>= 1970`
    /// (`1970-01-01T00:00:00Z` through `2049-12-31T23:59:59Z`); pre-1970 `UTCTime` (years
    /// `50..=69`) and pre-1970 `GeneralizedTime` timestamps are rejected. If a
    /// `BasicConstraints` (`2.5.29.19`) extension is present and malformed, duplicated, or sets
    /// `pathLenConstraint` with `cA = FALSE` (RFC 5280 §4.2.1.9), parsing returns
    /// [`CryptoError::InvalidCertificate`]. Upstream `x509-cert` limits `BasicConstraints`
    /// `pathLenConstraint` to `u8` (`<= 255`). Certificates whose `notBefore` is later than
    /// `notAfter` are also rejected with [`CryptoError::InvalidCertificate`].
    pub fn from_der(der: impl AsRef<[u8]> + Into<Vec<u8>>) -> Result<Self, CryptoError> {
        if der.as_ref().len() > MAX_CERT_DER_BYTES {
            return Err(CryptoError::InvalidCertificate {
                reason: "certificate DER exceeds maximum size",
            });
        }
        Self::from_der_inner(der.into())
    }

    fn from_der_inner(bytes: Vec<u8>) -> Result<Self, CryptoError> {
        if bytes.len() > MAX_CERT_DER_BYTES {
            return Err(CryptoError::InvalidCertificate {
                reason: "certificate DER exceeds maximum size",
            });
        }
        let cert = x509_cert::Certificate::from_der(&bytes).map_err(|_| {
            CryptoError::InvalidCertificate {
                reason: "invalid X.509 DER encoding",
            }
        })?;
        let tbs = cert.tbs_certificate();
        let validity = tbs.validity();
        if validity.not_before.to_date_time() > validity.not_after.to_date_time() {
            return Err(CryptoError::InvalidCertificate {
                reason: "certificate notBefore is after notAfter",
            });
        }
        let not_before = x509_time_to_timestamp(validity.not_before);
        let not_after = x509_time_to_timestamp(validity.not_after);
        let is_ca = parse_is_ca(tbs)?;
        Ok(Self(Arc::new(CertificateInner {
            der: bytes,
            not_before,
            not_after,
            is_ca,
            public_key: OnceLock::new(),
        })))
    }

    /// Decodes a whitespace-tolerant base64-encoded X.509 certificate (such as from XML
    /// `<ds:X509Certificate>`), bounded to [`MAX_CERT_DER_BYTES`] decoded bytes.
    pub fn from_base64(input: &str) -> Result<Self, CryptoError> {
        let der =
            decode_base64_xml_bounded(input, MAX_CERT_DER_BYTES).map_err(|err| match err {
                samael_core::cert_encoding::Base64DecodeError::TooLarge { .. } => {
                    CryptoError::InvalidCertificate {
                        reason: "certificate base64 exceeds maximum size",
                    }
                }
                _ => CryptoError::InvalidCertificate {
                    reason: "invalid base64 in X.509 certificate",
                },
            })?;
        Self::from_der(der)
    }

    /// Parses a single `CERTIFICATE` block from PEM bytes.
    ///
    /// Leading text, trailing data, and OpenSSL bag attributes outside PEM markers are rejected.
    pub fn from_pem(pem: &[u8]) -> Result<Self, CryptoError> {
        let blocks = parse_pem_blocks(pem, MAX_CERT_DER_BYTES * 2, 1)?;
        let mut block = blocks.into_iter().next().ok_or(CryptoError::InvalidPem {
            reason: "no CERTIFICATE block found in PEM input",
        })?;
        if block.label != "CERTIFICATE" {
            return Err(CryptoError::InvalidPem {
                reason: "expected CERTIFICATE PEM block label",
            });
        }
        Self::from_der(std::mem::take(&mut *block.der))
    }

    /// Generates a self-signed X.509 v3 certificate valid starting at the current time.
    ///
    /// Requires the `cert-builder` feature (enabled by the `idp` feature in the root `samael`
    /// crate). The generated certificate sets critical `BasicConstraints { ca: false }` and
    /// critical `KeyUsage(DigitalSignature)` only.
    #[cfg(feature = "cert-builder")]
    #[cfg_attr(docsrs, doc(cfg(feature = "cert-builder")))]
    pub fn self_signed(
        key: &PrivateKey,
        params: &CertificateParams<'_>,
    ) -> Result<Self, CryptoError> {
        Self::self_signed_at(key, params, Timestamp::now())
    }

    /// Generates a self-signed X.509 v3 certificate valid starting at `now` (floored to whole
    /// seconds per RFC 5280 §4.1.2.5).
    ///
    /// Requires the `cert-builder` feature (enabled by the `idp` feature in the root `samael`
    /// crate). Both `notBefore` (after flooring) and `notAfter` must fall within
    /// `1970-01-01T00:00:00Z..=9999-12-30T22:00:00Z`. The generated certificate sets critical
    /// `BasicConstraints { ca: false }` and critical `KeyUsage(DigitalSignature)` only.
    #[cfg(feature = "cert-builder")]
    #[cfg_attr(docsrs, doc(cfg(feature = "cert-builder")))]
    pub fn self_signed_at(
        key: &PrivateKey,
        params: &CertificateParams<'_>,
        now: Timestamp,
    ) -> Result<Self, CryptoError> {
        Self::self_signed_at_with_rng(key, params, now, &mut SystemRng)
    }

    /// Generates a self-signed X.509 v3 certificate valid starting at `now` (floored to whole
    /// seconds per RFC 5280 §4.1.2.5) using `rng` for the serial number and RSA blinding.
    ///
    /// Requires the `cert-builder` feature (enabled by the `idp` feature in the root `samael`
    /// crate). Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
    #[cfg(feature = "cert-builder")]
    #[cfg_attr(docsrs, doc(cfg(feature = "cert-builder")))]
    pub fn self_signed_at_with_rng<R: EntropySource + ?Sized>(
        key: &PrivateKey,
        params: &CertificateParams<'_>,
        now: Timestamp,
        mut rng: &mut R,
    ) -> Result<Self, CryptoError> {
        let validated =
            validate_self_signed_params(params, now, SelfSignedKeyBounds::from_key(key))?;
        Self::self_signed_validated_with_rng(key, validated, &mut rng)
    }

    #[cfg(feature = "cert-builder")]
    pub(crate) fn self_signed_validated_with_rng(
        key: &PrivateKey,
        validated: ValidatedSelfSignedParams,
        rng: &mut dyn EntropySource,
    ) -> Result<Self, CryptoError> {
        build_self_signed(key, validated, rng)
    }

    /// Returns the raw DER bytes of this certificate.
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.0.der
    }

    /// Consumes this certificate and returns its DER bytes, avoiding a copy when uniquely owned.
    #[must_use]
    pub fn into_der(self) -> Vec<u8> {
        match Arc::try_unwrap(self.0) {
            Ok(inner) => inner.der,
            Err(arc) => arc.der.clone(),
        }
    }

    /// Encodes this certificate as PEM with LF line endings.
    pub fn to_pem(&self) -> Result<String, CryptoError> {
        der::pem::encode_string("CERTIFICATE", der::pem::LineEnding::LF, &self.0.der).map_err(
            |_| CryptoError::InvalidCertificate {
                reason: "failed to PEM-encode certificate",
            },
        )
    }

    /// Encodes this certificate as compact single-line standard base64 (for metadata).
    #[must_use]
    pub fn to_base64(&self) -> String {
        encode_base64_compact(&self.0.der)
    }

    /// Encodes this certificate as 76-column CRLF-wrapped base64 without a trailing CRLF.
    #[must_use]
    pub fn to_base64_mime(&self) -> String {
        mime_encode_x509_cert(&self.0.der)
    }

    /// Returns the SHA-256 fingerprint (32 bytes) of this certificate's raw DER encoding.
    #[must_use]
    pub fn fingerprint_sha256(&self) -> [u8; 32] {
        use sha2::Digest as _;
        sha2::Sha256::digest(&self.0.der).into()
    }

    /// Lazily parses and returns the certificate's public key.
    pub fn public_key(&self) -> Result<&PublicKey, CryptoError> {
        let cached = self.0.public_key.get_or_init(|| {
            let cert = self.parse_inner();
            let spki = der::referenced::OwnedToRef::owned_to_ref(
                cert.tbs_certificate().subject_public_key_info(),
            );
            PublicKey::from_spki_ref(spki).map_err(|err| match err {
                CryptoError::UnsupportedKeyAlgorithm { oid } => {
                    CachedKeyError::UnsupportedAlgorithm(oid)
                }
                CryptoError::InvalidPublicKey { reason } => {
                    CachedKeyError::InvalidPublicKey(reason)
                }
                _ => CachedKeyError::InvalidPublicKey("invalid certificate public key"),
            })
        });
        cached.as_ref().map_err(CachedKeyError::to_crypto_error)
    }

    /// Returns `true` if this certificate's public key matches `key`.
    pub fn matches_key(&self, key: &PrivateKey) -> Result<bool, CryptoError> {
        Ok(self.public_key()? == &key.public_key())
    }

    /// Returns the signed DER `INTEGER` content octets of the certificate's serial number.
    ///
    /// This includes any leading `0x00` sign-padding byte when the most significant bit of a
    /// positive serial number is set, and may be up to 21 bytes on decode (RFC 5280 §4.1.2.2).
    #[must_use]
    pub fn serial_number_bytes(&self) -> Vec<u8> {
        self.parse_inner()
            .tbs_certificate()
            .serial_number()
            .as_bytes()
            .to_vec()
    }

    /// Returns the certificate's `notBefore` timestamp.
    ///
    /// Timestamps beyond [`Timestamp::MAX`] (`9999-12-30T22:00:00.999999999Z`, including
    /// RFC 5280 §4.1.2.5's `99991231235959Z` sentinel) clamp to [`Timestamp::MAX`].
    #[must_use]
    pub fn not_before(&self) -> Timestamp {
        self.0.not_before
    }

    /// Returns the certificate's `notAfter` timestamp.
    ///
    /// Timestamps beyond [`Timestamp::MAX`] (`9999-12-30T22:00:00.999999999Z`, including
    /// RFC 5280 §4.1.2.5's `99991231235959Z` sentinel) clamp to [`Timestamp::MAX`].
    #[must_use]
    pub fn not_after(&self) -> Timestamp {
        self.0.not_after
    }

    /// Returns `true` if the certificate includes a `BasicConstraints` extension with `cA = TRUE`.
    #[must_use]
    pub fn is_ca(&self) -> bool {
        self.0.is_ca
    }

    fn parse_inner(&self) -> x509_cert::Certificate {
        x509_cert::Certificate::from_der(&self.0.der)
            .expect("Certificate DER was validated on construction")
    }
}

fn x509_time_to_timestamp(time: x509_cert::time::Time) -> Timestamp {
    let dt = match time {
        x509_cert::time::Time::UtcTime(t) => t.to_date_time(),
        x509_cert::time::Time::GeneralTime(t) => t.to_date_time(),
    };
    let secs = i64::try_from(dt.unix_duration().as_secs()).unwrap_or(i64::MAX);
    Timestamp::from_second(secs).unwrap_or(Timestamp::MAX)
}

impl AsRef<[u8]> for Certificate {
    fn as_ref(&self) -> &[u8] {
        self.as_der()
    }
}

impl PartialEq for Certificate {
    fn eq(&self, other: &Self) -> bool {
        self.0.der == other.0.der
    }
}

impl Eq for Certificate {}

impl Hash for Certificate {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.der.hash(state);
    }
}

impl PartialOrd for Certificate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Certificate {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.der.cmp(&other.0.der)
    }
}

impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Certificate(len={})", self.0.der.len())
    }
}

#[cfg(feature = "cert-builder")]
const OID_COMMON_NAME: der::oid::ObjectIdentifier =
    der::oid::ObjectIdentifier::new_unwrap("2.5.4.3");
#[cfg(feature = "cert-builder")]
const OID_SHA256_WITH_RSA_ENCRYPTION: der::oid::ObjectIdentifier =
    der::oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
#[cfg(feature = "cert-builder")]
const OID_ECDSA_WITH_SHA256: der::oid::ObjectIdentifier =
    der::oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
#[cfg(feature = "cert-builder")]
const OID_ECDSA_WITH_SHA384: der::oid::ObjectIdentifier =
    der::oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
#[cfg(feature = "cert-builder")]
const OID_ECDSA_WITH_SHA512: der::oid::ObjectIdentifier =
    der::oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");

/// `[0] EXPLICIT INTEGER 2` (`a0 03 02 01 02`).
#[cfg(feature = "cert-builder")]
const TBS_VERSION_DER_LEN: usize = 5;
/// `INTEGER` of 20 bytes with MSB cleared and non-zero leading byte (`02 14 <20 bytes>`).
#[cfg(feature = "cert-builder")]
const TBS_SERIAL_DER_LEN: usize = 22;
/// `SEQUENCE { OID 1.2.840.113549.1.1.1, NULL }` (`30 0d 06 09 ... 05 00`).
#[cfg(feature = "cert-builder")]
const RSA_SPKI_ALG_ID_DER_LEN: usize = 15;
/// Exact uncompressed-point SPKI DER lengths for NIST curves (RFC 5480 §2.2).
#[cfg(feature = "cert-builder")]
const EC_P256_SPKI_DER_LEN: usize = 91;
#[cfg(feature = "cert-builder")]
const EC_P384_SPKI_DER_LEN: usize = 120;
#[cfg(feature = "cert-builder")]
const EC_P521_SPKI_DER_LEN: usize = 158;
/// Strict mathematical minimum for a DER-encoded ECDSA signature
/// (`SEQUENCE { INTEGER 1, INTEGER 1 }`).
///
/// Using the absolute lower bound ensures we never reject a valid certificate whose ECDSA `r` or
/// `s` has leading zero bytes; the final `der.len() > MAX_CERT_DER_BYTES` check catches any
/// certificate pushed over the limit by the actual signature length.
#[cfg(feature = "cert-builder")]
const MIN_ECDSA_DER_SIG_BYTES: usize = 8;

#[cfg(feature = "cert-builder")]
const fn der_len_octets(value_len: usize) -> usize {
    match value_len {
        0..=0x7f => 1,
        0x80..=0xff => 2,
        0x100..=0xffff => 3,
        0x10000..=0xff_ffff => 4,
        _ => 5,
    }
}

#[cfg(feature = "cert-builder")]
const fn der_tlv_len(value_len: usize) -> usize {
    1usize
        .saturating_add(der_len_octets(value_len))
        .saturating_add(value_len)
}

#[cfg(feature = "cert-builder")]
const fn min_outer_cert_len(tbs_der_len: usize, sig_alg_len: usize, min_sig_bytes: usize) -> usize {
    // DER `BIT STRING` prepends one unused-bits octet (`0x00`) before the signature bytes.
    let min_sig_bit_string_len = der_tlv_len(1usize.saturating_add(min_sig_bytes));
    der_tlv_len(
        tbs_der_len
            .saturating_add(sig_alg_len)
            .saturating_add(min_sig_bit_string_len),
    )
}

#[cfg(feature = "cert-builder")]
fn encoded_len_usize<E: der::Encode>(val: &E) -> Result<usize, CryptoError> {
    val.encoded_len()
        .ok()
        .and_then(|len| usize::try_from(len).ok())
        .ok_or(CryptoError::CertificateBuildFailed {
            reason: "certificate DER exceeds maximum size",
        })
}

#[cfg(feature = "cert-builder")]
#[derive(Clone, Copy)]
pub(crate) struct SelfSignedKeyBounds {
    sig_alg_oid: der::oid::ObjectIdentifier,
    sig_alg_null_params: bool,
    min_spki_der_len: usize,
    min_sig_bytes: usize,
}

#[cfg(feature = "cert-builder")]
impl SelfSignedKeyBounds {
    const fn rsa(modulus_bits: usize) -> Self {
        // DER signed INTEGER for a positive `modulus_bits`-bit modulus has exact content length
        // `modulus_bits / 8 + 1` (either a leading `0x00` sign byte when `modulus_bits % 8 == 0`
        // or the partial top byte otherwise); `e >= 65537` requires at least 3 content bytes.
        let n_tlv = der_tlv_len((modulus_bits / 8).saturating_add(1));
        let e_tlv = der_tlv_len(3);
        let rsa_pub_tlv = der_tlv_len(n_tlv.saturating_add(e_tlv));
        let spki_bits_tlv = der_tlv_len(1usize.saturating_add(rsa_pub_tlv));
        Self {
            sig_alg_oid: OID_SHA256_WITH_RSA_ENCRYPTION,
            sig_alg_null_params: true,
            min_spki_der_len: der_tlv_len(RSA_SPKI_ALG_ID_DER_LEN.saturating_add(spki_bits_tlv)),
            min_sig_bytes: modulus_bits.div_ceil(8),
        }
    }

    const fn ec_p256() -> Self {
        Self {
            sig_alg_oid: OID_ECDSA_WITH_SHA256,
            sig_alg_null_params: false,
            min_spki_der_len: EC_P256_SPKI_DER_LEN,
            min_sig_bytes: MIN_ECDSA_DER_SIG_BYTES,
        }
    }

    const fn ec_p384() -> Self {
        Self {
            sig_alg_oid: OID_ECDSA_WITH_SHA384,
            sig_alg_null_params: false,
            min_spki_der_len: EC_P384_SPKI_DER_LEN,
            min_sig_bytes: MIN_ECDSA_DER_SIG_BYTES,
        }
    }

    const fn ec_p521() -> Self {
        Self {
            sig_alg_oid: OID_ECDSA_WITH_SHA512,
            sig_alg_null_params: false,
            min_spki_der_len: EC_P521_SPKI_DER_LEN,
            min_sig_bytes: MIN_ECDSA_DER_SIG_BYTES,
        }
    }

    pub(crate) const fn from_spec(spec: crate::keys::KeySpec) -> Self {
        use crate::keys::KeySpec;
        match spec {
            KeySpec::Rsa2048 => Self::rsa(2048),
            KeySpec::Rsa3072 => Self::rsa(3072),
            KeySpec::Rsa4096 => Self::rsa(4096),
            KeySpec::EcP256 => Self::ec_p256(),
            KeySpec::EcP384 => Self::ec_p384(),
            KeySpec::EcP521 => Self::ec_p521(),
        }
    }

    pub(crate) fn from_key(key: &PrivateKey) -> Self {
        use crate::keys::PrivateKeyInner;
        match key.inner() {
            PrivateKeyInner::Rsa(_) => Self::rsa(key.rsa_bits().unwrap_or(0)),
            PrivateKeyInner::P256(_) => Self::ec_p256(),
            PrivateKeyInner::P384(_) => Self::ec_p384(),
            PrivateKeyInner::P521(_) => Self::ec_p521(),
        }
    }

    fn signature_algorithm(self) -> spki::AlgorithmIdentifierOwned {
        // RFC 4055 / RFC 5912 require explicit ASN.1 NULL parameters for RSA PKCS#1 v1.5;
        // RFC 5758 §3.2 requires parameters to be omitted for ECDSA with SHA-2.
        spki::AlgorithmIdentifierOwned {
            oid: self.sig_alg_oid,
            parameters: self.sig_alg_null_params.then(der::Any::null),
        }
    }
}

#[cfg(feature = "cert-builder")]
fn build_self_signed_extensions() -> Result<Vec<x509_cert::ext::Extension>, CryptoError> {
    use der::asn1::OctetString;
    use x509_cert::ext::Extension;
    use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};

    fn critical_ext<E: der::Encode + der::oid::AssociatedOid>(
        ext: &E,
    ) -> Result<Extension, CryptoError> {
        let bytes = ext
            .to_der()
            .map_err(|_| CryptoError::CertificateBuildFailed {
                reason: "failed to encode certificate extension",
            })?;
        let extn_value =
            OctetString::new(bytes).map_err(|_| CryptoError::CertificateBuildFailed {
                reason: "certificate extension exceeds ASN.1 length limit",
            })?;
        Ok(Extension {
            extn_id: E::OID,
            critical: true,
            extn_value,
        })
    }

    let bc_ext = critical_ext(&BasicConstraints {
        ca: false,
        path_len_constraint: None,
    })?;
    let ku_ext = critical_ext(&KeyUsage(KeyUsages::DigitalSignature.into()))?;
    Ok(vec![bc_ext, ku_ext])
}

#[cfg(feature = "cert-builder")]
pub(crate) struct ValidatedSelfSignedParams {
    validity: x509_cert::time::Validity,
    subject: x509_cert::name::RdnSequence,
    issuer: x509_cert::name::RdnSequence,
    signature_algorithm: spki::AlgorithmIdentifierOwned,
    sig_alg_len: usize,
    extensions: Vec<x509_cert::ext::Extension>,
    min_spki_der_len: usize,
    min_sig_bytes: usize,
}

#[cfg(feature = "cert-builder")]
pub(crate) fn validate_self_signed_params(
    params: &CertificateParams<'_>,
    now: Timestamp,
    bounds: SelfSignedKeyBounds,
) -> Result<ValidatedSelfSignedParams, CryptoError> {
    use der::asn1::{GeneralizedTime, UtcTime};
    use der::{Any, Tag};
    use x509_cert::attr::AttributeTypeAndValue;
    use x509_cert::name::{RdnSequence, RelativeDistinguishedName};
    use x509_cert::time::{Time, Validity};

    fn cn_name(cn: &str) -> Result<RdnSequence, CryptoError> {
        if cn.is_empty() {
            return Err(CryptoError::CertificateBuildFailed {
                reason: "common name must not be empty",
            });
        }
        let value = Any::new(Tag::Utf8String, cn.as_bytes().to_vec()).map_err(|_| {
            CryptoError::CertificateBuildFailed {
                reason: "common name exceeds ASN.1 length limit",
            }
        })?;
        let atv = AttributeTypeAndValue {
            oid: OID_COMMON_NAME,
            value,
        };
        let mut rdn = RelativeDistinguishedName::default();
        rdn.insert(atv)
            .map_err(|_| CryptoError::CertificateBuildFailed {
                reason: "failed to construct RDN set",
            })?;
        let mut seq = RdnSequence::default();
        seq.push(rdn);
        Ok(seq)
    }

    // Accepts whole seconds in 1970-01-01T00:00:00Z..=9999-12-30T22:00:00Z (the intersection of
    // `der::DateTime` and `jiff::Timestamp::MAX`).
    fn secs_to_x509_time(sec: i64) -> Result<Time, CryptoError> {
        const RANGE_ERR: CryptoError = CryptoError::CertificateBuildFailed {
            reason: "certificate validity timestamp must be in 1970-01-01T00:00:00Z..=9999-12-30T22:00:00Z",
        };
        if sec < 0 {
            return Err(RANGE_ERR);
        }
        let ts = Timestamp::from_second(sec).map_err(|_| RANGE_ERR)?;
        let utc = jiff::tz::Offset::UTC.to_datetime(ts);
        let year = utc.year();
        let dt = der::DateTime::new(
            year as u16,
            utc.month() as u8,
            utc.day() as u8,
            utc.hour() as u8,
            utc.minute() as u8,
            utc.second() as u8,
        )
        .map_err(|_| CryptoError::CertificateBuildFailed {
            reason: "certificate validity date is not representable in ASN.1",
        })?;
        if year <= 2049 {
            UtcTime::from_date_time(dt).map(Time::UtcTime).map_err(|_| {
                CryptoError::CertificateBuildFailed {
                    reason: "failed to encode UTCTime",
                }
            })
        } else {
            Ok(Time::GeneralTime(GeneralizedTime::from_date_time(dt)))
        }
    }

    let start_sec = now
        .as_second()
        .saturating_sub(i64::from(now.subsec_nanosecond() < 0));
    let end_sec = start_sec.saturating_add(i64::from(params.days_until_expiration) * 86_400);

    let validity = Validity::new(secs_to_x509_time(start_sec)?, secs_to_x509_time(end_sec)?);

    if params
        .common_name
        .len()
        .saturating_add(params.issuer_name.len())
        > MAX_CERT_DER_BYTES
    {
        return Err(CryptoError::CertificateBuildFailed {
            reason: "certificate DER exceeds maximum size",
        });
    }

    let subject = cn_name(params.common_name)?;
    let issuer = cn_name(params.issuer_name)?;
    let signature_algorithm = bounds.signature_algorithm();
    let extensions = build_self_signed_extensions()?;

    let sig_alg_len = encoded_len_usize(&signature_algorithm)?;
    let ext_field = der::asn1::ContextSpecificRef {
        tag_number: der::TagNumber(3),
        tag_mode: der::TagMode::Explicit,
        value: &extensions,
    };
    let min_tbs_value_len = TBS_VERSION_DER_LEN
        .saturating_add(TBS_SERIAL_DER_LEN)
        .saturating_add(sig_alg_len)
        .saturating_add(encoded_len_usize(&issuer)?)
        .saturating_add(encoded_len_usize(&validity)?)
        .saturating_add(encoded_len_usize(&subject)?)
        .saturating_add(bounds.min_spki_der_len)
        .saturating_add(encoded_len_usize(&ext_field)?);
    let min_tbs_der_len = der_tlv_len(min_tbs_value_len);
    if min_outer_cert_len(min_tbs_der_len, sig_alg_len, bounds.min_sig_bytes) > MAX_CERT_DER_BYTES {
        return Err(CryptoError::CertificateBuildFailed {
            reason: "certificate DER exceeds maximum size",
        });
    }

    Ok(ValidatedSelfSignedParams {
        validity,
        subject,
        issuer,
        signature_algorithm,
        sig_alg_len,
        extensions,
        min_spki_der_len: bounds.min_spki_der_len,
        min_sig_bytes: bounds.min_sig_bytes,
    })
}

#[cfg(feature = "cert-builder")]
fn build_self_signed(
    key: &PrivateKey,
    validated: ValidatedSelfSignedParams,
    rng: &mut dyn EntropySource,
) -> Result<Certificate, CryptoError> {
    use der::asn1::{BitStringRef, ContextSpecific, ContextSpecificRef};
    use der::{Encode as _, EncodeValue, FixedTag, Length, Tag, TagMode, TagNumber, Writer};
    use spki::AlgorithmIdentifierOwned;
    use x509_cert::certificate::Version;
    use x509_cert::ext::Extension;
    use x509_cert::name::RdnSequence;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::time::Validity;

    use crate::keys::PrivateKeyInner;

    // `x509-cert` 0.3.2 keeps `TbsCertificateInner` and `CertificateInner` fields `pub(crate)`
    // with no public constructors outside its optional `builder` feature (which pulls in `sha1`),
    // so we serialize the RFC 5280 ASN.1 SEQUENCE wrappers directly and validate the result via
    // `Certificate::from_der`.
    struct TbsCertificateDer<'a> {
        serial: &'a SerialNumber,
        signature: &'a AlgorithmIdentifierOwned,
        issuer: &'a RdnSequence,
        validity: &'a Validity,
        subject: &'a RdnSequence,
        spki_der: &'a [u8],
        extensions: &'a Vec<Extension>,
    }

    impl<'a> TbsCertificateDer<'a> {
        fn version() -> ContextSpecific<Version> {
            ContextSpecific {
                tag_number: TagNumber(0),
                tag_mode: TagMode::Explicit,
                value: Version::V3,
            }
        }

        fn extensions(&self) -> ContextSpecificRef<'a, Vec<Extension>> {
            ContextSpecificRef {
                tag_number: TagNumber(3),
                tag_mode: TagMode::Explicit,
                value: self.extensions,
            }
        }
    }

    impl EncodeValue for TbsCertificateDer<'_> {
        fn value_len(&self) -> der::Result<Length> {
            Self::version().encoded_len()?
                + self.serial.encoded_len()?
                + self.signature.encoded_len()?
                + self.issuer.encoded_len()?
                + self.validity.encoded_len()?
                + self.subject.encoded_len()?
                + Length::try_from(self.spki_der.len())?
                + self.extensions().encoded_len()?
        }

        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            Self::version().encode(writer)?;
            self.serial.encode(writer)?;
            self.signature.encode(writer)?;
            self.issuer.encode(writer)?;
            self.validity.encode(writer)?;
            self.subject.encode(writer)?;
            writer.write(self.spki_der)?;
            self.extensions().encode(writer)
        }
    }

    impl FixedTag for TbsCertificateDer<'_> {
        const TAG: Tag = Tag::Sequence;
    }

    struct SignedCertificateDer<'a> {
        tbs_der: &'a [u8],
        signature_algorithm: &'a AlgorithmIdentifierOwned,
        signature: BitStringRef<'a>,
    }

    impl EncodeValue for SignedCertificateDer<'_> {
        fn value_len(&self) -> der::Result<Length> {
            Length::try_from(self.tbs_der.len())?
                + self.signature_algorithm.encoded_len()?
                + self.signature.encoded_len()?
        }

        fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
            writer.write(self.tbs_der)?;
            self.signature_algorithm.encode(writer)?;
            self.signature.encode(writer)
        }
    }

    impl FixedTag for SignedCertificateDer<'_> {
        const TAG: Tag = Tag::Sequence;
    }

    let ValidatedSelfSignedParams {
        validity,
        subject,
        issuer,
        signature_algorithm,
        sig_alg_len,
        extensions,
        min_spki_der_len,
        min_sig_bytes,
    } = validated;

    // RFC 5280 §4.1.2.2: strictly positive integer in at most 20 octets, no leading zero octet.
    let mut serial_bytes = [0u8; 20];
    rng.fill_bytes(&mut serial_bytes)?;
    serial_bytes[0] = (serial_bytes[0] & 0x7f) | 0x01;
    let serial =
        SerialNumber::new(&serial_bytes).map_err(|_| CryptoError::CertificateBuildFailed {
            reason: "failed to construct certificate serial number",
        })?;
    debug_assert_eq!(
        TbsCertificateDer::version().encoded_len().ok(),
        Some(Length::new(TBS_VERSION_DER_LEN as u32))
    );
    debug_assert_eq!(
        serial.encoded_len().ok(),
        Some(Length::new(TBS_SERIAL_DER_LEN as u32))
    );
    let spki_der = key.public_key().to_spki_der()?;
    debug_assert!(spki_der.len() >= min_spki_der_len);

    let tbs_der = TbsCertificateDer {
        serial: &serial,
        signature: &signature_algorithm,
        issuer: &issuer,
        validity: &validity,
        subject: &subject,
        spki_der: &spki_der,
        extensions: &extensions,
    }
    .to_der()
    .map_err(|_| CryptoError::CertificateBuildFailed {
        reason: "failed to DER-encode TBS certificate",
    })?;
    if min_outer_cert_len(tbs_der.len(), sig_alg_len, min_sig_bytes) > MAX_CERT_DER_BYTES {
        return Err(CryptoError::CertificateBuildFailed {
            reason: "certificate DER exceeds maximum size",
        });
    }

    macro_rules! ecdsa_der_sign {
        ($sig_ty:ty, $signing_key:expr) => {{
            let sig: $sig_ty =
                signature::Signer::try_sign($signing_key, &tbs_der).map_err(|_| {
                    CryptoError::CertificateBuildFailed {
                        reason: "failed to sign certificate",
                    }
                })?;
            sig.as_bytes().to_vec()
        }};
    }

    let sig_bytes = match key.inner() {
        PrivateKeyInner::Rsa(rsa_key) => {
            let mut adapter = RandCoreAdapter::new(rng);
            rsa_key
                .pkcs1v15_sign_with_rng::<sha2::Sha256, _>(&mut adapter, &tbs_der)
                .map_err(|err| match err {
                    rsa::Error::Rng => adapter.take_error().into(),
                    _ => CryptoError::CertificateBuildFailed {
                        reason: "failed to sign certificate",
                    },
                })?
        }
        PrivateKeyInner::P256(ec_key) => ecdsa_der_sign!(p256::ecdsa::DerSignature, ec_key),
        PrivateKeyInner::P384(ec_key) => ecdsa_der_sign!(p384::ecdsa::DerSignature, ec_key),
        PrivateKeyInner::P521(ec_key) => ecdsa_der_sign!(p521::ecdsa::DerSignature, ec_key),
    };

    debug_assert!(sig_bytes.len() >= min_sig_bytes);

    let signature =
        BitStringRef::from_bytes(&sig_bytes).map_err(|_| CryptoError::CertificateBuildFailed {
            reason: "failed to encode certificate signature",
        })?;
    let der = SignedCertificateDer {
        tbs_der: &tbs_der,
        signature_algorithm: &signature_algorithm,
        signature,
    }
    .to_der()
    .map_err(|_| CryptoError::CertificateBuildFailed {
        reason: "failed to DER-encode signed certificate",
    })?;
    if der.len() > MAX_CERT_DER_BYTES {
        return Err(CryptoError::CertificateBuildFailed {
            reason: "certificate DER exceeds maximum size",
        });
    }
    Certificate::from_der(der)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    #[cfg(feature = "cert-builder")]
    use crate::keys::KeySpec;
    use der::Encode as _;

    pub(crate) fn build_test_cert(
        base_der: &[u8],
        validity: Option<&x509_cert::time::Validity>,
        spki_der: Option<&[u8]>,
        extensions: Option<&[x509_cert::ext::Extension]>,
    ) -> Vec<u8> {
        use der::asn1::ContextSpecific;
        use der::{EncodeValue, FixedTag, Length, Tag, TagMode, TagNumber, Writer};
        use x509_cert::certificate::Version;

        struct RawSeq<'a>(&'a [u8]);
        impl EncodeValue for RawSeq<'_> {
            fn value_len(&self) -> der::Result<Length> {
                Length::try_from(self.0.len())
            }
            fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
                writer.write(self.0)
            }
        }
        impl FixedTag for RawSeq<'_> {
            const TAG: Tag = Tag::Sequence;
        }

        let parsed = x509_cert::Certificate::from_der(base_der).unwrap();
        let tbs = parsed.tbs_certificate();
        let mut tbs_body = Vec::new();
        if extensions.is_some() {
            tbs_body.extend_from_slice(
                &ContextSpecific {
                    tag_number: TagNumber(0),
                    tag_mode: TagMode::Explicit,
                    value: Version::V3,
                }
                .to_der()
                .unwrap(),
            );
        }
        tbs_body.extend_from_slice(&tbs.serial_number().to_der().unwrap());
        tbs_body.extend_from_slice(&tbs.signature().to_der().unwrap());
        tbs_body.extend_from_slice(&tbs.issuer().to_der().unwrap());
        let validity = validity.unwrap_or_else(|| tbs.validity());
        tbs_body.extend_from_slice(&validity.to_der().unwrap());
        tbs_body.extend_from_slice(&tbs.subject().to_der().unwrap());
        match spki_der {
            Some(spki) => tbs_body.extend_from_slice(spki),
            None => tbs_body.extend_from_slice(&tbs.subject_public_key_info().to_der().unwrap()),
        }
        if let Some(exts) = extensions
            && !exts.is_empty()
        {
            tbs_body.extend_from_slice(
                &ContextSpecific {
                    tag_number: TagNumber(3),
                    tag_mode: TagMode::Explicit,
                    value: exts.to_vec(),
                }
                .to_der()
                .unwrap(),
            );
        }
        let tbs_der = RawSeq(&tbs_body).to_der().unwrap();
        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs_der);
        cert_body.extend_from_slice(&parsed.signature_algorithm().to_der().unwrap());
        cert_body.extend_from_slice(&parsed.signature().to_der().unwrap());
        RawSeq(&cert_body).to_der().unwrap()
    }

    const IDP_CERT_DER: &[u8] = include_bytes!("../../../test_vectors/idp_cert.der");
    const IDP_KEY_DER: &[u8] = include_bytes!("../../../test_vectors/idp_private_key.der");
    const CERT_PEM: &[u8] = include_bytes!("../../../test_vectors/cert.pem");
    const EC_CERT_DER: &[u8] = include_bytes!("../../../test_vectors/ec_cert.der");
    const EC_KEY_PEM: &[u8] = include_bytes!("../../../test_vectors/ec_private.pem");

    #[test]
    fn parses_der_pem_base64_and_matches_keys() {
        let cert = Certificate::from_der(IDP_CERT_DER).unwrap();
        let key = PrivateKey::from_rsa_pkcs1_der(IDP_KEY_DER).unwrap();
        assert!(cert.matches_key(&key).unwrap());
        assert_eq!(cert.as_der(), IDP_CERT_DER);
        assert_eq!(cert.as_ref(), IDP_CERT_DER);

        let b64 = cert.to_base64();
        let from_b64 = Certificate::from_base64(&b64).unwrap();
        assert_eq!(cert, from_b64);

        let mime = cert.to_base64_mime();
        assert_eq!(Certificate::from_base64(&mime).unwrap(), cert);

        let pem = cert.to_pem().unwrap();
        assert_eq!(Certificate::from_pem(pem.as_bytes()).unwrap(), cert);

        assert!(Certificate::from_pem(CERT_PEM).is_ok());
        assert!(matches!(
            Certificate::from_der([0xde, 0xad, 0xbe, 0xef]),
            Err(CryptoError::InvalidCertificate {
                reason: "invalid X.509 DER encoding",
            })
        ));

        let ec_cert = Certificate::from_der(EC_CERT_DER).unwrap();
        let ec_key = PrivateKey::from_pem(EC_KEY_PEM).unwrap();
        assert!(ec_cert.matches_key(&ec_key).unwrap());
        assert!(!ec_cert.matches_key(&key).unwrap());
    }

    #[test]
    fn fingerprint_sha256_and_invalid_borrowed_der() {
        use sha2::Digest as _;

        let cert = Certificate::from_der(IDP_CERT_DER).unwrap();
        let fp = cert.fingerprint_sha256();
        assert_eq!(fp.len(), 32);
        assert_eq!(fp, cert.fingerprint_sha256());
        assert_eq!(fp, <[u8; 32]>::from(sha2::Sha256::digest(IDP_CERT_DER)));
        let ec_cert = Certificate::from_der(EC_CERT_DER).unwrap();
        assert_ne!(fp, ec_cert.fingerprint_sha256());

        for invalid in [b"\xde\xad\xbe\xef".as_slice(), &[]] {
            assert!(matches!(
                Certificate::from_der(invalid),
                Err(CryptoError::InvalidCertificate {
                    reason: "invalid X.509 DER encoding",
                })
            ));
        }
    }

    #[cfg(feature = "cert-builder")]
    #[test]
    fn builds_self_signed_certs_for_ec_and_handles_2050_boundary() {
        let key = PrivateKey::generate(KeySpec::EcP256).unwrap();
        let now: Timestamp = "2025-06-01T12:00:00.999Z".parse().unwrap();
        let params = CertificateParams::new("evil,CN=injected", "issuer.example.com", 365);
        let cert = Certificate::self_signed_at(&key, &params, now).unwrap();
        assert!(cert.matches_key(&key).unwrap());
        assert_eq!(cert.not_before(), "2025-06-01T12:00:00Z".parse().unwrap());
        assert_eq!(cert.not_after(), "2026-06-01T12:00:00Z".parse().unwrap());
        assert_eq!(cert.serial_number_bytes().len(), 20);
        assert_eq!(cert.serial_number_bytes()[0] & 0x80, 0);

        // Validity spanning 2050 uses GeneralizedTime for notAfter.
        let future_params = CertificateParams {
            common_name: "future.example.com",
            issuer_name: "future.example.com",
            days_until_expiration: 365 * 30,
        };
        let future = Certificate::self_signed_at(&key, &future_params, now).unwrap();
        let parsed = x509_cert::Certificate::from_der(future.as_der()).unwrap();
        assert!(matches!(
            parsed.tbs_certificate().validity().not_before,
            x509_cert::time::Time::UtcTime(_)
        ));
        assert!(matches!(
            parsed.tbs_certificate().validity().not_after,
            x509_cert::time::Time::GeneralTime(_)
        ));

        // Year < 1970 rejected cleanly.
        let before_epoch: Timestamp = "1969-12-31T23:59:59Z".parse().unwrap();
        assert!(matches!(
            Certificate::self_signed_at(&key, &params, before_epoch),
            Err(CryptoError::CertificateBuildFailed { .. })
        ));

        // Year > 9999 rejected cleanly.
        let overflow_params = CertificateParams {
            common_name: "too-far",
            issuer_name: "too-far",
            days_until_expiration: u32::MAX,
        };
        assert!(matches!(
            Certificate::self_signed_at(&key, &overflow_params, now),
            Err(CryptoError::CertificateBuildFailed { .. })
        ));
    }

    #[cfg(feature = "cert-builder")]
    #[test]
    fn self_signed_certs_match_algorithm_identifiers_extensions_and_signatures() {
        use signature::Verifier as _;
        use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};

        use crate::keys::PublicKeyInner;

        let now: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
        let params = CertificateParams {
            common_name: "idp.example.com",
            issuer_name: "idp.example.com",
            days_until_expiration: 30,
        };
        let rsa_key = PrivateKey::from_rsa_pkcs1_der(IDP_KEY_DER).unwrap();
        let cases = [
            (
                rsa_key,
                OID_SHA256_WITH_RSA_ENCRYPTION,
                Some(der::Any::null()),
            ),
            (
                PrivateKey::generate(KeySpec::EcP256).unwrap(),
                OID_ECDSA_WITH_SHA256,
                None,
            ),
            (
                PrivateKey::generate(KeySpec::EcP384).unwrap(),
                OID_ECDSA_WITH_SHA384,
                None,
            ),
            (
                PrivateKey::generate(KeySpec::EcP521).unwrap(),
                OID_ECDSA_WITH_SHA512,
                None,
            ),
        ];

        for (key, expected_oid, expected_params) in cases {
            let cert = Certificate::self_signed_at(&key, &params, now).unwrap();
            assert!(cert.matches_key(&key).unwrap());

            let parsed = x509_cert::Certificate::from_der(cert.as_der()).unwrap();
            assert_eq!(parsed.tbs_certificate().version(), x509_cert::Version::V3);
            assert_eq!(parsed.signature_algorithm().oid, expected_oid);
            assert_eq!(parsed.signature_algorithm().parameters, expected_params);
            assert_eq!(
                parsed.tbs_certificate().signature(),
                parsed.signature_algorithm()
            );

            assert_eq!(
                parsed
                    .tbs_certificate()
                    .get_extension::<BasicConstraints>()
                    .unwrap(),
                Some((
                    true,
                    BasicConstraints {
                        ca: false,
                        path_len_constraint: None,
                    }
                ))
            );
            assert_eq!(
                parsed
                    .tbs_certificate()
                    .get_extension::<KeyUsage>()
                    .unwrap(),
                Some((true, KeyUsage(KeyUsages::DigitalSignature.into())))
            );

            let tbs_der = parsed.tbs_certificate().to_der().unwrap();
            let sig_bytes = parsed.signature().as_bytes().unwrap();
            match cert.public_key().unwrap().inner() {
                PublicKeyInner::Rsa(pub_key) => {
                    pub_key
                        .pkcs1v15_verify::<sha2::Sha256>(&tbs_der, sig_bytes)
                        .unwrap();
                }
                PublicKeyInner::P256(pub_key) => {
                    let sig = p256::ecdsa::DerSignature::from_bytes(sig_bytes).unwrap();
                    p256::ecdsa::VerifyingKey::from(pub_key)
                        .verify(&tbs_der, &sig)
                        .unwrap();
                }
                PublicKeyInner::P384(pub_key) => {
                    let sig = p384::ecdsa::DerSignature::from_bytes(sig_bytes).unwrap();
                    p384::ecdsa::VerifyingKey::from(pub_key)
                        .verify(&tbs_der, &sig)
                        .unwrap();
                }
                PublicKeyInner::P521(pub_key) => {
                    let sig = p521::ecdsa::DerSignature::from_bytes(sig_bytes).unwrap();
                    p521::ecdsa::VerifyingKey::from(pub_key)
                        .verify(&tbs_der, &sig)
                        .unwrap();
                }
            }
        }
    }

    #[test]
    fn not_after_clamps_rfc5280_infinity_to_timestamp_max() {
        use x509_cert::time::{Time, Validity};

        let parsed = x509_cert::Certificate::from_der(IDP_CERT_DER).unwrap();
        let validity = Validity::new(
            parsed.tbs_certificate().validity().not_before,
            Time::INFINITY,
        );
        assert_eq!(
            validity.not_after.to_der().unwrap(),
            b"\x18\x0f99991231235959Z"
        );
        let cert_der = build_test_cert(IDP_CERT_DER, Some(&validity), None, None);

        let cert = Certificate::from_der(cert_der).unwrap();
        assert_eq!(cert.not_after(), Timestamp::MAX);

        // Multiple PEM certificates are rejected.
        let pem = cert.to_pem().unwrap();
        assert!(matches!(
            Certificate::from_pem(format!("{pem}{pem}").as_bytes()),
            Err(CryptoError::InvalidPem { .. })
        ));

        // Non-CERTIFICATE PEM block labels are rejected with InvalidPem.
        for bad_pem in [
            b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n".as_slice(),
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".as_slice(),
            include_bytes!("../../../test_vectors/public_key.pem").as_slice(),
        ] {
            assert!(matches!(
                Certificate::from_pem(bad_pem),
                Err(CryptoError::InvalidPem {
                    reason: "expected CERTIFICATE PEM block label",
                })
            ));
        }
    }

    #[cfg(feature = "cert-builder")]
    #[test]
    fn self_signed_at_edge_cases_and_bounds() {
        let key = PrivateKey::generate(KeySpec::EcP256).unwrap();
        let now: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();

        // Zero-day validity yields notBefore == notAfter.
        let zero_day = Certificate::self_signed_at(
            &key,
            &CertificateParams {
                common_name: "zero.example.com",
                issuer_name: "zero.example.com",
                days_until_expiration: 0,
            },
            now,
        )
        .unwrap();
        assert_eq!(zero_day.not_before(), now);
        assert_eq!(zero_day.not_after(), now);

        // One nanosecond before the Unix epoch floors to -1s and is rejected.
        let pre_epoch = Timestamp::new(0, -1).unwrap();
        assert!(matches!(
            Certificate::self_signed_at(
                &key,
                &CertificateParams {
                    common_name: "epoch.example.com",
                    issuer_name: "epoch.example.com",
                    days_until_expiration: 1,
                },
                pre_epoch,
            ),
            Err(CryptoError::CertificateBuildFailed { reason })
                if reason.contains("1970-01-01T00:00:00Z..=9999-12-30T22:00:00Z")
        ));

        // Empty common_name is rejected.
        assert!(matches!(
            Certificate::self_signed_at(
                &key,
                &CertificateParams {
                    common_name: "",
                    issuer_name: "issuer.example.com",
                    days_until_expiration: 1,
                },
                now,
            ),
            Err(CryptoError::CertificateBuildFailed { .. })
        ));

        // Oversized common_name fails with CertificateBuildFailed, not InvalidCertificate.
        let huge_cn = "a".repeat(MAX_CERT_DER_BYTES + 1);
        assert!(matches!(
            Certificate::self_signed_at(
                &key,
                &CertificateParams {
                    common_name: &huge_cn,
                    issuer_name: "issuer.example.com",
                    days_until_expiration: 1,
                },
                now,
            ),
            Err(CryptoError::CertificateBuildFailed { .. })
        ));
    }

    #[test]
    fn parses_is_ca_rejects_malformed_basic_constraints_and_as_ref_divergence() {
        use der::asn1::OctetString;
        use der::oid::AssociatedOid as _;
        use x509_cert::ext::Extension;
        use x509_cert::ext::pkix::BasicConstraints;

        let build_with_exts =
            |exts: &[Extension]| build_test_cert(IDP_CERT_DER, None, None, Some(exts));

        // Absent BasicConstraints -> is_ca() == false.
        let no_bc = Certificate::from_der(build_with_exts(&[])).unwrap();
        assert!(!no_bc.is_ca());

        // BasicConstraints { ca: false } -> is_ca() == false.
        let ee_ext = Extension {
            extn_id: BasicConstraints::OID,
            critical: true,
            extn_value: OctetString::new(
                BasicConstraints {
                    ca: false,
                    path_len_constraint: None,
                }
                .to_der()
                .unwrap(),
            )
            .unwrap(),
        };
        assert!(
            !Certificate::from_der(build_with_exts(&[ee_ext]))
                .unwrap()
                .is_ca()
        );

        // BasicConstraints { ca: true } -> is_ca() == true.
        let ca_ext = Extension {
            extn_id: BasicConstraints::OID,
            critical: true,
            extn_value: OctetString::new(
                BasicConstraints {
                    ca: true,
                    path_len_constraint: None,
                }
                .to_der()
                .unwrap(),
            )
            .unwrap(),
        };
        assert!(
            Certificate::from_der(build_with_exts(std::slice::from_ref(&ca_ext)))
                .unwrap()
                .is_ca()
        );

        // Duplicate BasicConstraints -> rejected.
        assert!(matches!(
            Certificate::from_der(build_with_exts(&[ca_ext.clone(), ca_ext])),
            Err(CryptoError::InvalidCertificate { .. })
        ));

        // Malformed BasicConstraints -> rejected.
        let bad_bc = Extension {
            extn_id: BasicConstraints::OID,
            critical: true,
            extn_value: OctetString::new(vec![0xff, 0x00]).unwrap(),
        };
        assert!(matches!(
            Certificate::from_der(build_with_exts(&[bad_bc])),
            Err(CryptoError::InvalidCertificate { .. })
        ));

        // RFC 5280 §4.2.1.9: pathLenConstraint with cA = FALSE -> rejected; cA = TRUE -> accepted.
        let ee_pathlen = Extension {
            extn_id: BasicConstraints::OID,
            critical: true,
            extn_value: OctetString::new(
                BasicConstraints {
                    ca: false,
                    path_len_constraint: Some(0),
                }
                .to_der()
                .unwrap(),
            )
            .unwrap(),
        };
        assert!(matches!(
            Certificate::from_der(build_with_exts(&[ee_pathlen])),
            Err(CryptoError::InvalidCertificate { .. })
        ));
        let ca_pathlen = Extension {
            extn_id: BasicConstraints::OID,
            critical: true,
            extn_value: OctetString::new(
                BasicConstraints {
                    ca: true,
                    path_len_constraint: Some(0),
                }
                .to_der()
                .unwrap(),
            )
            .unwrap(),
        };
        assert!(
            Certificate::from_der(build_with_exts(&[ca_pathlen]))
                .unwrap()
                .is_ca()
        );

        // Divergent AsRef vs Into<Vec<u8>> must be validated against the owned bytes.
        struct Divergent(Vec<u8>);
        impl AsRef<[u8]> for Divergent {
            fn as_ref(&self) -> &[u8] {
                IDP_CERT_DER
            }
        }
        impl From<Divergent> for Vec<u8> {
            fn from(value: Divergent) -> Self {
                value.0
            }
        }
        assert!(matches!(
            Certificate::from_der(Divergent(vec![0xde, 0xad])),
            Err(CryptoError::InvalidCertificate {
                reason: "invalid X.509 DER encoding",
            })
        ));
        assert!(matches!(
            Certificate::from_der(Divergent(vec![0u8; MAX_CERT_DER_BYTES + 1])),
            Err(CryptoError::InvalidCertificate {
                reason: "certificate DER exceeds maximum size",
            })
        ));
    }

    #[test]
    fn rejects_inverted_validity_period() {
        use x509_cert::time::{Time, Validity};

        let parsed = x509_cert::Certificate::from_der(IDP_CERT_DER).unwrap();
        let orig = parsed.tbs_certificate().validity();
        let inverted = Validity::new(orig.not_after, orig.not_before);
        let cert_der = build_test_cert(IDP_CERT_DER, Some(&inverted), None, None);
        assert!(matches!(
            Certificate::from_der(cert_der),
            Err(CryptoError::InvalidCertificate {
                reason: "certificate notBefore is after notAfter",
            })
        ));

        // Also rejects inverted timestamps above `Timestamp::MAX` that both clamp to MAX.
        let after_max = Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(
            der::DateTime::new(9999, 12, 31, 12, 0, 0).unwrap(),
        ));
        let clamped_inverted = Validity::new(Time::INFINITY, after_max);
        let clamped_der = build_test_cert(IDP_CERT_DER, Some(&clamped_inverted), None, None);
        assert!(matches!(
            Certificate::from_der(clamped_der),
            Err(CryptoError::InvalidCertificate {
                reason: "certificate notBefore is after notAfter",
            })
        ));
    }
}
