//! Canonical `Copy` algorithm identifiers and lossless [`AlgorithmUri`] wrapper.

use std::convert::Infallible;
use std::fmt;
use std::marker::PhantomData;
use std::str::FromStr;

use serde::Deserialize;
use thiserror::Error;

use crate::ns;

/// Error returned when parsing an unrecognized algorithm URI string.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Error)]
#[error("unknown algorithm URI: {0}")]
pub struct UnknownAlgorithmUri(pub String);

/// Common URI mapping contract for canonical algorithm enums.
pub trait AlgorithmId: Copy {
    /// Returns the canonical XML algorithm URI.
    #[must_use]
    fn uri(self) -> &'static str;

    /// Parses a canonical XML algorithm URI, returning `None` if unknown.
    #[must_use]
    fn from_uri(uri: &str) -> Option<Self>;
}

macro_rules! impl_algorithm_traits {
    ($($ty:ident { $($variant:ident => $uri:expr),+ $(,)? }),+ $(,)?) => {
        $(
            impl $ty {
                /// Returns the canonical XML algorithm URI.
                #[must_use]
                pub const fn uri(self) -> &'static str {
                    match self {
                        $(Self::$variant => $uri,)+
                    }
                }

                /// Parses a canonical XML algorithm URI.
                #[must_use]
                pub fn from_uri(uri: &str) -> Option<Self> {
                    $(
                        if uri == $uri {
                            return Some(Self::$variant);
                        }
                    )+
                    None
                }
            }

            impl AlgorithmId for $ty {
                fn uri(self) -> &'static str {
                    <$ty>::uri(self)
                }

                fn from_uri(uri: &str) -> Option<Self> {
                    <$ty>::from_uri(uri)
                }
            }

            impl FromStr for $ty {
                type Err = UnknownAlgorithmUri;

                fn from_str(s: &str) -> Result<Self, Self::Err> {
                    Self::from_uri(s).ok_or_else(|| UnknownAlgorithmUri(s.to_owned()))
                }
            }

            impl fmt::Display for $ty {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str(self.uri())
                }
            }
        )+
    };
}

/// XMLDSig / SAML 2.0 digest algorithm.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DigestAlgorithm {
    /// SHA-256 (`http://www.w3.org/2001/04/xmlenc#sha256`).
    Sha256,
    /// SHA-384 (`http://www.w3.org/2001/04/xmldsig-more#sha384`).
    Sha384,
    /// SHA-512 (`http://www.w3.org/2001/04/xmlenc#sha512`).
    Sha512,
    /// SHA-224 (`http://www.w3.org/2001/04/xmldsig-more#sha224`).
    Sha224,
    /// Legacy SHA-1 (`http://www.w3.org/2000/09/xmldsig#sha1`).
    Sha1,
}

impl DigestAlgorithm {
    /// Returns the digest output length in bytes.
    #[must_use]
    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
            Self::Sha224 => 28,
            Self::Sha1 => 20,
        }
    }
}

/// XMLDSig / SAML 2.0 signature algorithm.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SignatureAlgorithm {
    /// RSASSA-PKCS1-v1_5 with SHA-256 (`http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`).
    RsaSha256,
    /// RSASSA-PKCS1-v1_5 with SHA-384 (`http://www.w3.org/2001/04/xmldsig-more#rsa-sha384`).
    RsaSha384,
    /// RSASSA-PKCS1-v1_5 with SHA-512 (`http://www.w3.org/2001/04/xmldsig-more#rsa-sha512`).
    RsaSha512,
    /// ECDSA with SHA-256 (`http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256`).
    EcdsaSha256,
    /// ECDSA with SHA-384 (`http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384`).
    EcdsaSha384,
    /// ECDSA with SHA-512 (`http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512`).
    EcdsaSha512,
    /// RSASSA-PKCS1-v1_5 with SHA-224 (`http://www.w3.org/2001/04/xmldsig-more#rsa-sha224`).
    RsaSha224,
    /// Legacy RSASSA-PKCS1-v1_5 with SHA-1 (`http://www.w3.org/2000/09/xmldsig#rsa-sha1`).
    RsaSha1,
}

impl SignatureAlgorithm {
    /// All known XMLDSig / SAML 2.0 signature algorithms.
    pub const ALL: &[Self] = &[
        Self::RsaSha256,
        Self::RsaSha384,
        Self::RsaSha512,
        Self::EcdsaSha256,
        Self::EcdsaSha384,
        Self::EcdsaSha512,
        Self::RsaSha224,
        Self::RsaSha1,
    ];

    /// Returns the canonical uppercase RFC 3986 percent-encoded algorithm URI.
    #[must_use]
    pub const fn encoded_uri(self) -> &'static str {
        match self {
            Self::RsaSha256 => "http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23rsa-sha256",
            Self::RsaSha384 => "http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23rsa-sha384",
            Self::RsaSha512 => "http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23rsa-sha512",
            Self::EcdsaSha256 => {
                "http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23ecdsa-sha256"
            }
            Self::EcdsaSha384 => {
                "http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23ecdsa-sha384"
            }
            Self::EcdsaSha512 => {
                "http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23ecdsa-sha512"
            }
            Self::RsaSha224 => "http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23rsa-sha224",
            Self::RsaSha1 => "http%3A%2F%2Fwww.w3.org%2F2000%2F09%2Fxmldsig%23rsa-sha1",
        }
    }

    /// Returns the digest algorithm paired with this signature algorithm.
    #[must_use]
    pub const fn digest(self) -> DigestAlgorithm {
        match self {
            Self::RsaSha256 | Self::EcdsaSha256 => DigestAlgorithm::Sha256,
            Self::RsaSha384 | Self::EcdsaSha384 => DigestAlgorithm::Sha384,
            Self::RsaSha512 | Self::EcdsaSha512 => DigestAlgorithm::Sha512,
            Self::RsaSha224 => DigestAlgorithm::Sha224,
            Self::RsaSha1 => DigestAlgorithm::Sha1,
        }
    }

    /// Returns `true` if this is an RSA signature algorithm.
    #[must_use]
    pub const fn is_rsa(self) -> bool {
        matches!(
            self,
            Self::RsaSha256 | Self::RsaSha384 | Self::RsaSha512 | Self::RsaSha224 | Self::RsaSha1
        )
    }
}

/// XML-Enc 1.1 mask generation function (MGF1) algorithm.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MgfAlgorithm {
    /// MGF1 with SHA-1 (`http://www.w3.org/2009/xmlenc11#mgf1sha1`).
    Mgf1Sha1,
    /// MGF1 with SHA-256 (`http://www.w3.org/2009/xmlenc11#mgf1sha256`).
    Mgf1Sha256,
    /// MGF1 with SHA-384 (`http://www.w3.org/2009/xmlenc11#mgf1sha384`).
    Mgf1Sha384,
    /// MGF1 with SHA-512 (`http://www.w3.org/2009/xmlenc11#mgf1sha512`).
    Mgf1Sha512,
}

impl MgfAlgorithm {
    /// Returns the underlying hash algorithm for MGF1.
    #[must_use]
    pub const fn digest(self) -> DigestAlgorithm {
        match self {
            Self::Mgf1Sha1 => DigestAlgorithm::Sha1,
            Self::Mgf1Sha256 => DigestAlgorithm::Sha256,
            Self::Mgf1Sha384 => DigestAlgorithm::Sha384,
            Self::Mgf1Sha512 => DigestAlgorithm::Sha512,
        }
    }
}

/// XML canonicalization 1.0 algorithm.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum C14nAlgorithm {
    /// Exclusive XML Canonicalization 1.0 omitting comments (`http://www.w3.org/2001/10/xml-exc-c14n#`).
    Exclusive,
    /// Exclusive XML Canonicalization 1.0 preserving comments (`http://www.w3.org/2001/10/xml-exc-c14n#WithComments`).
    ExclusiveWithComments,
    /// Inclusive XML Canonicalization 1.0 omitting comments (`http://www.w3.org/TR/2001/REC-xml-c14n-20010315`).
    Inclusive,
    /// Inclusive XML Canonicalization 1.0 preserving comments (`http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments`).
    InclusiveWithComments,
}

impl C14nAlgorithm {
    /// Returns `true` for Exclusive C14N 1.0 variants.
    #[must_use]
    pub const fn is_exclusive(self) -> bool {
        matches!(self, Self::Exclusive | Self::ExclusiveWithComments)
    }

    /// Returns `true` if comments are preserved during canonicalization.
    #[must_use]
    pub const fn with_comments(self) -> bool {
        matches!(
            self,
            Self::ExclusiveWithComments | Self::InclusiveWithComments
        )
    }
}

/// XML-Enc asymmetric key transport algorithm.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum KeyTransportAlgorithm {
    /// XML-Enc 1.0 RSA-OAEP with MGF1-SHA1 (`http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p`).
    RsaOaepMgf1p,
    /// XML-Enc 1.1 RSA-OAEP (`http://www.w3.org/2009/xmlenc11#rsa-oaep`).
    RsaOaep11,
    /// Legacy XML-Enc 1.0 RSAES-PKCS1-v1_5 (`http://www.w3.org/2001/04/xmlenc#rsa-1_5`).
    RsaPkcs1v15,
}

/// XML-Enc symmetric content encryption algorithm.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ContentEncryptionAlgorithm {
    /// AES-128-GCM (`http://www.w3.org/2009/xmlenc11#aes128-gcm`).
    Aes128Gcm,
    /// AES-192-GCM (`http://www.w3.org/2009/xmlenc11#aes192-gcm`).
    Aes192Gcm,
    /// AES-256-GCM (`http://www.w3.org/2009/xmlenc11#aes256-gcm`).
    Aes256Gcm,
    /// AES-128-CBC (`http://www.w3.org/2001/04/xmlenc#aes128-cbc`).
    Aes128Cbc,
    /// AES-192-CBC (`http://www.w3.org/2001/04/xmlenc#aes192-cbc`).
    Aes192Cbc,
    /// AES-256-CBC (`http://www.w3.org/2001/04/xmlenc#aes256-cbc`).
    Aes256Cbc,
}

impl ContentEncryptionAlgorithm {
    /// All known symmetric content encryption algorithms.
    pub const ALL: &[Self] = &[
        Self::Aes128Gcm,
        Self::Aes192Gcm,
        Self::Aes256Gcm,
        Self::Aes128Cbc,
        Self::Aes192Cbc,
        Self::Aes256Cbc,
    ];

    /// Returns the symmetric key length in bytes.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes128Cbc => 16,
            Self::Aes192Gcm | Self::Aes192Cbc => 24,
            Self::Aes256Gcm | Self::Aes256Cbc => 32,
        }
    }

    /// Returns `true` if this is an authenticated encryption (AEAD) algorithm.
    #[must_use]
    pub const fn is_aead(self) -> bool {
        matches!(self, Self::Aes128Gcm | Self::Aes192Gcm | Self::Aes256Gcm)
    }

    /// Returns `true` if this is an unauthenticated CBC mode algorithm.
    #[must_use]
    pub const fn is_cbc(self) -> bool {
        matches!(self, Self::Aes128Cbc | Self::Aes192Cbc | Self::Aes256Cbc)
    }
}

impl_algorithm_traits!(
    DigestAlgorithm {
        Sha256 => "http://www.w3.org/2001/04/xmlenc#sha256",
        Sha384 => "http://www.w3.org/2001/04/xmldsig-more#sha384",
        Sha512 => "http://www.w3.org/2001/04/xmlenc#sha512",
        Sha224 => "http://www.w3.org/2001/04/xmldsig-more#sha224",
        Sha1 => "http://www.w3.org/2000/09/xmldsig#sha1",
    },
    SignatureAlgorithm {
        RsaSha256 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        RsaSha384 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
        RsaSha512 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
        EcdsaSha256 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
        EcdsaSha384 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
        EcdsaSha512 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
        RsaSha224 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha224",
        RsaSha1 => "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
    },
    MgfAlgorithm {
        Mgf1Sha1 => "http://www.w3.org/2009/xmlenc11#mgf1sha1",
        Mgf1Sha256 => "http://www.w3.org/2009/xmlenc11#mgf1sha256",
        Mgf1Sha384 => "http://www.w3.org/2009/xmlenc11#mgf1sha384",
        Mgf1Sha512 => "http://www.w3.org/2009/xmlenc11#mgf1sha512",
    },
    C14nAlgorithm {
        Exclusive => ns::TRANSFORM_EXCL_C14N,
        ExclusiveWithComments => ns::TRANSFORM_EXCL_C14N_WITH_COMMENTS,
        Inclusive => ns::TRANSFORM_INCL_C14N,
        InclusiveWithComments => ns::TRANSFORM_INCL_C14N_WITH_COMMENTS,
    },
    KeyTransportAlgorithm {
        RsaOaepMgf1p => ns::XMLENC_RSA_OAEP_MGF1P,
        RsaOaep11 => ns::XMLENC_RSA_OAEP,
        RsaPkcs1v15 => ns::XMLENC_RSA_1_5,
    },
    ContentEncryptionAlgorithm {
        Aes128Gcm => ns::XMLENC_AES128_GCM,
        Aes192Gcm => ns::XMLENC_AES192_GCM,
        Aes256Gcm => ns::XMLENC_AES256_GCM,
        Aes128Cbc => ns::XMLENC_AES128_CBC,
        Aes192Cbc => ns::XMLENC_AES192_CBC,
        Aes256Cbc => ns::XMLENC_AES256_CBC,
    },
);

/// Default strong signature algorithms accepted by `SignaturePolicy`.
pub const DEFAULT_ALLOWED_SIGNATURE_ALGORITHMS: &[SignatureAlgorithm] = &[
    SignatureAlgorithm::RsaSha256,
    SignatureAlgorithm::RsaSha384,
    SignatureAlgorithm::RsaSha512,
    SignatureAlgorithm::EcdsaSha256,
    SignatureAlgorithm::EcdsaSha384,
    SignatureAlgorithm::EcdsaSha512,
];

/// Default strong digest algorithms accepted by `SignaturePolicy`.
pub const DEFAULT_ALLOWED_DIGEST_ALGORITHMS: &[DigestAlgorithm] = &[
    DigestAlgorithm::Sha256,
    DigestAlgorithm::Sha384,
    DigestAlgorithm::Sha512,
];

/// Default canonicalization algorithms accepted by `SignaturePolicy`.
pub const DEFAULT_ALLOWED_C14N_ALGORITHMS: &[C14nAlgorithm] = &[
    C14nAlgorithm::Exclusive,
    C14nAlgorithm::ExclusiveWithComments,
];

/// Lossless representation of an XML algorithm URI attribute.
///
/// Known URIs deserialize into [`AlgorithmUri::Known`] without allocating;
/// unrecognized URIs are preserved verbatim in [`AlgorithmUri::Unknown`] so
/// XML ASTs round-trip cleanly while policy checks can still reject them.
#[derive(Debug, Clone)]
pub enum AlgorithmUri<T> {
    /// A recognized canonical algorithm identifier.
    Known(T),
    /// An unrecognized algorithm URI preserved verbatim.
    Unknown(String),
}

impl<T> From<T> for AlgorithmUri<T> {
    fn from(value: T) -> Self {
        Self::Known(value)
    }
}

impl<T: AlgorithmId> From<&str> for AlgorithmUri<T> {
    fn from(value: &str) -> Self {
        Self::from_uri(value)
    }
}

impl<T: AlgorithmId> From<String> for AlgorithmUri<T> {
    fn from(value: String) -> Self {
        match T::from_uri(&value) {
            Some(alg) => Self::Known(alg),
            None => Self::Unknown(value),
        }
    }
}

impl<T: AlgorithmId> AlgorithmUri<T> {
    /// Parses `uri` into [`AlgorithmUri::Known`] without allocating when recognized, or
    /// preserves it verbatim in [`AlgorithmUri::Unknown`].
    #[must_use]
    pub fn from_uri(uri: &str) -> Self {
        match T::from_uri(uri) {
            Some(alg) => Self::Known(alg),
            None => Self::Unknown(uri.to_owned()),
        }
    }

    /// Returns the known algorithm identifier, or `None` if unrecognized.
    #[must_use]
    pub fn as_known(&self) -> Option<T> {
        match self {
            Self::Known(alg) => Some(*alg),
            Self::Unknown(uri) => T::from_uri(uri),
        }
    }

    /// Returns the canonical URI for known values, or the preserved raw URI.
    #[must_use]
    pub fn uri(&self) -> &str {
        match self {
            Self::Known(alg) => alg.uri(),
            Self::Unknown(uri) => uri.as_str(),
        }
    }
}

impl<T: AlgorithmId> PartialEq for AlgorithmUri<T> {
    fn eq(&self, other: &Self) -> bool {
        self.uri() == other.uri()
    }
}

impl<T: AlgorithmId> Eq for AlgorithmUri<T> {}

impl<T: AlgorithmId> PartialEq<T> for AlgorithmUri<T> {
    fn eq(&self, other: &T) -> bool {
        self.uri() == other.uri()
    }
}

impl<T: AlgorithmId> std::hash::Hash for AlgorithmUri<T> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.uri().hash(state);
    }
}

impl<T: AlgorithmId> PartialOrd for AlgorithmUri<T> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<T: AlgorithmId> Ord for AlgorithmUri<T> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.uri().cmp(other.uri())
    }
}

impl<T: AlgorithmId> AsRef<str> for AlgorithmUri<T> {
    fn as_ref(&self) -> &str {
        self.uri()
    }
}

impl<T: AlgorithmId> FromStr for AlgorithmUri<T> {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self::from(s))
    }
}

impl<T: AlgorithmId> fmt::Display for AlgorithmUri<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.uri())
    }
}

impl<'de, T: AlgorithmId> Deserialize<'de> for AlgorithmUri<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor<T>(PhantomData<fn() -> T>);

        impl<T: AlgorithmId> serde::de::Visitor<'_> for Visitor<T> {
            type Value = AlgorithmUri<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an algorithm URI string")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(match T::from_uri(v) {
                    Some(alg) => AlgorithmUri::Known(alg),
                    None => AlgorithmUri::Unknown(v.to_owned()),
                })
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(match T::from_uri(&v) {
                    Some(alg) => AlgorithmUri::Known(alg),
                    None => AlgorithmUri::Unknown(v),
                })
            }
        }

        deserializer.deserialize_str(Visitor(PhantomData))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_all_algorithm_enums() {
        assert_eq!(SignatureAlgorithm::ALL.len(), 8);
        for &alg in SignatureAlgorithm::ALL {
            assert_eq!(SignatureAlgorithm::from_uri(alg.uri()), Some(alg));
            assert_eq!(alg.to_string().parse::<SignatureAlgorithm>().unwrap(), alg);
            assert_eq!(
                alg.encoded_uri(),
                crate::url::rfc3986_percent_encode(alg.uri())
            );
            let uri = AlgorithmUri::from(alg);
            assert_eq!(uri.as_known(), Some(alg));
            assert_eq!(uri.uri(), alg.uri());
        }
        assert!(SignatureAlgorithm::RsaSha256.is_rsa());
        assert!(!SignatureAlgorithm::EcdsaSha256.is_rsa());
        assert_eq!(
            SignatureAlgorithm::EcdsaSha384.digest(),
            DigestAlgorithm::Sha384
        );
        assert_eq!(
            SignatureAlgorithm::RsaSha224.digest(),
            DigestAlgorithm::Sha224
        );
        assert_eq!(SignatureAlgorithm::RsaSha1.digest(), DigestAlgorithm::Sha1);

        for (alg, len) in [
            (DigestAlgorithm::Sha256, 32),
            (DigestAlgorithm::Sha384, 48),
            (DigestAlgorithm::Sha512, 64),
            (DigestAlgorithm::Sha224, 28),
            (DigestAlgorithm::Sha1, 20),
        ] {
            assert_eq!(DigestAlgorithm::from_uri(alg.uri()), Some(alg));
            assert_eq!(alg.output_len(), len);
        }

        for (mgf, digest) in [
            (MgfAlgorithm::Mgf1Sha1, DigestAlgorithm::Sha1),
            (MgfAlgorithm::Mgf1Sha256, DigestAlgorithm::Sha256),
            (MgfAlgorithm::Mgf1Sha384, DigestAlgorithm::Sha384),
            (MgfAlgorithm::Mgf1Sha512, DigestAlgorithm::Sha512),
        ] {
            assert_eq!(MgfAlgorithm::from_uri(mgf.uri()), Some(mgf));
            assert_eq!(mgf.digest(), digest);
        }

        for (c14n, excl, comments) in [
            (C14nAlgorithm::Exclusive, true, false),
            (C14nAlgorithm::ExclusiveWithComments, true, true),
            (C14nAlgorithm::Inclusive, false, false),
            (C14nAlgorithm::InclusiveWithComments, false, true),
        ] {
            assert_eq!(C14nAlgorithm::from_uri(c14n.uri()), Some(c14n));
            assert_eq!(c14n.is_exclusive(), excl);
            assert_eq!(c14n.with_comments(), comments);
        }

        for kt in [
            KeyTransportAlgorithm::RsaOaepMgf1p,
            KeyTransportAlgorithm::RsaOaep11,
            KeyTransportAlgorithm::RsaPkcs1v15,
        ] {
            assert_eq!(KeyTransportAlgorithm::from_uri(kt.uri()), Some(kt));
        }

        assert_eq!(ContentEncryptionAlgorithm::ALL.len(), 6);
        for &ce in ContentEncryptionAlgorithm::ALL {
            assert_eq!(ContentEncryptionAlgorithm::from_uri(ce.uri()), Some(ce));
            assert_ne!(ce.is_aead(), ce.is_cbc());
            assert!(matches!(ce.key_len(), 16 | 24 | 32));
        }
    }

    #[test]
    fn unknown_algorithm_uri_error_and_lossless_wrapper() {
        let err = "urn:example:unknown"
            .parse::<SignatureAlgorithm>()
            .unwrap_err();
        assert_eq!(err, UnknownAlgorithmUri("urn:example:unknown".to_owned()));

        let unknown: AlgorithmUri<SignatureAlgorithm> = "urn:example:unknown".parse().unwrap();
        assert_eq!(unknown.as_known(), None);
        assert_eq!(unknown.uri(), "urn:example:unknown");
        assert_eq!(unknown.to_string(), "urn:example:unknown");
        assert_eq!(unknown.as_ref(), "urn:example:unknown");

        #[derive(Deserialize, Debug, PartialEq, Eq)]
        struct Wrapper {
            #[serde(rename = "@alg")]
            alg: AlgorithmUri<DigestAlgorithm>,
        }

        let known: Wrapper =
            crate::traits::deserialize_xml(r#"<W alg="http://www.w3.org/2001/04/xmlenc#sha256"/>"#)
                .unwrap();
        assert_eq!(known.alg, AlgorithmUri::Known(DigestAlgorithm::Sha256));

        let custom: Wrapper =
            crate::traits::deserialize_xml(r#"<W alg="urn:example:a&amp;b"/>"#).unwrap();
        assert_eq!(
            custom.alg,
            AlgorithmUri::Unknown("urn:example:a&b".to_owned())
        );
    }

    #[test]
    fn default_policy_slices_exclude_legacy_algorithms() {
        assert!(!DEFAULT_ALLOWED_SIGNATURE_ALGORITHMS.contains(&SignatureAlgorithm::RsaSha1));
        assert!(!DEFAULT_ALLOWED_SIGNATURE_ALGORITHMS.contains(&SignatureAlgorithm::RsaSha224));
        assert_eq!(DEFAULT_ALLOWED_SIGNATURE_ALGORITHMS.len(), 6);
        assert!(!DEFAULT_ALLOWED_DIGEST_ALGORITHMS.contains(&DigestAlgorithm::Sha1));
        assert!(!DEFAULT_ALLOWED_DIGEST_ALGORITHMS.contains(&DigestAlgorithm::Sha224));
        assert_eq!(DEFAULT_ALLOWED_DIGEST_ALGORITHMS.len(), 3);
        assert_eq!(
            DEFAULT_ALLOWED_C14N_ALGORITHMS,
            &[
                C14nAlgorithm::Exclusive,
                C14nAlgorithm::ExclusiveWithComments
            ]
        );
    }

    #[test]
    fn content_encryption_is_aead_and_is_cbc_all_variants() {
        let expected = [
            (ContentEncryptionAlgorithm::Aes128Gcm, true, false),
            (ContentEncryptionAlgorithm::Aes192Gcm, true, false),
            (ContentEncryptionAlgorithm::Aes256Gcm, true, false),
            (ContentEncryptionAlgorithm::Aes128Cbc, false, true),
            (ContentEncryptionAlgorithm::Aes192Cbc, false, true),
            (ContentEncryptionAlgorithm::Aes256Cbc, false, true),
        ];
        assert_eq!(expected.len(), ContentEncryptionAlgorithm::ALL.len());
        for (alg, is_aead, is_cbc) in expected {
            assert_eq!(alg.is_aead(), is_aead, "{alg:?}.is_aead()");
            assert_eq!(alg.is_cbc(), is_cbc, "{alg:?}.is_cbc()");
            assert!(ContentEncryptionAlgorithm::ALL.contains(&alg));
        }
    }
}
