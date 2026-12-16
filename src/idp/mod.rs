pub mod error;
pub mod response_builder;
pub mod sp_extractor;
pub mod verified_request;

#[cfg(test)]
mod tests;

use jiff::Timestamp;
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{self, Id, Private};
use openssl::x509;
use openssl::x509::extension::{BasicConstraints, KeyUsage};

use crate::crypto::{CertificateDer, Crypto, CryptoError, CryptoProvider, ZeroizingBytes};
use crate::signature::{DigestAlgorithm, SignatureAlgorithm};
use crate::traits::ToXml;

use self::error::Error;
use self::response_builder::build_response_template;

pub use self::response_builder::{
    AuthnResponseParams, ResponseAttribute, DEFAULT_NAME_ID_FORMAT, DEFAULT_RESPONSE_VALIDITY,
};

pub struct IdentityProvider {
    private_key: pkey::PKey<Private>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rsa {
    Rsa2048,
    Rsa3072,
    Rsa4096,
}

impl Rsa {
    fn bit_length(&self) -> u32 {
        match &self {
            Rsa::Rsa2048 => 2048,
            Rsa::Rsa3072 => 3072,
            Rsa::Rsa4096 => 4096,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Elliptic {
    NISTP256,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyType {
    Rsa(Rsa),
    Elliptic(Elliptic),
}

#[derive(Clone, Copy, Debug)]
pub struct CertificateParams<'a> {
    pub common_name: &'a str,
    pub issuer_name: &'a str,
    pub days_until_expiration: u32,
}

impl IdentityProvider {
    pub fn generate_new(key_type: KeyType) -> Result<Self, Error> {
        let private_key = match key_type {
            KeyType::Rsa(rsa) => {
                let bit_length = rsa.bit_length();
                let rsa = openssl::rsa::Rsa::generate(bit_length)?;
                pkey::PKey::from_rsa(rsa)?
            }
            KeyType::Elliptic(ecc) => {
                let nid = match ecc {
                    Elliptic::NISTP256 => Nid::X9_62_PRIME256V1,
                };
                let group = EcGroup::from_curve_name(nid)?;
                let private_key: EcKey<Private> = EcKey::generate(&group)?;
                pkey::PKey::from_ec_key(private_key)?
            }
        };

        Ok(IdentityProvider { private_key })
    }

    pub fn from_rsa_private_key_der(der_bytes: &[u8]) -> Result<Self, Error> {
        let rsa = openssl::rsa::Rsa::private_key_from_der(der_bytes)?;
        let private_key = pkey::PKey::from_rsa(rsa)?;
        Ok(IdentityProvider { private_key })
    }

    pub fn from_ec_private_key_der(der_bytes: &[u8]) -> Result<Self, Error> {
        let ec_key = EcKey::private_key_from_der(der_bytes)?;
        let private_key = pkey::PKey::from_ec_key(ec_key)?;
        Ok(IdentityProvider { private_key })
    }

    pub fn from_private_key_pkcs8_der(der_bytes: &[u8]) -> Result<Self, Error> {
        let private_key = pkey::PKey::private_key_from_pkcs8(der_bytes)?;
        Ok(IdentityProvider { private_key })
    }

    pub fn from_private_key_pem(pem_bytes: &[u8]) -> Result<Self, Error> {
        let private_key = pkey::PKey::private_key_from_pem(pem_bytes)?;
        Ok(IdentityProvider { private_key })
    }

    pub fn export_private_key_der(&self) -> Result<Vec<u8>, Error> {
        match self.private_key.id() {
            Id::EC => Ok(self.private_key.ec_key()?.private_key_to_der()?),
            Id::RSA => Ok(self.private_key.rsa()?.private_key_to_der()?),
            _ => Err(Error::UnsupportedKeyType),
        }
    }

    fn select_algorithms(
        &self,
    ) -> Result<(SignatureAlgorithm, DigestAlgorithm, MessageDigest), Error> {
        match self.private_key.id() {
            Id::RSA => Ok((
                SignatureAlgorithm::RsaSha256,
                DigestAlgorithm::Sha256,
                MessageDigest::sha256(),
            )),
            Id::EC => {
                let ec_key = self.private_key.ec_key()?;
                match ec_key.group().curve_name() {
                    Some(Nid::X9_62_PRIME256V1) => Ok((
                        SignatureAlgorithm::EcdsaSha256,
                        DigestAlgorithm::Sha256,
                        MessageDigest::sha256(),
                    )),
                    Some(Nid::SECP384R1) => Ok((
                        SignatureAlgorithm::EcdsaSha384,
                        DigestAlgorithm::Sha384,
                        MessageDigest::sha384(),
                    )),
                    Some(Nid::SECP521R1) => Ok((
                        SignatureAlgorithm::EcdsaSha512,
                        DigestAlgorithm::Sha512,
                        MessageDigest::sha512(),
                    )),
                    _ => Err(Error::UnsupportedKeyType),
                }
            }
            _ => Err(Error::UnsupportedKeyType),
        }
    }

    pub fn create_certificate(
        &self,
        params: &CertificateParams<'_>,
    ) -> Result<CertificateDer, Error> {
        let (_, _, cert_digest) = self.select_algorithms()?;

        let mut name = x509::X509Name::builder()?;
        name.append_entry_by_nid(Nid::COMMONNAME, params.common_name)?;
        let name = name.build();

        let mut iss = x509::X509Name::builder()?;
        iss.append_entry_by_nid(Nid::COMMONNAME, params.issuer_name)?;
        let iss = iss.build();

        let mut builder = x509::X509::builder()?;

        // RFC 5280 §4.1.2.2: strictly positive integer encoded in at most 20 octets.
        // 159 bits ensures the sign bit is clear; setting bit 0 guarantees >= 1.
        let serial_number = {
            let mut serial = BigNum::new()?;
            serial.rand(159, MsbOption::MAYBE_ZERO, false)?;
            serial.set_bit(0)?;
            serial.to_asn1_integer()?
        };

        builder.set_serial_number(&serial_number)?;
        builder.set_version(2)?;
        builder.set_subject_name(&name)?;
        builder.set_issuer_name(&iss)?;
        builder.set_pubkey(&self.private_key)?;

        let basic_constraints = BasicConstraints::new().critical().build()?;
        builder.append_extension(basic_constraints)?;

        let key_usage = KeyUsage::new().critical().digital_signature().build()?;
        builder.append_extension(key_usage)?;

        let starts = Asn1Time::days_from_now(0)?;
        builder.set_not_before(&starts)?;

        let expires = Asn1Time::days_from_now(params.days_until_expiration)?;
        builder.set_not_after(&expires)?;

        builder.sign(&self.private_key, cert_digest)?;

        let certificate: x509::X509 = builder.build();
        Ok(certificate.to_der()?.into())
    }

    /// Builds and signs a SAML 2.0 `AuthnResponse` at the current system timestamp,
    /// returning the exact signed XML document without re-parsing.
    pub fn sign_authn_response(&self, params: &AuthnResponseParams<'_>) -> Result<String, Error> {
        self.sign_authn_response_at(params, Timestamp::now())
    }

    /// Builds and signs a SAML 2.0 `AuthnResponse` at `now`, returning the exact signed
    /// XML document without re-parsing.
    pub fn sign_authn_response_at(
        &self,
        params: &AuthnResponseParams<'_>,
        now: Timestamp,
    ) -> Result<String, Error> {
        if !Crypto::is_enabled() {
            return Err(Error::VerificationError {
                error: CryptoError::CryptoDisabled,
            });
        }

        let (signature_algorithm, digest_algorithm, _) = self.select_algorithms()?;

        let cert = x509::X509::from_der(params.idp_x509_cert_der.der_data()).map_err(|_| {
            Error::InvalidConfiguration(
                "IdP X.509 certificate is not valid DER-encoded X.509".to_string(),
            )
        })?;
        if !cert.public_key()?.public_eq(&self.private_key) {
            return Err(Error::InvalidConfiguration(
                "IdP X.509 certificate public key does not match private key".to_string(),
            ));
        }

        let response = build_response_template(params, now, signature_algorithm, digest_algorithm)?;
        let response_xml_unsigned = response.to_xml_document()?;

        let private_key_der = ZeroizingBytes::from(self.export_private_key_der()?);
        let signed_xml = Crypto::sign_xml(response_xml_unsigned.as_str(), &private_key_der)?;
        drop(private_key_der);

        Ok(signed_xml)
    }
}
