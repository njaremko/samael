//! Extension trait bridging crypto-free `samael-schema` `AuthnRequest` with `samael-crypto`.

use samael_core::signature::Signature;
use samael_core::traits::{XmlWriteError, trim_xml_ws};
use samael_crypto::{CryptoError, EntropySource, SignaturePolicy, SigningCredentials, SystemRng};
use samael_schema::AuthnRequest;

mod sealed {
    pub trait Sealed {}

    impl Sealed for samael_schema::AuthnRequest {}
}

/// Error returned when serializing and XML-signing an [`AuthnRequest`].
#[cfg_attr(docsrs, doc(cfg(all(feature = "schema", feature = "crypto"))))]
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SignXmlError {
    /// The `AuthnRequest` has an empty or whitespace-only `ID` attribute.
    #[error("AuthnRequest is missing a non-empty ID attribute")]
    MissingId,
    /// Serializing the `AuthnRequest` to XML failed.
    #[error("failed to serialize AuthnRequest XML: {0}")]
    XmlWrite(#[from] XmlWriteError),
    /// Signing the serialized XML document failed.
    #[error("failed to sign AuthnRequest XML: {0}")]
    Crypto(#[from] CryptoError),
}

pub(crate) fn build_signature_template(
    reference_id: &str,
    creds: &SigningCredentials,
) -> Signature {
    let sig_alg = creds.default_signature_algorithm();
    let mut sig = Signature::template_with_encoded_cert(
        reference_id,
        creds.certificate_mime_base64().to_owned(),
        sig_alg,
        sig_alg.digest(),
    );
    for mime in creds.intermediate_mime_base64() {
        sig.add_encoded_key_info(mime.clone());
    }
    sig
}

pub(crate) fn sign_authn_request_xml(
    req: &AuthnRequest,
    creds: &SigningCredentials,
    policy: &SignaturePolicy,
    include_decl: bool,
    rng: &mut dyn EntropySource,
) -> Result<String, SignXmlError> {
    let id = trim_xml_ws(&req.id);
    if id.is_empty() {
        return Err(SignXmlError::MissingId);
    }
    let generated;
    let sig_opt = if let Some(sig) = req.signature.as_ref() {
        Some(sig)
    } else {
        generated = build_signature_template(id, creds);
        Some(&generated)
    };
    let xml = req.to_xml_with_signature(sig_opt, include_decl)?;

    Ok(samael_crypto::sign_xml_with_rng(
        &xml,
        creds.private_key(),
        policy,
        rng,
    )?)
}

/// Extension methods for serializing and enveloped-signing an [`AuthnRequest`].
#[cfg_attr(docsrs, doc(cfg(all(feature = "schema", feature = "crypto"))))]
pub trait AuthnRequestSignExt: sealed::Sealed {
    /// Serializes this request (omitting any leading `<?xml ...?>` declaration) and signs
    /// it with an enveloped XML digital signature under [`SignaturePolicy::default`].
    ///
    /// If `self.signature` is `Some`, serializes `self` as-is (expecting an empty
    /// `<ds:Signature>` template) and signs it. If `self.signature` is `None`, inserts
    /// a template built from `creds` referencing `self.id` without modifying `self`.
    fn to_signed_xml(&self, creds: &SigningCredentials) -> Result<String, SignXmlError>;

    /// Like [`Self::to_signed_xml`], validating the signature template and key against
    /// `policy`.
    fn to_signed_xml_with_policy(
        &self,
        creds: &SigningCredentials,
        policy: &SignaturePolicy,
    ) -> Result<String, SignXmlError>;

    /// Like [`Self::to_signed_xml_with_policy`], drawing any required signing randomness
    /// from `rng` instead of [`SystemRng`].
    ///
    /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
    fn to_signed_xml_with_policy_and_rng<R: EntropySource + ?Sized>(
        &self,
        creds: &SigningCredentials,
        policy: &SignaturePolicy,
        rng: &mut R,
    ) -> Result<String, SignXmlError>
    where
        Self: Sized;
}

#[cfg_attr(docsrs, doc(cfg(all(feature = "schema", feature = "crypto"))))]
impl AuthnRequestSignExt for AuthnRequest {
    fn to_signed_xml(&self, creds: &SigningCredentials) -> Result<String, SignXmlError> {
        self.to_signed_xml_with_policy(creds, samael_crypto::default_policy())
    }

    fn to_signed_xml_with_policy(
        &self,
        creds: &SigningCredentials,
        policy: &SignaturePolicy,
    ) -> Result<String, SignXmlError> {
        self.to_signed_xml_with_policy_and_rng(creds, policy, &mut SystemRng)
    }

    fn to_signed_xml_with_policy_and_rng<R: EntropySource + ?Sized>(
        &self,
        creds: &SigningCredentials,
        policy: &SignaturePolicy,
        rng: &mut R,
    ) -> Result<String, SignXmlError> {
        let mut rng = rng;
        sign_authn_request_xml(self, creds, policy, false, &mut rng)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use samael_crypto::{Certificate, PrivateKey};

    #[test]
    fn blank_request_id_is_missing_with_or_without_a_signature_template() {
        let key = PrivateKey::from_pem(include_bytes!("../test_vectors/ec_private.pem")).unwrap();
        let cert = Certificate::from_der(include_bytes!("../test_vectors/ec_cert.der").as_slice())
            .unwrap();
        let creds = SigningCredentials::new(key, cert).unwrap();
        for id in ["", " \t\r\n"] {
            for signature in [None, Some(build_signature_template("request", &creds))] {
                let req = AuthnRequest {
                    id: id.to_owned(),
                    signature,
                    ..AuthnRequest::default()
                };
                assert!(matches!(
                    req.to_signed_xml(&creds),
                    Err(SignXmlError::MissingId)
                ));
            }
        }
    }
}
