use crate::crypto::{
    is_supported_content_encryption_method, Crypto, CryptoError, CryptoProvider,
    KeyTransportParams, ZeroizingBytes, ZeroizingString, SAML_ASSERTION_NS, XML_DSIG_NS,
    XML_ENC_NS,
};
use crate::key_info::{EncryptedKeyInfo, KeyInfo};
use crate::schema::Assertion;
use crate::signature::DigestMethod;
use crate::traits::{
    deserialize_xml, element_is, is_xml_whitespace, non_empty_trimmed, write_text_element, ToXml,
    XmlWriteError,
};
use openssl::pkey::{PKey, Private};
use quick_xml::events::{BytesEnd, BytesStart, Event};
use quick_xml::{NsReader, Writer};
use serde::Deserialize;
use std::io::Write;

const NAME: &str = "saml2:EncryptedAssertion";
const SCHEMA: (&str, &str) = ("xmlns:saml2", SAML_ASSERTION_NS);
const XMLENC_SCHEMA: (&str, &str) = ("xmlns:xenc", XML_ENC_NS);
const XMLENC_ELEMENT_TYPE: &str = "http://www.w3.org/2001/04/xmlenc#Element";
const XMLENC11_SCHEMA: (&str, &str) = ("xmlns:xenc11", "http://www.w3.org/2009/xmlenc11#");
const MAX_ENCRYPTED_KEYS: usize = 8;

fn encrypted_key_pair(key: &EncryptedKey) -> Option<(&CipherValue, &String)> {
    key.cipher_data
        .as_ref()
        .zip(key.encryption_method.as_ref())
        .and_then(|(cd, em)| cd.cipher_value.as_ref().zip(em.algorithm.as_ref()))
}

/// Validates that `xml` contains exactly one SAML 2.0 `<Assertion>` root element
/// with no DTD, no duplicate or misplaced XML declaration, no trailing comment,
/// and no non-whitespace text, PI, CDATA, or entity reference at depth 0.
///
/// Returns `Ok(true)` if and only if the root `<Assertion>` contains a direct-child
/// `<Signature>` element in the XML Digital Signature namespace.
pub(crate) fn inspect_single_assertion_root(xml: &str) -> Result<bool, CryptoError> {
    let mut reader = NsReader::from_str(xml);
    let mut root_seen = false;
    let mut root_closed = false;
    let mut decl_seen = false;
    let mut seen_before_root = false;
    let mut depth = 0usize;
    let mut has_signature = false;

    loop {
        let (ns, event) = reader
            .read_resolved_event()
            .map_err(|_| CryptoError::DecryptionFailed)?;
        match event {
            Event::Decl(_) => {
                if root_seen || decl_seen || seen_before_root {
                    return Err(CryptoError::DecryptionFailed);
                }
                decl_seen = true;
            }
            Event::DocType(_) => return Err(CryptoError::DecryptionFailed),
            Event::Start(start) => {
                if !root_seen {
                    if !element_is(
                        &ns,
                        start.local_name().as_ref(),
                        SAML_ASSERTION_NS,
                        "Assertion",
                    ) {
                        return Err(CryptoError::DecryptionFailed);
                    }
                    root_seen = true;
                    depth = 1;
                } else if root_closed {
                    return Err(CryptoError::DecryptionFailed);
                } else {
                    if depth == 1
                        && element_is(&ns, start.local_name().as_ref(), XML_DSIG_NS, "Signature")
                    {
                        has_signature = true;
                    }
                    depth += 1;
                }
            }
            Event::Empty(empty) => {
                if !root_seen {
                    if !element_is(
                        &ns,
                        empty.local_name().as_ref(),
                        SAML_ASSERTION_NS,
                        "Assertion",
                    ) {
                        return Err(CryptoError::DecryptionFailed);
                    }
                    root_seen = true;
                    root_closed = true;
                } else if root_closed {
                    return Err(CryptoError::DecryptionFailed);
                } else if depth == 1
                    && element_is(&ns, empty.local_name().as_ref(), XML_DSIG_NS, "Signature")
                {
                    has_signature = true;
                }
            }
            Event::End(_) => {
                if depth == 0 {
                    return Err(CryptoError::DecryptionFailed);
                }
                depth -= 1;
                if depth == 0 {
                    root_closed = true;
                }
            }
            Event::Text(text) => {
                if depth == 0 {
                    if !is_xml_whitespace(text.as_ref()) {
                        return Err(CryptoError::DecryptionFailed);
                    }
                    seen_before_root = true;
                }
            }
            Event::Comment(_) => {
                if !root_seen {
                    seen_before_root = true;
                } else if root_closed {
                    return Err(CryptoError::DecryptionFailed);
                }
            }
            Event::PI(_) | Event::CData(_) | Event::GeneralRef(_) => {
                if depth == 0 {
                    return Err(CryptoError::DecryptionFailed);
                }
            }
            Event::Eof => {
                return if root_seen && root_closed && depth == 0 {
                    Ok(has_signature)
                } else {
                    Err(CryptoError::DecryptionFailed)
                };
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct EncryptedAssertion {
    #[serde(rename = "EncryptedData")]
    pub data: Option<EncryptedData>,
    #[serde(rename = "EncryptedKey", default)]
    pub encrypted_key: Vec<EncryptedKey>,
}

impl EncryptedAssertion {
    pub fn encrypted_key_info(&self) -> Option<(&CipherValue, &String)> {
        self.data
            .as_ref()
            .and_then(|ed| ed.key_info())
            .or_else(|| self.encrypted_key.iter().find_map(encrypted_key_pair))
    }

    pub fn encrypted_value_info(&self) -> Option<(&CipherValue, &String)> {
        self.data.as_ref().and_then(|ed| ed.value_info())
    }

    /// Returns the content encryption algorithm URI from `<xenc:EncryptedData>`.
    pub fn value_encryption_method(&self) -> Option<&str> {
        self.data
            .as_ref()
            .and_then(|ed| ed.encryption_method.as_ref())
            .and_then(|em| em.algorithm.as_deref())
    }

    pub fn decrypt_to_xml(
        &self,
        decryption_key: &PKey<Private>,
        allow_rsa_1_5: bool,
    ) -> Result<String, CryptoError> {
        if !Crypto::is_enabled() {
            return Err(CryptoError::CryptoDisabled);
        }

        let ed = self.data.as_ref().ok_or(CryptoError::DecryptionFailed)?;
        if let Some(ty) = &ed.ty {
            if ty != XMLENC_ELEMENT_TYPE {
                return Err(CryptoError::DecryptionFailed);
            }
        }

        let (evalue, value_method) = ed.value_info().ok_or(CryptoError::DecryptionFailed)?;
        // Validate the content encryption method before attempting RSA key unwrap so
        // an unsupported algorithm URI cannot be used as a padding/unwrap oracle.
        if !is_supported_content_encryption_method(value_method) {
            return Err(CryptoError::EncryptedAssertionValueMethodUnsupported {
                method: value_method.to_string(),
            });
        }

        let nested = ed
            .key_info
            .as_ref()
            .and_then(|ki| ki.encrypted_key.as_ref());
        if usize::from(nested.is_some()) + self.encrypted_key.len() > MAX_ENCRYPTED_KEYS {
            return Err(CryptoError::DecryptionFailed);
        }
        let mut decrypted_key: Option<ZeroizingBytes> = None;
        let mut unsupported_key_method: Option<String> = None;
        let mut saw_supported_key = false;

        for candidate in nested.into_iter().chain(self.encrypted_key.iter()) {
            let Some((cipher_value, em)) = candidate
                .cipher_data
                .as_ref()
                .and_then(|cd| cd.cipher_value.as_ref())
                .zip(candidate.encryption_method.as_ref())
            else {
                continue;
            };
            let Some(method) = em.algorithm.as_deref() else {
                continue;
            };

            let params = KeyTransportParams {
                method,
                digest_method: em.digest_method.as_ref().map(|dm| dm.algorithm.uri()),
                // XML-Enc §5.5.2: an empty <xenc:OAEPparams> is equivalent to omitting it.
                oaep_params: non_empty_trimmed(em.oaep_params.as_deref()),
                mgf: em.mgf.as_ref().map(|m| m.algorithm.as_str()),
                allow_rsa_1_5,
            };

            match Crypto::decrypt_assertion_key_info(cipher_value, &params, decryption_key) {
                Ok(key) => {
                    decrypted_key = Some(key);
                    break;
                }
                Err(CryptoError::CryptoDisabled) => return Err(CryptoError::CryptoDisabled),
                Err(CryptoError::EncryptedAssertionKeyMethodUnsupported { method }) => {
                    unsupported_key_method.get_or_insert(method);
                }
                Err(_) => {
                    saw_supported_key = true;
                }
            }
        }

        let decrypted_key = match decrypted_key {
            Some(key) => key,
            None if !saw_supported_key => {
                if let Some(method) = unsupported_key_method {
                    return Err(CryptoError::EncryptedAssertionKeyMethodUnsupported { method });
                }
                return Err(CryptoError::DecryptionFailed);
            }
            None => return Err(CryptoError::DecryptionFailed),
        };
        let mut plaintext =
            Crypto::decrypt_assertion_value_info(evalue, value_method, &decrypted_key.0).map_err(
                |err| match err {
                    CryptoError::CryptoDisabled => CryptoError::CryptoDisabled,
                    CryptoError::EncryptedAssertionValueMethodUnsupported { method } => {
                        CryptoError::EncryptedAssertionValueMethodUnsupported { method }
                    }
                    _ => CryptoError::DecryptionFailed,
                },
            )?;

        String::from_utf8(std::mem::take(&mut plaintext.0)).map_err(|err| {
            let _zeroize = ZeroizingBytes(err.into_bytes());
            CryptoError::DecryptionFailed
        })
    }

    /// Decrypts this encrypted assertion using `decryption_key` and parses the
    /// resulting `<saml2:Assertion>` element.
    ///
    /// This method rejects `rsa-1_5` key transport and does **not** verify XML
    /// digital signatures. Callers must verify signatures on the decrypted XML
    /// (obtained via [`Self::decrypt_to_xml`]) or on the enclosing `Response`
    /// before trusting the returned [`Assertion`].
    pub fn decrypt(&self, decryption_key: &PKey<Private>) -> Result<Assertion, CryptoError> {
        let xml = ZeroizingString(self.decrypt_to_xml(decryption_key, false)?);
        inspect_single_assertion_root(&xml.0)?;
        deserialize_xml(&xml.0).map_err(|_| CryptoError::DecryptionFailed)
    }
}

impl ToXml for EncryptedAssertion {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NAME);
        root.push_attribute(SCHEMA);

        writer.write_event(Event::Start(root))?;

        if let Some(encrypted_data) = &self.data {
            encrypted_data.write_xml(writer)?;
        }

        for encrypted_key in &self.encrypted_key {
            encrypted_key.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}

const ED_NAME: &str = "xenc:EncryptedData";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct EncryptedData {
    #[serde(rename = "@Id")]
    pub id: Option<String>,
    #[serde(rename = "@Type")]
    pub ty: Option<String>,
    #[serde(rename = "EncryptionMethod")]
    pub encryption_method: Option<EncryptionMethod>,
    #[serde(rename = "KeyInfo")]
    pub key_info: Option<EncryptedKeyInfo>,
    #[serde(rename = "CipherData")]
    pub cipher_data: Option<CipherData>,
}

impl EncryptedData {
    pub fn key_info(&self) -> Option<(&CipherValue, &String)> {
        self.key_info
            .as_ref()
            .and_then(|k| k.encrypted_key.as_ref())
            .and_then(encrypted_key_pair)
    }

    pub fn value_info(&self) -> Option<(&CipherValue, &String)> {
        self.cipher_data
            .as_ref()
            .zip(self.encryption_method.as_ref())
            .and_then(|(cd, em)| cd.cipher_value.as_ref().zip(em.algorithm.as_ref()))
    }
}

impl ToXml for EncryptedData {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(ED_NAME);
        root.push_attribute(XMLENC_SCHEMA);
        if let Some(id) = &self.id {
            root.push_attribute(("Id", id.as_str()));
        }
        if let Some(ty) = &self.ty {
            root.push_attribute(("Type", ty.as_str()));
        }

        writer.write_event(Event::Start(root))?;

        if let Some(encryption_method) = &self.encryption_method {
            encryption_method.write_xml(writer)?;
        }
        if let Some(key_info) = &self.key_info {
            key_info.write_xml(writer)?;
        }
        if let Some(cipher_data) = &self.cipher_data {
            cipher_data.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(ED_NAME)))?;
        Ok(())
    }
}

const MGF_NAME: &str = "xenc11:MGF";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Mgf {
    #[serde(rename = "@Algorithm")]
    pub algorithm: String,
}

impl ToXml for Mgf {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(MGF_NAME);
        root.push_attribute(XMLENC11_SCHEMA);
        root.push_attribute(("Algorithm", self.algorithm.as_str()));
        writer.write_event(Event::Empty(root))?;
        Ok(())
    }
}

const EM_NAME: &str = "xenc:EncryptionMethod";
const OAEP_PARAMS_NAME: &str = "xenc:OAEPparams";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct EncryptionMethod {
    #[serde(rename = "@Algorithm")]
    pub algorithm: Option<String>,
    #[serde(rename = "DigestMethod")]
    pub digest_method: Option<DigestMethod>,
    #[serde(rename = "OAEPparams")]
    pub oaep_params: Option<String>,
    #[serde(rename = "MGF")]
    pub mgf: Option<Mgf>,
}

impl ToXml for EncryptionMethod {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(EM_NAME);
        root.push_attribute(XMLENC_SCHEMA);
        if self.digest_method.is_some() {
            root.push_attribute(("xmlns:ds", XML_DSIG_NS));
        }
        if let Some(algorithm) = &self.algorithm {
            root.push_attribute(("Algorithm", algorithm.as_str()));
        }

        writer.write_event(Event::Start(root))?;

        // XML-Enc XSD EncryptionMethodType order: KeySize?, xenc:OAEPparams?, ##other*.
        if let Some(oaep_params) = &self.oaep_params {
            write_text_element(writer, OAEP_PARAMS_NAME, oaep_params)?;
        }
        if let Some(digest_method) = &self.digest_method {
            digest_method.write_xml(writer)?;
        }
        if let Some(mgf) = &self.mgf {
            mgf.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(EM_NAME)))?;
        Ok(())
    }
}

const CD_NAME: &str = "xenc:CipherData";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct CipherData {
    #[serde(rename = "CipherValue")]
    pub cipher_value: Option<CipherValue>,
}

impl ToXml for CipherData {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(CD_NAME);
        root.push_attribute(XMLENC_SCHEMA);

        writer.write_event(Event::Start(root))?;

        if let Some(cipher_value) = &self.cipher_value {
            cipher_value.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(CD_NAME)))?;
        Ok(())
    }
}

const CV_NAME: &str = "xenc:CipherValue";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct CipherValue {
    #[serde(rename = "$value", default)]
    pub value: String,
}

impl ToXml for CipherValue {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        write_text_element(writer, CV_NAME, &self.value)
    }
}

const EK_NAME: &str = "xenc:EncryptedKey";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct EncryptedKey {
    #[serde(rename = "@Id")]
    pub id: Option<String>,
    #[serde(rename = "@Recipient")]
    pub recipient: Option<String>,
    #[serde(rename = "EncryptionMethod")]
    pub encryption_method: Option<EncryptionMethod>,
    #[serde(rename = "KeyInfo")]
    pub key_info: Option<KeyInfo>,
    #[serde(rename = "CipherData")]
    pub cipher_data: Option<CipherData>,
}

impl ToXml for EncryptedKey {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(EK_NAME);
        root.push_attribute(XMLENC_SCHEMA);
        if let Some(id) = &self.id {
            root.push_attribute(("Id", id.as_str()));
        }
        if let Some(recipient) = &self.recipient {
            root.push_attribute(("Recipient", recipient.as_str()));
        }

        writer.write_event(Event::Start(root))?;

        if let Some(encryption_method) = &self.encryption_method {
            encryption_method.write_xml(writer)?;
        }

        if let Some(key_info) = &self.key_info {
            key_info.write_xml(writer)?;
        }

        if let Some(cipher_data) = &self.cipher_data {
            cipher_data.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(EK_NAME)))?;
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::schema::Response;

    #[test]
    fn test_encrypted_assertion_key_info() {
        let response_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/response_encrypted.xml",
        ));
        let response: Response = response_xml
            .parse()
            .expect("failed to parse response_encrypted.xml");

        let encrypted_assertion = response
            .encrypted_assertion
            .expect("EncryptedAssertion missing");
        let key_info = encrypted_assertion.encrypted_key_info();
        assert!(key_info.is_some(), "KeyInfo missing on EncryptedAssertion");
    }

    #[test]
    fn test_sibling_encrypted_keys_and_oaep_mgf_round_trip() {
        let xml = r##"
<saml2:EncryptedAssertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
                          xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"
                          xmlns:xenc11="http://www.w3.org/2009/xmlenc11#"
                          xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <xenc:EncryptedData Type="http://www.w3.org/2001/04/xmlenc#Element">
    <xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/>
    <ds:KeyInfo>
      <ds:RetrievalMethod URI="#k1"/>
    </ds:KeyInfo>
    <xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData>
  </xenc:EncryptedData>
  <xenc:EncryptedKey Id="k1">
    <xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#rsa-oaep">
      <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
      <xenc:OAEPparams>cGFyYW1z</xenc:OAEPparams>
      <xenc11:MGF Algorithm="http://www.w3.org/2009/xmlenc11#mgf1sha256"/>
    </xenc:EncryptionMethod>
    <xenc:CipherData><xenc:CipherValue>BBBB</xenc:CipherValue></xenc:CipherData>
  </xenc:EncryptedKey>
  <xenc:EncryptedKey Id="k2">
    <xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/>
    <xenc:CipherData><xenc:CipherValue>CCCC</xenc:CipherValue></xenc:CipherData>
  </xenc:EncryptedKey>
</saml2:EncryptedAssertion>
"##;
        let parsed: EncryptedAssertion =
            quick_xml::de::from_str(xml).expect("failed to parse EncryptedAssertion");
        assert_eq!(parsed.encrypted_key.len(), 2);
        assert_eq!(
            parsed.data.as_ref().unwrap().key_info.as_ref().unwrap().ds,
            None
        );
        let em = parsed.encrypted_key[0].encryption_method.as_ref().unwrap();
        assert_eq!(em.oaep_params.as_deref(), Some("cGFyYW1z"));
        assert_eq!(
            em.mgf.as_ref().map(|m| m.algorithm.as_str()),
            Some("http://www.w3.org/2009/xmlenc11#mgf1sha256")
        );

        let serialized = parsed
            .to_xml()
            .expect("failed to serialize EncryptedAssertion");
        let oaep_pos = serialized
            .find("xenc:OAEPparams")
            .expect("missing xenc:OAEPparams");
        let digest_pos = serialized
            .find("ds:DigestMethod")
            .expect("missing ds:DigestMethod");
        assert!(
            oaep_pos < digest_pos,
            "xenc:OAEPparams must precede ds:DigestMethod per XML-Enc XSD"
        );
        crate::traits::assert_strict_namespaces(&serialized);
        let reparsed: EncryptedAssertion =
            quick_xml::de::from_str(&serialized).expect("failed to re-parse EncryptedAssertion");
        assert_eq!(reparsed.encrypted_key, parsed.encrypted_key);
        assert_eq!(
            reparsed
                .data
                .as_ref()
                .unwrap()
                .key_info
                .as_ref()
                .unwrap()
                .ds
                .as_deref(),
            Some(XML_DSIG_NS)
        );
    }

    #[test]
    fn test_encrypted_data_ignores_literal_key_info_element() {
        let xml = r##"<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"><key_info/></xenc:EncryptedData>"##;
        let parsed: EncryptedData =
            quick_xml::de::from_str(xml).expect("failed to parse EncryptedData");
        assert!(parsed.key_info.is_none());
    }

    #[test]
    fn test_empty_cipher_value_deserializes() {
        let cv: CipherValue = deserialize_xml(
            r#"<xenc:CipherValue xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/>"#,
        )
        .expect("failed to parse empty CipherValue");
        assert_eq!(cv.value, "");
    }

    #[test]
    fn test_inspect_single_assertion_root() {
        let valid = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Issuer>x</saml:Issuer></saml:Assertion>"#;
        assert!(!inspect_single_assertion_root(valid).unwrap());

        let valid_with_decl =
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- ok -->\n{valid}   \n");
        assert!(!inspect_single_assertion_root(&valid_with_decl).unwrap());

        let with_direct_sig = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Signature><ds:SignedInfo/></ds:Signature></saml:Assertion>"#;
        assert!(inspect_single_assertion_root(with_direct_sig).unwrap());

        let with_empty_direct_sig = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Signature/></saml:Assertion>"#;
        assert!(inspect_single_assertion_root(with_empty_direct_sig).unwrap());

        let with_nested_sig = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><saml:Advice><ds:Signature/></saml:Advice></saml:Assertion>"#;
        assert!(!inspect_single_assertion_root(with_nested_sig).unwrap());

        let with_wrong_ns_sig = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Signature/></saml:Assertion>"#;
        assert!(!inspect_single_assertion_root(with_wrong_ns_sig).unwrap());

        let invalid_cases = [
            "",
            "><",
            "<Assertion/>",
            r#"<saml:Assertion xmlns:saml="urn:evil"/>"#,
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>"#,
            &format!("{valid}trailing"),
            &format!("{valid}{valid}"),
            &format!("{valid}<!-- trailing -->"),
            &format!("<!DOCTYPE a>{valid}"),
            &format!("<?xml version=\"1.0\"?><?xml version=\"1.0\"?>{valid}"),
            &format!("<!-- before --><?xml version=\"1.0\"?>{valid}"),
            &format!(" <?xml version=\"1.0\"?>{valid}"),
            &format!("<?pi?>{valid}"),
            &format!("{valid}<?pi?>"),
            &format!("<![CDATA[ ]]>{valid}"),
            &format!("{valid}<![CDATA[ ]]>"),
            &format!("&#x20;{valid}"),
            &format!("{valid}&#x20;"),
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">"#,
        ];
        for case in invalid_cases {
            assert!(
                inspect_single_assertion_root(case).is_err(),
                "expected rejection for: {case}"
            );
        }
    }

    #[cfg(not(feature = "xmlsec"))]
    #[test]
    fn test_decrypt_propagates_crypto_disabled() {
        let pkey_pem = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/sp_private.pem"
        ));
        let key = PKey::private_key_from_pem(pkey_pem).unwrap();
        let response_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/response_encrypted.xml",
        ));
        let response: Response = response_xml.parse().unwrap();
        let ea = response.encrypted_assertion.unwrap();
        assert!(matches!(ea.decrypt(&key), Err(CryptoError::CryptoDisabled)));

        let empty_ea = EncryptedAssertion {
            data: None,
            encrypted_key: Vec::new(),
        };
        assert!(matches!(
            empty_ea.decrypt_to_xml(&key, false),
            Err(CryptoError::CryptoDisabled)
        ));
    }

    #[cfg(feature = "xmlsec")]
    mod xmlsec_tests {
        use super::*;
        use base64::{engine::general_purpose, Engine as _};
        use openssl::rsa::Padding;
        use openssl::symm::{encrypt, Cipher};

        fn load_sp_key() -> PKey<Private> {
            let pkey_pem = include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/test_vectors/sp_private.pem"
            ));
            PKey::private_key_from_pem(pkey_pem).unwrap()
        }

        fn build_encrypted_assertion(
            key: &PKey<Private>,
            key_method: &str,
            padding: Padding,
            plaintext: &[u8],
        ) -> EncryptedAssertion {
            let rsa = key.rsa().unwrap();
            let aes_key = [0x42u8; 16];
            let mut wrapped = vec![0u8; rsa.size() as usize];
            let wrapped_len = rsa.public_encrypt(&aes_key, &mut wrapped, padding).unwrap();
            wrapped.truncate(wrapped_len);

            let iv = [0x11u8; 16];
            let ciphertext =
                encrypt(Cipher::aes_128_cbc(), &aes_key, Some(&iv), plaintext).unwrap();
            let mut combined = Vec::with_capacity(iv.len() + ciphertext.len());
            combined.extend_from_slice(&iv);
            combined.extend_from_slice(&ciphertext);

            EncryptedAssertion {
                data: Some(EncryptedData {
                    id: None,
                    ty: Some(XMLENC_ELEMENT_TYPE.to_string()),
                    encryption_method: Some(EncryptionMethod {
                        algorithm: Some("http://www.w3.org/2001/04/xmlenc#aes128-cbc".to_string()),
                        digest_method: None,
                        oaep_params: None,
                        mgf: None,
                    }),
                    key_info: Some(EncryptedKeyInfo {
                        id: None,
                        ds: None,
                        encrypted_key: Some(EncryptedKey {
                            id: None,
                            recipient: None,
                            encryption_method: Some(EncryptionMethod {
                                algorithm: Some(key_method.to_string()),
                                digest_method: None,
                                oaep_params: None,
                                mgf: None,
                            }),
                            key_info: None,
                            cipher_data: Some(CipherData {
                                cipher_value: Some(CipherValue {
                                    value: general_purpose::STANDARD.encode(&wrapped),
                                }),
                            }),
                        }),
                        retrieval_method: None,
                    }),
                    cipher_data: Some(CipherData {
                        cipher_value: Some(CipherValue {
                            value: general_purpose::STANDARD.encode(&combined),
                        }),
                    }),
                }),
                encrypted_key: Vec::new(),
            }
        }

        #[test]
        fn test_decrypt_rejects_malformed_utf8_and_reversed_brackets() {
            let key = load_sp_key();

            let bad_utf8 = build_encrypted_assertion(
                &key,
                "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
                Padding::PKCS1_OAEP,
                b"<saml:Assertion>\xff\xfe",
            );
            assert!(matches!(
                bad_utf8.decrypt(&key),
                Err(CryptoError::DecryptionFailed)
            ));

            let reversed = build_encrypted_assertion(
                &key,
                "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
                Padding::PKCS1_OAEP,
                b"><",
            );
            assert!(matches!(
                reversed.decrypt(&key),
                Err(CryptoError::DecryptionFailed)
            ));
        }

        #[test]
        fn test_decrypt_rejects_rsa_1_5_by_default() {
            let key = load_sp_key();
            let payload = br#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml:Issuer>idp</saml:Issuer></saml:Assertion>"#;
            let ea = build_encrypted_assertion(
                &key,
                "http://www.w3.org/2001/04/xmlenc#rsa-1_5",
                Padding::PKCS1,
                payload,
            );
            assert!(matches!(
                ea.decrypt(&key),
                Err(CryptoError::EncryptedAssertionKeyMethodUnsupported { .. })
            ));
            let xml = ea
                .decrypt_to_xml(&key, true)
                .expect("expected rsa-1_5 to succeed when explicitly opted in");
            assert_eq!(xml.as_bytes(), payload);
        }

        #[test]
        fn test_decrypt_rejects_non_element_type() {
            let key = load_sp_key();
            let ea = EncryptedAssertion {
                data: Some(EncryptedData {
                    id: None,
                    ty: Some("http://www.w3.org/2001/04/xmlenc#Content".to_string()),
                    encryption_method: None,
                    key_info: None,
                    cipher_data: None,
                }),
                encrypted_key: Vec::new(),
            };
            assert!(matches!(
                ea.decrypt(&key),
                Err(CryptoError::DecryptionFailed)
            ));
        }

        #[test]
        fn test_decrypt_checks_value_method_before_rsa_unwrap() {
            let key = load_sp_key();
            let ea = EncryptedAssertion {
                data: Some(EncryptedData {
                    id: None,
                    ty: Some(XMLENC_ELEMENT_TYPE.to_string()),
                    encryption_method: Some(EncryptionMethod {
                        algorithm: Some("urn:probe".to_string()),
                        digest_method: None,
                        oaep_params: None,
                        mgf: None,
                    }),
                    key_info: Some(EncryptedKeyInfo {
                        id: None,
                        ds: None,
                        encrypted_key: Some(EncryptedKey {
                            id: None,
                            recipient: None,
                            encryption_method: Some(EncryptionMethod {
                                algorithm: Some(
                                    "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p".to_string(),
                                ),
                                digest_method: None,
                                oaep_params: None,
                                mgf: None,
                            }),
                            key_info: None,
                            cipher_data: Some(CipherData {
                                cipher_value: Some(CipherValue {
                                    value: "AAAA".to_string(),
                                }),
                            }),
                        }),
                        retrieval_method: None,
                    }),
                    cipher_data: Some(CipherData {
                        cipher_value: Some(CipherValue {
                            value: "AAAA".to_string(),
                        }),
                    }),
                }),
                encrypted_key: Vec::new(),
            };
            assert_eq!(ea.value_encryption_method(), Some("urn:probe"));
            assert!(matches!(
                ea.decrypt_to_xml(&key, false),
                Err(CryptoError::EncryptedAssertionValueMethodUnsupported { ref method })
                    if method == "urn:probe"
            ));
        }

        #[test]
        fn test_decrypt_rejects_too_many_encrypted_keys() {
            let key = load_sp_key();
            let payload = br#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml:Issuer>idp</saml:Issuer></saml:Assertion>"#;
            let mut ea = build_encrypted_assertion(
                &key,
                "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
                Padding::PKCS1_OAEP,
                payload,
            );
            let valid_key = ea
                .data
                .as_mut()
                .unwrap()
                .key_info
                .as_mut()
                .unwrap()
                .encrypted_key
                .take()
                .unwrap();
            let mut bogus_key = valid_key.clone();
            bogus_key
                .cipher_data
                .as_mut()
                .unwrap()
                .cipher_value
                .as_mut()
                .unwrap()
                .value = "AAAA".to_string();

            // 1 nested bogus + 6 sibling bogus + 1 valid = 8 (allowed).
            ea.data
                .as_mut()
                .unwrap()
                .key_info
                .as_mut()
                .unwrap()
                .encrypted_key = Some(bogus_key.clone());
            ea.encrypted_key = vec![bogus_key.clone(); MAX_ENCRYPTED_KEYS - 2];
            ea.encrypted_key.push(valid_key);
            assert_eq!(ea.decrypt_to_xml(&key, false).unwrap().as_bytes(), payload);

            // Adding one more exceeds MAX_ENCRYPTED_KEYS = 8 (rejected).
            ea.encrypted_key.insert(0, bogus_key);
            assert!(matches!(
                ea.decrypt_to_xml(&key, false),
                Err(CryptoError::DecryptionFailed)
            ));
        }

        #[test]
        fn test_decrypt_treats_empty_oaep_params_as_none() {
            let key = load_sp_key();
            let payload = br#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml:Issuer>idp</saml:Issuer></saml:Assertion>"#;
            let mut ea = build_encrypted_assertion(
                &key,
                "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
                Padding::PKCS1_OAEP,
                payload,
            );
            for blank in ["", "  \t\n "] {
                ea.data
                    .as_mut()
                    .unwrap()
                    .key_info
                    .as_mut()
                    .unwrap()
                    .encrypted_key
                    .as_mut()
                    .unwrap()
                    .encryption_method
                    .as_mut()
                    .unwrap()
                    .oaep_params = Some(blank.to_string());
                assert_eq!(ea.decrypt_to_xml(&key, false).unwrap().as_bytes(), payload);
            }

            let xml = ea.to_xml().unwrap().replace(
                "<xenc:OAEPparams>  \t\n </xenc:OAEPparams>",
                "<xenc:OAEPparams/>",
            );
            let reparsed: EncryptedAssertion = deserialize_xml(&xml).unwrap();
            assert_eq!(
                reparsed.decrypt_to_xml(&key, false).unwrap().as_bytes(),
                payload
            );
        }
    }
}
