use crate::crypto::{mime_encode_x509_cert, CertificateDer, XML_DSIG_NS};
use crate::key_info::{KeyInfo, X509Data};
use crate::traits::{write_text_element, ToXml, XmlWriteError};
use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use quick_xml::Writer;
use serde::Deserialize;
use std::convert::Infallible;
use std::io::Write;
use std::str::FromStr;

const NAME: &str = "ds:Signature";
const SCHEMA: (&str, &str) = ("xmlns:ds", XML_DSIG_NS);

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Signature {
    #[serde(rename = "@Id")]
    pub id: Option<String>,
    #[serde(rename = "SignedInfo")]
    pub signed_info: SignedInfo,
    #[serde(rename = "SignatureValue")]
    pub signature_value: SignatureValue,
    #[serde(rename = "KeyInfo")]
    pub key_info: Option<Vec<KeyInfo>>,
}

impl Signature {
    pub fn template(ref_id: &str, x509_cert_der: &CertificateDer) -> Self {
        Self::template_with_algorithms(
            ref_id,
            x509_cert_der,
            SignatureAlgorithm::RsaSha256,
            DigestAlgorithm::Sha256,
        )
    }

    pub fn template_with_algorithms(
        ref_id: &str,
        x509_cert_der: &CertificateDer,
        signature_algorithm: SignatureAlgorithm,
        digest_algorithm: DigestAlgorithm,
    ) -> Self {
        Signature {
            id: None,
            signed_info: SignedInfo {
                id: None,
                canonicalization_method: CanonicalizationMethod {
                    algorithm: "http://www.w3.org/2001/10/xml-exc-c14n#".to_string(),
                },
                signature_method: SignatureMethod {
                    algorithm: signature_algorithm,
                    hmac_output_length: None,
                },
                reference: vec![Reference {
                    transforms: Some(Transforms {
                        transforms: vec![
                            Transform {
                                algorithm: "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
                                    .to_string(),
                                xpath: None,
                            },
                            Transform {
                                algorithm: "http://www.w3.org/2001/10/xml-exc-c14n#".to_string(),
                                xpath: None,
                            },
                        ],
                    }),
                    digest_method: DigestMethod {
                        algorithm: digest_algorithm,
                    },
                    digest_value: Some(DigestValue {
                        base64_content: Some(String::new()),
                    }),
                    uri: Some(format!("#{ref_id}")),
                    reference_type: None,
                    id: None,
                }],
            },
            signature_value: SignatureValue {
                id: None,
                base64_content: Some(String::new()),
            },
            key_info: Some(vec![KeyInfo {
                id: None,
                x509_data: Some(X509Data {
                    certificates: vec![mime_encode_x509_cert(x509_cert_der)],
                }),
            }]),
        }
    }

    pub fn add_key_info(&mut self, public_cert_der: &CertificateDer) -> &mut Self {
        let encoded = mime_encode_x509_cert(public_cert_der);
        let key_infos = self.key_info.get_or_insert_with(Vec::new);
        if let Some(first) = key_infos.first_mut() {
            first
                .x509_data
                .get_or_insert_with(|| X509Data {
                    certificates: Vec::new(),
                })
                .certificates
                .push(encoded);
        } else {
            key_infos.push(KeyInfo {
                id: None,
                x509_data: Some(X509Data {
                    certificates: vec![encoded],
                }),
            });
        }
        self
    }
}

impl ToXml for Signature {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NAME);
        root.push_attribute(SCHEMA);
        if let Some(id) = &self.id {
            root.push_attribute(("Id", id.as_str()));
        }
        writer.write_event(Event::Start(root))?;
        self.signed_info.write_xml(writer)?;
        self.signature_value.write_xml(writer)?;
        if let Some(key_infos) = &self.key_info {
            for key_info in key_infos {
                key_info.write_xml(writer)?;
            }
        }
        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}

const SIGNATURE_VALUE_NAME: &str = "ds:SignatureValue";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct SignatureValue {
    #[serde(rename = "@Id")]
    pub id: Option<String>,
    #[serde(rename = "$value")]
    pub base64_content: Option<String>,
}

impl ToXml for SignatureValue {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(SIGNATURE_VALUE_NAME);
        if let Some(id) = &self.id {
            root.push_attribute(("Id", id.as_str()));
        }
        writer.write_event(Event::Start(root))?;
        if let Some(base64_content) = &self.base64_content {
            writer.write_event(Event::Text(BytesText::new(base64_content)))?;
        }
        writer.write_event(Event::End(BytesEnd::new(SIGNATURE_VALUE_NAME)))?;
        Ok(())
    }
}

const SIGNED_INFO_NAME: &str = "ds:SignedInfo";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct SignedInfo {
    #[serde(rename = "@Id")]
    pub id: Option<String>,
    #[serde(rename = "CanonicalizationMethod")]
    pub canonicalization_method: CanonicalizationMethod,
    #[serde(rename = "SignatureMethod")]
    pub signature_method: SignatureMethod,
    #[serde(rename = "Reference")]
    pub reference: Vec<Reference>,
}

impl ToXml for SignedInfo {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(SIGNED_INFO_NAME);
        if let Some(id) = &self.id {
            root.push_attribute(("Id", id.as_str()));
        }
        writer.write_event(Event::Start(root))?;
        self.canonicalization_method.write_xml(writer)?;
        self.signature_method.write_xml(writer)?;
        for reference in &self.reference {
            reference.write_xml(writer)?;
        }
        writer.write_event(Event::End(BytesEnd::new(SIGNED_INFO_NAME)))?;
        Ok(())
    }
}

const CANONICALIZATION_METHOD: &str = "ds:CanonicalizationMethod";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct CanonicalizationMethod {
    #[serde(rename = "@Algorithm")]
    pub algorithm: String,
}

impl ToXml for CanonicalizationMethod {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(CANONICALIZATION_METHOD);
        root.push_attribute(("Algorithm", self.algorithm.as_str()));
        writer.write_event(Event::Empty(root))?;
        Ok(())
    }
}

const SIGNATURE_METHOD_NAME: &str = "ds:SignatureMethod";
const HMAC_OUTPUT_LENGTH_NAME: &str = "ds:HMACOutputLength";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct SignatureMethod {
    #[serde(rename = "@Algorithm")]
    pub algorithm: SignatureAlgorithm,
    #[serde(rename = "HMACOutputLength")]
    pub hmac_output_length: Option<usize>,
}

impl ToXml for SignatureMethod {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(SIGNATURE_METHOD_NAME);
        root.push_attribute(("Algorithm", self.algorithm.value()));

        if let Some(hmac_output_length) = self.hmac_output_length {
            writer.write_event(Event::Start(root))?;
            write_text_element(
                writer,
                HMAC_OUTPUT_LENGTH_NAME,
                &hmac_output_length.to_string(),
            )?;
            writer.write_event(Event::End(BytesEnd::new(SIGNATURE_METHOD_NAME)))?;
        } else {
            writer.write_event(Event::Empty(root))?;
        }

        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub enum SignatureAlgorithm {
    #[serde(rename = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha224")]
    RsaSha224,
    #[serde(rename = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")]
    RsaSha256,
    #[serde(rename = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384")]
    RsaSha384,
    #[serde(rename = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512")]
    RsaSha512,
    #[serde(rename = "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1")]
    Sha256RsaMGF1,
    #[serde(rename = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha224")]
    EcdsaSha224,
    #[serde(rename = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256")]
    EcdsaSha256,
    #[serde(rename = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384")]
    EcdsaSha384,
    #[serde(rename = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512")]
    EcdsaSha512,
    #[serde(rename = "http://www.w3.org/2009/xmldsig11#dsa-sha256")]
    DsaSha256,
    #[serde(rename = "http://www.w3.org/2000/09/xmldsig#rsa-sha1")]
    RsaSha1,
    #[serde(untagged)]
    Unsupported(String),
}

impl FromStr for SignatureAlgorithm {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            Self::RSA_SHA224 => SignatureAlgorithm::RsaSha224,
            Self::RSA_SHA256 => SignatureAlgorithm::RsaSha256,
            Self::RSA_SHA384 => SignatureAlgorithm::RsaSha384,
            Self::RSA_SHA512 => SignatureAlgorithm::RsaSha512,
            Self::SHA256_RSA_MGF1 => SignatureAlgorithm::Sha256RsaMGF1,
            Self::ECDSA_SHA224 => SignatureAlgorithm::EcdsaSha224,
            Self::SHA256_ECDSA => SignatureAlgorithm::EcdsaSha256,
            Self::ECDSA_SHA384 => SignatureAlgorithm::EcdsaSha384,
            Self::ECDSA_SHA512 => SignatureAlgorithm::EcdsaSha512,
            Self::DSA_SHA256 => SignatureAlgorithm::DsaSha256,
            Self::RSA_SHA1 => SignatureAlgorithm::RsaSha1,
            i => SignatureAlgorithm::Unsupported(i.to_string()),
        })
    }
}

impl SignatureAlgorithm {
    const RSA_SHA224: &'static str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha224";
    const RSA_SHA256: &'static str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    const RSA_SHA384: &'static str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
    const RSA_SHA512: &'static str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
    const SHA256_RSA_MGF1: &'static str = "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1";
    const ECDSA_SHA224: &'static str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha224";
    const SHA256_ECDSA: &'static str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
    const ECDSA_SHA384: &'static str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
    const ECDSA_SHA512: &'static str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512";
    const DSA_SHA256: &'static str = "http://www.w3.org/2009/xmldsig11#dsa-sha256";
    const RSA_SHA1: &'static str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";

    pub fn value(&self) -> &str {
        match self {
            SignatureAlgorithm::RsaSha224 => Self::RSA_SHA224,
            SignatureAlgorithm::RsaSha256 => Self::RSA_SHA256,
            SignatureAlgorithm::RsaSha384 => Self::RSA_SHA384,
            SignatureAlgorithm::RsaSha512 => Self::RSA_SHA512,
            SignatureAlgorithm::Sha256RsaMGF1 => Self::SHA256_RSA_MGF1,
            SignatureAlgorithm::EcdsaSha224 => Self::ECDSA_SHA224,
            SignatureAlgorithm::EcdsaSha256 => Self::SHA256_ECDSA,
            SignatureAlgorithm::EcdsaSha384 => Self::ECDSA_SHA384,
            SignatureAlgorithm::EcdsaSha512 => Self::ECDSA_SHA512,
            SignatureAlgorithm::DsaSha256 => Self::DSA_SHA256,
            SignatureAlgorithm::RsaSha1 => Self::RSA_SHA1,
            SignatureAlgorithm::Unsupported(algo) => algo,
        }
    }
}

const TRANSFORMS_NAME: &str = "ds:Transforms";
const TRANSFORM_NAME: &str = "ds:Transform";
const XPATH_NAME: &str = "ds:XPath";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Transform {
    #[serde(rename = "@Algorithm")]
    pub algorithm: String,
    #[serde(rename = "XPath")]
    pub xpath: Option<String>,
}

impl ToXml for Transform {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(TRANSFORM_NAME);
        root.push_attribute(("Algorithm", self.algorithm.as_str()));

        if let Some(xpath) = &self.xpath {
            writer.write_event(Event::Start(root))?;
            write_text_element(writer, XPATH_NAME, xpath)?;
            writer.write_event(Event::End(BytesEnd::new(TRANSFORM_NAME)))?;
        } else {
            writer.write_event(Event::Empty(root))?;
        }

        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Transforms {
    #[serde(rename = "Transform")]
    pub transforms: Vec<Transform>,
}

impl ToXml for Transforms {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        writer.write_event(Event::Start(BytesStart::new(TRANSFORMS_NAME)))?;
        for transform in &self.transforms {
            transform.write_xml(writer)?;
        }
        writer.write_event(Event::End(BytesEnd::new(TRANSFORMS_NAME)))?;
        Ok(())
    }
}

const DIGEST_METHOD: &str = "ds:DigestMethod";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct DigestMethod {
    #[serde(rename = "@Algorithm")]
    pub algorithm: DigestAlgorithm,
}

impl ToXml for DigestMethod {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(DIGEST_METHOD);
        root.push_attribute(("Algorithm", self.algorithm.value()));
        writer.write_event(Event::Empty(root))?;
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub enum DigestAlgorithm {
    #[serde(rename = "http://www.w3.org/2000/09/xmldsig#sha1")]
    Sha1,
    #[serde(rename = "http://www.w3.org/2001/04/xmldsig-more#sha224")]
    Sha224,
    #[serde(rename = "http://www.w3.org/2001/04/xmlenc#sha256")]
    Sha256,
    #[serde(rename = "http://www.w3.org/2001/04/xmldsig-more#sha384")]
    Sha384,
    #[serde(rename = "http://www.w3.org/2001/04/xmlenc#sha512")]
    Sha512,
    #[serde(untagged)]
    Unsupported(String),
}

impl DigestAlgorithm {
    const SHA1: &'static str = "http://www.w3.org/2000/09/xmldsig#sha1";
    const SHA224: &'static str = "http://www.w3.org/2001/04/xmldsig-more#sha224";
    const SHA256: &'static str = "http://www.w3.org/2001/04/xmlenc#sha256";
    const SHA384: &'static str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
    const SHA512: &'static str = "http://www.w3.org/2001/04/xmlenc#sha512";

    pub fn value(&self) -> &str {
        match self {
            DigestAlgorithm::Sha1 => Self::SHA1,
            DigestAlgorithm::Sha224 => Self::SHA224,
            DigestAlgorithm::Sha256 => Self::SHA256,
            DigestAlgorithm::Sha384 => Self::SHA384,
            DigestAlgorithm::Sha512 => Self::SHA512,
            DigestAlgorithm::Unsupported(algo) => algo,
        }
    }

    pub fn uri(&self) -> &str {
        self.value()
    }
}

const DIGEST_VALUE_NAME: &str = "ds:DigestValue";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct DigestValue {
    #[serde(rename = "$value")]
    pub base64_content: Option<String>,
}

impl ToXml for DigestValue {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        writer.write_event(Event::Start(BytesStart::new(DIGEST_VALUE_NAME)))?;
        if let Some(base64_content) = &self.base64_content {
            writer.write_event(Event::Text(BytesText::new(base64_content)))?;
        }
        writer.write_event(Event::End(BytesEnd::new(DIGEST_VALUE_NAME)))?;
        Ok(())
    }
}

const REFERENCE_NAME: &str = "ds:Reference";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Reference {
    #[serde(rename = "Transforms")]
    pub transforms: Option<Transforms>,
    #[serde(rename = "DigestMethod")]
    pub digest_method: DigestMethod,
    #[serde(rename = "DigestValue")]
    pub digest_value: Option<DigestValue>,

    #[serde(rename = "@URI")]
    pub uri: Option<String>,
    #[serde(rename = "@Type")]
    pub reference_type: Option<String>,
    #[serde(rename = "@Id")]
    pub id: Option<String>,
}

impl ToXml for Reference {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(REFERENCE_NAME);
        if let Some(id) = &self.id {
            root.push_attribute(("Id", id.as_str()));
        }
        if let Some(uri) = &self.uri {
            root.push_attribute(("URI", uri.as_str()));
        }
        if let Some(reference_type) = &self.reference_type {
            root.push_attribute(("Type", reference_type.as_str()));
        }
        writer.write_event(Event::Start(root))?;

        if let Some(transforms) = &self.transforms {
            transforms.write_xml(writer)?;
        }

        self.digest_method.write_xml(writer)?;
        if let Some(digest_value) = &self.digest_value {
            digest_value.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(REFERENCE_NAME)))?;
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    pub fn test_signature_deserialization() -> Result<(), Box<dyn std::error::Error>> {
        let signature = r##"
<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
    <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
  <ds:Reference URI="#pfxe33e94d1-ae1f-a607-5c5d-f0fd9d1bd963"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/>
</ds:Signature>
"##;
        let deserialized: Signature = quick_xml::de::from_str(signature)?;
        let serialized = deserialized.to_xml()?;
        let re_deserialized: Signature = quick_xml::de::from_str(&serialized)?;
        assert_eq!(deserialized, re_deserialized);

        Ok(())
    }

    #[test]
    pub fn test_signedinfo_deserialization() -> Result<(), Box<dyn std::error::Error>> {
        let signed_info = r##"
<ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
  <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
<ds:Reference URI="#pfxe33e94d1-ae1f-a607-5c5d-f0fd9d1bd963"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/><ds:DigestValue/></ds:Reference></ds:SignedInfo>
"##;
        let deserialized: SignedInfo = quick_xml::de::from_str(signed_info)?;
        let serialized = deserialized.to_xml()?;
        let re_deserialized: SignedInfo = quick_xml::de::from_str(&serialized)?;
        assert_eq!(deserialized, re_deserialized);

        Ok(())
    }

    #[test]
    pub fn test_canonicalizationmethod_deserialization() -> Result<(), Box<dyn std::error::Error>> {
        let canonicalization_method =
            r##"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"##;
        let deserialized: CanonicalizationMethod =
            quick_xml::de::from_str(canonicalization_method)?;
        let serialized = deserialized.to_xml()?;
        let re_deserialized: CanonicalizationMethod = quick_xml::de::from_str(&serialized)?;
        assert_eq!(deserialized, re_deserialized);

        Ok(())
    }

    #[test]
    pub fn test_signaturemethod_deserialization() -> Result<(), Box<dyn std::error::Error>> {
        let signature_method = r#"<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>"#;
        let deserialized: SignatureMethod = quick_xml::de::from_str(signature_method)?;
        assert_eq!(deserialized.algorithm, SignatureAlgorithm::RsaSha256);
        let serialized = deserialized.to_xml()?;
        let re_deserialized: SignatureMethod = quick_xml::de::from_str(&serialized)?;
        assert_eq!(deserialized, re_deserialized);

        let algo = r#"<ds:SignatureMethod Algorithm="UNSUPPORTED" />"#;
        let deserialized: SignatureMethod = quick_xml::de::from_str(algo)?;
        assert_eq!(
            deserialized.algorithm,
            SignatureAlgorithm::Unsupported("UNSUPPORTED".to_string())
        );
        let serialized = deserialized.to_xml()?;
        let re_deserialized: SignatureMethod = quick_xml::de::from_str(&serialized)?;
        assert_eq!(deserialized, re_deserialized);

        let hmac = r#"<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"><ds:HMACOutputLength>128</ds:HMACOutputLength></ds:SignatureMethod>"#;
        let deserialized: SignatureMethod = quick_xml::de::from_str(hmac)?;
        assert_eq!(deserialized.hmac_output_length, Some(128));
        let serialized = deserialized.to_xml()?;
        assert_eq!(serialized.matches("</ds:SignatureMethod>").count(), 1);
        let re_deserialized: SignatureMethod = quick_xml::de::from_str(&serialized)?;
        assert_eq!(deserialized, re_deserialized);

        Ok(())
    }

    #[test]
    pub fn test_transform_deserialization() -> Result<(), Box<dyn std::error::Error>> {
        let transforms = r##"<ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>"##;
        let deserialized: Transforms = quick_xml::de::from_str(transforms)?;
        let serialized = deserialized.to_xml()?;
        let re_deserialized: Transforms = quick_xml::de::from_str(&serialized)?;
        assert_eq!(deserialized, re_deserialized);

        let xpath_transform = Transform {
            algorithm: "http://www.w3.org/TR/1999/REC-xpath-19991116".to_string(),
            xpath: Some("count(. | //a[@x < 1 & 'y' > \"z\"])".to_string()),
        };
        let serialized = xpath_transform.to_xml()?;
        assert!(serialized.contains("<ds:XPath>"));
        assert!(serialized.contains("&lt;"));
        let reparsed: Transform = quick_xml::de::from_str(&serialized)?;
        assert_eq!(reparsed, xpath_transform);

        Ok(())
    }

    #[test]
    pub fn test_digestmethod_deserialization() -> Result<(), Box<dyn std::error::Error>> {
        let digest_method =
            r#"<ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1" />"#;
        let deserialized: DigestMethod = quick_xml::de::from_str(digest_method)?;
        assert_eq!(deserialized.algorithm, DigestAlgorithm::Sha1);
        let serialized = deserialized.to_xml()?;
        let re_deserialized: DigestMethod = quick_xml::de::from_str(&serialized)?;
        assert_eq!(deserialized, re_deserialized);

        let digest_method = r#"<ds:DigestMethod Algorithm="UNSUPPORTED" />"#;
        let deserialized: DigestMethod = quick_xml::de::from_str(digest_method)?;
        let serialized = deserialized.to_xml()?;
        let re_deserialized: DigestMethod = quick_xml::de::from_str(&serialized)?;
        assert_eq!(deserialized, re_deserialized);

        Ok(())
    }

    #[test]
    pub fn test_template_defaults_and_add_key_info() {
        let cert1: CertificateDer = b"cert-one".to_vec().into();
        let cert2: CertificateDer = b"cert-two".to_vec().into();

        let mut sig = Signature::template("req-1", &cert1);
        assert_eq!(
            sig.signed_info.signature_method.algorithm,
            SignatureAlgorithm::RsaSha256
        );
        assert_eq!(
            sig.signed_info.reference[0].digest_method.algorithm,
            DigestAlgorithm::Sha256
        );

        sig.add_key_info(&cert2);
        let key_infos = sig.key_info.as_ref().expect("key_info missing");
        assert_eq!(key_infos.len(), 1);
        let certs = &key_infos[0]
            .x509_data
            .as_ref()
            .expect("x509_data missing")
            .certificates;
        assert_eq!(
            certs,
            &vec![mime_encode_x509_cert(&cert1), mime_encode_x509_cert(&cert2)]
        );

        let custom = Signature::template_with_algorithms(
            "req-2",
            &cert1,
            SignatureAlgorithm::EcdsaSha384,
            DigestAlgorithm::Sha384,
        );
        assert_eq!(
            custom.signed_info.signature_method.algorithm,
            SignatureAlgorithm::EcdsaSha384
        );
        assert_eq!(
            custom.signed_info.reference[0].digest_method.algorithm,
            DigestAlgorithm::Sha384
        );
    }

    #[test]
    pub fn test_values_are_xml_escaped() {
        let sv = SignatureValue {
            id: None,
            base64_content: Some("<bad>&".to_string()),
        };
        assert_eq!(
            sv.to_xml().unwrap(),
            "<ds:SignatureValue>&lt;bad&gt;&amp;</ds:SignatureValue>"
        );

        let dv = DigestValue {
            base64_content: Some("<bad>&".to_string()),
        };
        assert_eq!(
            dv.to_xml().unwrap(),
            "<ds:DigestValue>&lt;bad&gt;&amp;</ds:DigestValue>"
        );
    }
}
