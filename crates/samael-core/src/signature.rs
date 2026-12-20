//! XMLDSig `Signature` AST types and template builders.

use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, Event};
use serde::Deserialize;

use crate::algorithms::{AlgorithmUri, C14nAlgorithm, DigestAlgorithm, SignatureAlgorithm};
use crate::cert_encoding::mime_encode_x509_cert;
use crate::impl_xml_struct_deserialize;
use crate::key_info::{KeyInfo, X509Data};
use crate::ns::{TRANSFORM_ENVELOPED, XML_DSIG_NS, XML_EXC_C14N_NS};
use crate::traits::{
    ToXml, XmlWriteError, XmlWriter, push_opt_attr, push_xml_attr, write_all, write_opt,
    write_text_element, write_xml_text,
};

const NAME: &str = "ds:Signature";
const SCHEMA: (&str, &str) = ("xmlns:ds", XML_DSIG_NS);

/// XMLDSig `<ds:Signature>` element representing a digital signature or unsigned template.
#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Signature {
    /// Optional XML `Id` attribute uniquely identifying this `<ds:Signature>` element.
    #[serde(rename = "@Id")]
    pub id: Option<String>,
    /// Child `<ds:SignedInfo>` describing canonicalization, signature algorithm, and references.
    #[serde(rename = "SignedInfo")]
    pub signed_info: SignedInfo,
    /// Child `<ds:SignatureValue>` carrying the base64-encoded signature bytes.
    #[serde(rename = "SignatureValue")]
    pub signature_value: SignatureValue,
    /// Optional child `<ds:KeyInfo>` carrying verification key material or certificates.
    #[serde(rename = "KeyInfo")]
    pub key_info: Option<KeyInfo>,
}

impl Signature {
    /// Builds an unsigned enveloped-signature template referencing `#{reference_id}` and
    /// embedding `cert_der` as 76-column CRLF-wrapped base64 in `<ds:KeyInfo>`.
    #[must_use]
    pub fn template(
        reference_id: &str,
        cert_der: &[u8],
        sig_alg: SignatureAlgorithm,
        digest_alg: DigestAlgorithm,
    ) -> Self {
        Self::template_with_encoded_cert(
            reference_id,
            mime_encode_x509_cert(cert_der),
            sig_alg,
            digest_alg,
        )
    }

    /// Like [`Signature::template`], reusing a pre-encoded base64 certificate string.
    #[must_use]
    pub fn template_with_encoded_cert(
        reference_id: &str,
        encoded_cert: String,
        sig_alg: SignatureAlgorithm,
        digest_alg: DigestAlgorithm,
    ) -> Self {
        let excl_c14n = C14nAlgorithm::Exclusive.uri();
        Signature {
            id: None,
            signed_info: SignedInfo {
                id: None,
                canonicalization_method: CanonicalizationMethod {
                    algorithm: AlgorithmUri::Known(C14nAlgorithm::Exclusive),
                    inclusive_namespaces: None,
                },
                signature_method: SignatureMethod {
                    algorithm: AlgorithmUri::Known(sig_alg),
                    hmac_output_length: None,
                },
                references: vec![Reference {
                    transforms: Some(Transforms {
                        transforms: vec![
                            Transform {
                                algorithm: TRANSFORM_ENVELOPED.to_owned(),
                                xpath: None,
                                inclusive_namespaces: None,
                            },
                            Transform {
                                algorithm: excl_c14n.to_owned(),
                                xpath: None,
                                inclusive_namespaces: None,
                            },
                        ],
                    }),
                    digest_method: DigestMethod {
                        algorithm: AlgorithmUri::Known(digest_alg),
                    },
                    digest_value: Some(DigestValue {
                        base64_content: None,
                    }),
                    uri: Some(format!("#{reference_id}")),
                    reference_type: None,
                    id: None,
                }],
            },
            signature_value: SignatureValue {
                id: None,
                base64_content: None,
            },
            key_info: Some(KeyInfo {
                id: None,
                x509_data: vec![X509Data {
                    certificates: vec![encoded_cert],
                }],
            }),
        }
    }

    /// Appends a DER-encoded X.509 certificate (MIME base64 wrapped) to this signature's
    /// `<ds:KeyInfo>`, creating it if absent.
    pub fn add_key_info(&mut self, cert_der: &[u8]) -> &mut Self {
        self.add_encoded_key_info(mime_encode_x509_cert(cert_der))
    }

    /// Appends a pre-encoded base64 certificate string to this signature's `<ds:KeyInfo>`,
    /// creating it if absent.
    pub fn add_encoded_key_info(&mut self, encoded_cert: String) -> &mut Self {
        let key_info = self.key_info.get_or_insert_with(KeyInfo::default);
        if let Some(first) = key_info.x509_data.first_mut() {
            first.certificates.push(encoded_cert);
        } else {
            key_info.x509_data.push(X509Data {
                certificates: vec![encoded_cert],
            });
        }
        self
    }
}

impl ToXml for Signature {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NAME);
        root.push_attribute(SCHEMA);
        push_opt_attr(&mut root, "Id", self.id.as_deref());
        writer.write_event(Event::Start(root))?;
        self.signed_info.write_xml(writer)?;
        self.signature_value.write_xml(writer)?;
        write_opt(writer, self.key_info.as_ref())?;
        writer.write_event(Event::End(BytesEnd::new(NAME)))
    }

    fn xml_size_hint(&self) -> usize {
        2560
    }
}

const SIGNATURE_VALUE_NAME: &str = "ds:SignatureValue";

/// XMLDSig `<ds:SignatureValue>` element holding the base64-encoded signature value.
#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct SignatureValue {
    /// Optional XML `Id` attribute identifying this `<ds:SignatureValue>` element.
    #[serde(rename = "@Id")]
    pub id: Option<String>,
    /// Base64-encoded signature bytes, or `None` in an unsigned template or an empty element.
    #[serde(rename = "$value")]
    pub base64_content: Option<String>,
}

impl ToXml for SignatureValue {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(SIGNATURE_VALUE_NAME);
        push_opt_attr(&mut root, "Id", self.id.as_deref());
        writer.write_event(Event::Start(root))?;
        if let Some(base64_content) = &self.base64_content {
            write_xml_text(writer, base64_content)?;
        }
        writer.write_event(Event::End(BytesEnd::new(SIGNATURE_VALUE_NAME)))
    }
}

const SIGNED_INFO_NAME: &str = "ds:SignedInfo";

/// XMLDSig `<ds:SignedInfo>` element covered by the cryptographic signature.
#[derive(Clone, Debug, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct SignedInfo {
    /// Optional XML `Id` attribute identifying this `<ds:SignedInfo>` element.
    pub id: Option<String>,
    /// Child `<ds:CanonicalizationMethod>` applied before signing `<ds:SignedInfo>`.
    pub canonicalization_method: CanonicalizationMethod,
    /// Child `<ds:SignatureMethod>` identifying the signature algorithm.
    pub signature_method: SignatureMethod,
    /// One or more child `<ds:Reference>` elements identifying signed resources and digests.
    pub references: Vec<Reference>,
}

impl_xml_struct_deserialize! {
    for SignedInfo ("a SignedInfo attribute or child element", "an XMLDSig SignedInfo element") {
        req {
            "CanonicalizationMethod" => canonicalization_method,
            "SignatureMethod" => signature_method,
        }
        opt {
            "@Id" => id,
        }
        non_empty_vec {
            "Reference" => references,
        }
    }
}

impl ToXml for SignedInfo {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if self.references.is_empty() {
            return Err(XmlWriteError::UnsupportedContent(
                "SignedInfo requires at least one Reference",
            ));
        }
        let mut root = BytesStart::new(SIGNED_INFO_NAME);
        push_opt_attr(&mut root, "Id", self.id.as_deref());
        writer.write_event(Event::Start(root))?;
        self.canonicalization_method.write_xml(writer)?;
        self.signature_method.write_xml(writer)?;
        write_all(writer, &self.references)?;
        writer.write_event(Event::End(BytesEnd::new(SIGNED_INFO_NAME)))
    }

    fn xml_size_hint(&self) -> usize {
        768
    }
}

const INCLUSIVE_NAMESPACES_NAME: &str = "ec:InclusiveNamespaces";

/// Exclusive C14N `ec:InclusiveNamespaces` parameter element.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct InclusiveNamespaces {
    /// Whitespace-separated `PrefixList` attribute of namespace prefixes (or `#default`).
    #[serde(rename = "@PrefixList", default)]
    pub prefix_list: String,
}

impl ToXml for InclusiveNamespaces {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(INCLUSIVE_NAMESPACES_NAME);
        root.push_attribute(("xmlns:ec", XML_EXC_C14N_NS));
        push_xml_attr(&mut root, "PrefixList", self.prefix_list.as_str());
        writer.write_event(Event::Empty(root))
    }
}

const CANONICALIZATION_METHOD: &str = "ds:CanonicalizationMethod";

/// XMLDSig `<ds:CanonicalizationMethod>` element specifying the XML canonicalization algorithm.
#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct CanonicalizationMethod {
    /// Canonicalization algorithm URI from the `Algorithm` attribute (known or preserved verbatim).
    #[serde(rename = "@Algorithm")]
    pub algorithm: AlgorithmUri<C14nAlgorithm>,
    /// Optional child `<ec:InclusiveNamespaces>` parameter for Exclusive C14N.
    #[serde(rename = "InclusiveNamespaces")]
    pub inclusive_namespaces: Option<InclusiveNamespaces>,
}

impl ToXml for CanonicalizationMethod {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(CANONICALIZATION_METHOD);
        push_xml_attr(&mut root, "Algorithm", self.algorithm.uri());
        if let Some(inclusive_namespaces) = &self.inclusive_namespaces {
            writer.write_event(Event::Start(root))?;
            inclusive_namespaces.write_xml(writer)?;
            writer.write_event(Event::End(BytesEnd::new(CANONICALIZATION_METHOD)))
        } else {
            writer.write_event(Event::Empty(root))
        }
    }
}

const SIGNATURE_METHOD_NAME: &str = "ds:SignatureMethod";
const HMAC_OUTPUT_LENGTH_NAME: &str = "ds:HMACOutputLength";

/// XMLDSig `<ds:SignatureMethod>` element identifying the signing algorithm.
#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct SignatureMethod {
    /// Signature algorithm URI from the `Algorithm` attribute (known or preserved verbatim).
    #[serde(rename = "@Algorithm")]
    pub algorithm: AlgorithmUri<SignatureAlgorithm>,
    /// Optional child `<ds:HMACOutputLength>` truncation length in bits for HMAC algorithms.
    #[serde(rename = "HMACOutputLength")]
    pub hmac_output_length: Option<u32>,
}

impl ToXml for SignatureMethod {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(SIGNATURE_METHOD_NAME);
        push_xml_attr(&mut root, "Algorithm", self.algorithm.uri());

        if let Some(hmac_output_length) = self.hmac_output_length {
            writer.write_event(Event::Start(root))?;
            write_text_element(
                writer,
                HMAC_OUTPUT_LENGTH_NAME,
                &hmac_output_length.to_string(),
            )?;
            writer.write_event(Event::End(BytesEnd::new(SIGNATURE_METHOD_NAME)))
        } else {
            writer.write_event(Event::Empty(root))
        }
    }
}

const TRANSFORMS_NAME: &str = "ds:Transforms";
const TRANSFORM_NAME: &str = "ds:Transform";
const XPATH_NAME: &str = "ds:XPath";

/// XMLDSig `<ds:Transform>` element representing a single digest preprocessing step.
#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Transform {
    /// Transform algorithm URI from the `Algorithm` attribute.
    #[serde(rename = "@Algorithm")]
    pub algorithm: String,
    /// Optional child `<ds:XPath>` filter expression.
    #[serde(rename = "XPath")]
    pub xpath: Option<String>,
    /// Optional child `<ec:InclusiveNamespaces>` parameter for Exclusive C14N transforms.
    #[serde(rename = "InclusiveNamespaces")]
    pub inclusive_namespaces: Option<InclusiveNamespaces>,
}

impl ToXml for Transform {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(TRANSFORM_NAME);
        push_xml_attr(&mut root, "Algorithm", self.algorithm.as_str());

        if self.xpath.is_some() || self.inclusive_namespaces.is_some() {
            writer.write_event(Event::Start(root))?;
            if let Some(xpath) = &self.xpath {
                write_text_element(writer, XPATH_NAME, xpath)?;
            }
            write_opt(writer, self.inclusive_namespaces.as_ref())?;
            writer.write_event(Event::End(BytesEnd::new(TRANSFORM_NAME)))
        } else {
            writer.write_event(Event::Empty(root))
        }
    }
}

/// XMLDSig `<ds:Transforms>` container holding an ordered list of transforms.
#[derive(Clone, Debug, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Transforms {
    /// One or more ordered child `<ds:Transform>` elements.
    pub transforms: Vec<Transform>,
}

impl_xml_struct_deserialize! {
    for Transforms ("a Transforms child element", "an XMLDSig Transforms element") {
        non_empty_vec {
            "Transform" => transforms,
        }
    }
}

impl ToXml for Transforms {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if self.transforms.is_empty() {
            return Err(XmlWriteError::UnsupportedContent(
                "Transforms requires at least one Transform",
            ));
        }
        writer.write_event(Event::Start(BytesStart::new(TRANSFORMS_NAME)))?;
        write_all(writer, &self.transforms)?;
        writer.write_event(Event::End(BytesEnd::new(TRANSFORMS_NAME)))
    }
}

const DIGEST_METHOD: &str = "ds:DigestMethod";

/// XMLDSig `<ds:DigestMethod>` element identifying the reference digest algorithm.
#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct DigestMethod {
    /// Digest algorithm URI from the `Algorithm` attribute (known or preserved verbatim).
    #[serde(rename = "@Algorithm")]
    pub algorithm: AlgorithmUri<DigestAlgorithm>,
}

impl ToXml for DigestMethod {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(DIGEST_METHOD);
        push_xml_attr(&mut root, "Algorithm", self.algorithm.uri());
        writer.write_event(Event::Empty(root))
    }
}

const DIGEST_VALUE_NAME: &str = "ds:DigestValue";

/// XMLDSig `<ds:DigestValue>` element holding the base64-encoded resource digest.
#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct DigestValue {
    /// Base64-encoded digest bytes, or `None` in an unsigned template or an empty element.
    #[serde(rename = "$value")]
    pub base64_content: Option<String>,
}

impl ToXml for DigestValue {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        writer.write_event(Event::Start(BytesStart::new(DIGEST_VALUE_NAME)))?;
        if let Some(base64_content) = &self.base64_content {
            write_xml_text(writer, base64_content)?;
        }
        writer.write_event(Event::End(BytesEnd::new(DIGEST_VALUE_NAME)))
    }
}

const REFERENCE_NAME: &str = "ds:Reference";

/// XMLDSig `<ds:Reference>` element binding a signed resource URI to its transforms and digest.
#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Reference {
    /// Optional child `<ds:Transforms>` applied to the referenced resource before digesting.
    #[serde(rename = "Transforms")]
    pub transforms: Option<Transforms>,
    /// Child `<ds:DigestMethod>` identifying the digest algorithm.
    #[serde(rename = "DigestMethod")]
    pub digest_method: DigestMethod,
    /// Child `<ds:DigestValue>` is required when serializing. Unsigned templates use
    /// `Some(DigestValue { base64_content: None })` to emit an empty element.
    #[serde(rename = "DigestValue")]
    pub digest_value: Option<DigestValue>,

    /// Optional `URI` attribute pointing to the signed element or resource (e.g. `#_id`).
    #[serde(rename = "@URI")]
    pub uri: Option<String>,
    /// Optional `Type` attribute URI classifying the referenced object.
    #[serde(rename = "@Type")]
    pub reference_type: Option<String>,
    /// Optional XML `Id` attribute identifying this `<ds:Reference>` element.
    #[serde(rename = "@Id")]
    pub id: Option<String>,
}

impl ToXml for Reference {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let digest_value = self
            .digest_value
            .as_ref()
            .ok_or(XmlWriteError::UnsupportedContent(
                "ds:Reference requires DigestValue",
            ))?;
        let mut root = BytesStart::new(REFERENCE_NAME);
        push_opt_attr(&mut root, "Id", self.id.as_deref());
        push_opt_attr(&mut root, "URI", self.uri.as_deref());
        push_opt_attr(&mut root, "Type", self.reference_type.as_deref());
        writer.write_event(Event::Start(root))?;

        write_opt(writer, self.transforms.as_ref())?;
        self.digest_method.write_xml(writer)?;
        digest_value.write_xml(writer)?;

        writer.write_event(Event::End(BytesEnd::new(REFERENCE_NAME)))
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::traits::{ParseError, assert_strict_namespaces, deserialize_xml};

    #[test]
    fn reference_requires_digest_value_but_accepts_unsigned_template() {
        let mut signature = Signature::template(
            "req-1",
            b"cert",
            SignatureAlgorithm::RsaSha256,
            DigestAlgorithm::Sha256,
        );
        let reference = &mut signature.signed_info.references[0];
        let xml = reference.to_xml().unwrap();
        assert!(xml.contains("<ds:DigestValue></ds:DigestValue>"));

        reference.digest_value = None;
        let mut writer = XmlWriter::new(Vec::new());
        assert!(matches!(
            reference.write_xml(&mut writer),
            Err(XmlWriteError::UnsupportedContent(
                "ds:Reference requires DigestValue"
            ))
        ));
        assert!(writer.into_inner().is_empty());
    }

    #[test]
    pub fn test_signature_deserialization() -> Result<(), Box<dyn std::error::Error>> {
        let signature = r##"
<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
    <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
  <ds:Reference URI="#pfxe33e94d1-ae1f-a607-5c5d-f0fd9d1bd963"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/>
</ds:Signature>
"##;
        let deserialized: Signature = deserialize_xml(signature)?;
        let serialized = deserialized.to_xml()?;
        assert_strict_namespaces(&serialized);
        let re_deserialized: Signature = deserialize_xml(&serialized)?;
        assert_eq!(deserialized, re_deserialized);

        Ok(())
    }

    #[test]
    pub fn test_inclusive_namespaces_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        let mut sig = Signature::template(
            "id-1",
            b"cert",
            SignatureAlgorithm::RsaSha256,
            DigestAlgorithm::Sha256,
        );
        sig.signed_info.canonicalization_method.inclusive_namespaces = Some(InclusiveNamespaces {
            prefix_list: "xs xsi".to_owned(),
        });
        sig.signed_info.references[0]
            .transforms
            .as_mut()
            .unwrap()
            .transforms[1]
            .inclusive_namespaces = Some(InclusiveNamespaces {
            prefix_list: "#default saml".to_owned(),
        });

        let xml = sig.to_xml()?;
        assert!(xml.contains(
            r#"<ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="xs xsi"/>"#
        ));
        assert!(xml.contains(
            r##"<ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="#default saml"/>"##
        ));
        assert_strict_namespaces(&xml);

        let reparsed: Signature = deserialize_xml(&xml)?;
        assert_eq!(reparsed, sig);
        Ok(())
    }

    #[test]
    pub fn test_signaturemethod_and_digestmethod_deserialization()
    -> Result<(), Box<dyn std::error::Error>> {
        let with_ds = |frag: &str| frag.replacen(' ', &format!(r#" xmlns:ds="{XML_DSIG_NS}" "#), 1);
        let signature_method = r#"<ds:SignatureMethod xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>"#;
        let deserialized: SignatureMethod = deserialize_xml(signature_method)?;
        assert_eq!(
            deserialized.algorithm,
            AlgorithmUri::Known(SignatureAlgorithm::RsaSha256)
        );
        let serialized = deserialized.to_xml()?;
        assert_eq!(
            deserialize_xml::<SignatureMethod>(&with_ds(&serialized))?,
            deserialized
        );

        let algo = r#"<ds:SignatureMethod xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Algorithm="UNSUPPORTED" />"#;
        let deserialized: SignatureMethod = deserialize_xml(algo)?;
        assert_eq!(
            deserialized.algorithm,
            AlgorithmUri::Unknown("UNSUPPORTED".to_owned())
        );
        let serialized = deserialized.to_xml()?;
        assert_eq!(
            deserialize_xml::<SignatureMethod>(&with_ds(&serialized))?,
            deserialized
        );

        let hmac = r#"<ds:SignatureMethod xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"><ds:HMACOutputLength>128</ds:HMACOutputLength></ds:SignatureMethod>"#;
        let deserialized: SignatureMethod = deserialize_xml(hmac)?;
        assert_eq!(deserialized.hmac_output_length, Some(128));
        let serialized = deserialized.to_xml()?;
        assert_eq!(serialized.matches("</ds:SignatureMethod>").count(), 1);
        assert_eq!(
            deserialize_xml::<SignatureMethod>(&with_ds(&serialized))?,
            deserialized
        );

        let digest_method = r#"<ds:DigestMethod xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Algorithm="http://www.w3.org/2000/09/xmldsig#sha1" />"#;
        let deserialized: DigestMethod = deserialize_xml(digest_method)?;
        assert_eq!(
            deserialized.algorithm,
            AlgorithmUri::Known(DigestAlgorithm::Sha1)
        );

        let unknown_digest = r#"<ds:DigestMethod xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Algorithm="UNSUPPORTED" />"#;
        let deserialized: DigestMethod = deserialize_xml(unknown_digest)?;
        assert_eq!(
            deserialized.algorithm,
            AlgorithmUri::Unknown("UNSUPPORTED".to_owned())
        );
        let serialized = deserialized.to_xml()?;
        assert_eq!(
            deserialize_xml::<DigestMethod>(&with_ds(&serialized))?,
            deserialized
        );

        Ok(())
    }

    #[test]
    pub fn test_transform_xpath_and_template() -> Result<(), Box<dyn std::error::Error>> {
        let xpath_transform = Transform {
            algorithm: "http://www.w3.org/TR/1999/REC-xpath-19991116".to_owned(),
            xpath: Some("count(. | //a[@x < 1 & 'y' > \"z\"])".to_owned()),
            inclusive_namespaces: None,
        };
        let serialized = xpath_transform.to_xml()?;
        assert!(serialized.contains("<ds:XPath>"));
        assert!(serialized.contains("&lt;"));
        let with_ds = serialized.replacen(' ', &format!(r#" xmlns:ds="{XML_DSIG_NS}" "#), 1);
        assert_eq!(deserialize_xml::<Transform>(&with_ds)?, xpath_transform);

        let cert1 = b"cert-one";
        let cert2 = b"cert-two";
        let mut sig = Signature::template(
            "req-1",
            cert1,
            SignatureAlgorithm::RsaSha256,
            DigestAlgorithm::Sha256,
        );
        assert_eq!(
            sig.signed_info.signature_method.algorithm,
            AlgorithmUri::Known(SignatureAlgorithm::RsaSha256)
        );
        assert_eq!(
            sig.signed_info.references[0].digest_method.algorithm,
            AlgorithmUri::Known(DigestAlgorithm::Sha256)
        );

        sig.add_key_info(cert2);
        let key_info = sig.key_info.as_ref().expect("key_info missing");
        assert_eq!(key_info.x509_data.len(), 1);
        assert_eq!(
            key_info.x509_data[0].certificates,
            vec![mime_encode_x509_cert(cert1), mime_encode_x509_cert(cert2)]
        );

        let mut no_ki = Signature::template_with_encoded_cert(
            "req-2",
            "PREENCODED".to_owned(),
            SignatureAlgorithm::EcdsaSha384,
            DigestAlgorithm::Sha384,
        );
        no_ki.key_info = None;
        no_ki.add_encoded_key_info("ADDED".to_owned());
        assert_eq!(
            no_ki.key_info.unwrap().x509_data[0].certificates,
            vec!["ADDED"]
        );

        Ok(())
    }

    #[test]
    pub fn test_values_are_xml_escaped() {
        let sv = SignatureValue {
            id: None,
            base64_content: Some("<bad>&".to_owned()),
        };
        assert_eq!(
            sv.to_xml().unwrap(),
            "<ds:SignatureValue>&lt;bad&gt;&amp;</ds:SignatureValue>"
        );

        let dv = DigestValue {
            base64_content: Some("<bad>&".to_owned()),
        };
        assert_eq!(
            dv.to_xml().unwrap(),
            "<ds:DigestValue>&lt;bad&gt;&amp;</ds:DigestValue>"
        );
    }

    #[test]
    pub fn test_signed_info_and_transforms_interleaved_and_required() {
        let xml = r##"<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:ext="urn:ext">
            <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
            <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
            <ds:Reference URI="#r1">
                <ds:Transforms>
                    <ds:Transform Algorithm="urn:t1"/>
                    <ext:Skip/>
                    <ds:Transform Algorithm="urn:t2"/>
                </ds:Transforms>
                <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
            </ds:Reference>
            <ext:Skip/>
            <ds:Reference URI="#r2">
                <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
            </ds:Reference>
        </ds:SignedInfo>"##;
        let si: SignedInfo = deserialize_xml(xml).unwrap();
        assert_eq!(si.references.len(), 2);
        assert_eq!(si.references[0].uri.as_deref(), Some("#r1"));
        assert_eq!(si.references[1].uri.as_deref(), Some("#r2"));
        assert_eq!(
            si.references[0]
                .transforms
                .as_ref()
                .unwrap()
                .transforms
                .len(),
            2
        );

        // Missing required Reference / Transform fail deserialization.
        let no_ref = r#"<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
            <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
            <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
        </ds:SignedInfo>"#;
        assert!(matches!(
            deserialize_xml::<SignedInfo>(no_ref),
            Err(ParseError::Xml(msg)) if msg.contains("Reference")
        ));
        // Empty SignedInfo checks non_empty_vec (`Reference`) before required fields.
        assert!(matches!(
            deserialize_xml::<SignedInfo>(
                r#"<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/>"#
            ),
            Err(ParseError::Xml(msg)) if msg.contains("Reference")
        ));
        assert!(matches!(
            deserialize_xml::<Transforms>(
                r#"<ds:Transforms xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/>"#
            ),
            Err(ParseError::Xml(msg)) if msg.contains("Transform")
        ));

        // Empty SignedInfo / Transforms also fail serialization instead of emitting unparseable XML.
        let mut empty_si = si;
        empty_si.references.clear();
        assert!(matches!(
            empty_si.to_xml(),
            Err(XmlWriteError::UnsupportedContent(_))
        ));
        let empty_transforms = Transforms { transforms: vec![] };
        assert!(matches!(
            empty_transforms.to_xml(),
            Err(XmlWriteError::UnsupportedContent(_))
        ));
    }
}
