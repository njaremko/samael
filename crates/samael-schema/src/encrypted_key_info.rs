use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, Event};
use samael_core::impl_xml_struct_deserialize;
use samael_core::ns::XML_DSIG_NS;
use samael_core::traits::{
    ToXml, XmlWriteError, XmlWriter, push_opt_attr, push_xml_attr, write_all,
};
use serde::Deserialize;

use crate::{EncryptedKey, MAX_ENCRYPTED_KEYS};

const NAME: &str = "ds:KeyInfo";
const SCHEMA: (&str, &str) = ("xmlns:ds", XML_DSIG_NS);
const RETRIEVAL_METHOD_NAME: &str = "ds:RetrievalMethod";

/// XML-DSig `<ds:KeyInfo>` element carrying key transport data for `<xenc:EncryptedData>`.
///
/// [`ToXml`] requires at least one entry in `encrypted_keys` or `retrieval_methods`, returning
/// [`XmlWriteError::UnsupportedContent`] when both are empty.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct EncryptedKeyInfo {
    /// Optional XML identifier for referencing this `<ds:KeyInfo>` element (`Id`).
    pub id: Option<String>,
    /// Inline `<xenc:EncryptedKey>` elements wrapping the content encryption key.
    pub encrypted_keys: Vec<EncryptedKey>,
    /// `<ds:RetrievalMethod>` references pointing to external `<xenc:EncryptedKey>` elements.
    pub retrieval_methods: Vec<RetrievalMethod>,
}

impl_xml_struct_deserialize! {
    for EncryptedKeyInfo (
        "an EncryptedKeyInfo attribute or child element",
        "an XMLDSig KeyInfo element"
    ) {
        opt {
            "@Id" => id,
        }
        vec {
            "EncryptedKey" => encrypted_keys [max = MAX_ENCRYPTED_KEYS],
            "RetrievalMethod" => retrieval_methods,
        }
    }
}

impl ToXml for EncryptedKeyInfo {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if self.encrypted_keys.is_empty() && self.retrieval_methods.is_empty() {
            return Err(XmlWriteError::UnsupportedContent(
                "ds:KeyInfo requires at least one EncryptedKey or RetrievalMethod",
            ));
        }
        let mut root = BytesStart::new(NAME);
        push_opt_attr(&mut root, "Id", self.id.as_deref());
        root.push_attribute(SCHEMA);

        writer.write_event(Event::Start(root))?;
        write_all(writer, &self.encrypted_keys)?;
        write_all(writer, &self.retrieval_methods)?;

        writer.write_event(Event::End(BytesEnd::new(NAME)))
    }
}

/// XML-DSig `<ds:RetrievalMethod>` element locating key material by URI.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct RetrievalMethod {
    /// URI (typically a same-document `#id` fragment) identifying the referenced key element
    /// (`URI`).
    ///
    /// Kept optional for tolerant parsing; XMLDSig §4.5.3 requires `URI` when serializing, so
    /// [`ToXml`] returns [`XmlWriteError::UnsupportedContent`] when `None`.
    #[serde(rename = "@URI")]
    pub uri: Option<String>,
    /// Optional URI identifying the type of retrieved key material (`Type`), such as
    /// `http://www.w3.org/2001/04/xmlenc#EncryptedKey`.
    #[serde(rename = "@Type")]
    pub retrieval_type: Option<String>,
}

impl ToXml for RetrievalMethod {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let Some(uri) = self.uri.as_deref() else {
            return Err(XmlWriteError::UnsupportedContent(
                "ds:RetrievalMethod requires a URI attribute",
            ));
        };
        let mut root = BytesStart::new(RETRIEVAL_METHOD_NAME);
        push_xml_attr(&mut root, "URI", uri);
        push_opt_attr(&mut root, "Type", self.retrieval_type.as_deref());
        writer.write_event(Event::Start(root))?;
        writer.write_event(Event::End(BytesEnd::new(RETRIEVAL_METHOD_NAME)))
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use samael_core::traits::{assert_strict_namespaces, deserialize_xml};

    #[test]
    fn test_encrypted_key_info_namespaces_and_retrieval_type() {
        let unbound = r##"<ds:KeyInfo><ds:RetrievalMethod URI="#key1"/></ds:KeyInfo>"##;
        assert!(matches!(
            deserialize_xml::<EncryptedKeyInfo>(unbound),
            Err(samael_core::traits::ParseError::InvalidValue(_))
        ));

        let unprefixed = r##"<KeyInfo><RetrievalMethod URI="#key1" Type="http://www.w3.org/2001/04/xmlenc#EncryptedKey"/></KeyInfo>"##;
        let parsed: EncryptedKeyInfo =
            deserialize_xml(unprefixed).expect("failed to parse unprefixed KeyInfo");
        assert!(parsed.encrypted_keys.is_empty());
        assert_eq!(
            parsed.retrieval_methods,
            vec![RetrievalMethod {
                uri: Some("#key1".to_owned()),
                retrieval_type: Some("http://www.w3.org/2001/04/xmlenc#EncryptedKey".to_owned()),
            }]
        );

        let serialized = parsed
            .to_xml()
            .expect("failed to serialize EncryptedKeyInfo");
        assert!(serialized.contains(r#"xmlns:ds="http://www.w3.org/2000/09/xmldsig#""#));
        assert!(serialized.contains(r#"Type="http://www.w3.org/2001/04/xmlenc#EncryptedKey""#));
        assert_strict_namespaces(&serialized);

        let reparsed: EncryptedKeyInfo =
            deserialize_xml(&serialized).expect("failed to re-parse EncryptedKeyInfo");
        assert_eq!(reparsed, parsed);

        let dsig = r##"<dsig:KeyInfo xmlns:dsig="http://www.w3.org/2000/09/xmldsig#" Id="ki2"><dsig:RetrievalMethod URI="#key2" Type="http://www.w3.org/2001/04/xmlenc#EncryptedKey"/></dsig:KeyInfo>"##;
        let parsed_dsig: EncryptedKeyInfo =
            deserialize_xml(dsig).expect("failed to parse dsig KeyInfo");
        assert_eq!(parsed_dsig.id.as_deref(), Some("ki2"));
        assert_eq!(
            parsed_dsig.retrieval_methods,
            vec![RetrievalMethod {
                uri: Some("#key2".to_owned()),
                retrieval_type: Some("http://www.w3.org/2001/04/xmlenc#EncryptedKey".to_owned()),
            }]
        );
    }

    #[test]
    fn test_encrypted_key_info_multiple_encrypted_keys_round_trip() {
        let xml = r#"<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"><xenc:EncryptedKey Id="ek1" Recipient="https://sp1.example.com"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/><xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey><xenc:EncryptedKey Id="ek2" Recipient="https://sp2.example.com"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#rsa-oaep"/><xenc:CipherData><xenc:CipherValue>BBBB</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo>"#;
        let parsed: EncryptedKeyInfo = deserialize_xml(xml)
            .expect("failed to parse KeyInfo with multiple EncryptedKey elements");
        assert_eq!(parsed.encrypted_keys.len(), 2);
        assert_eq!(parsed.encrypted_keys[0].id.as_deref(), Some("ek1"));
        assert_eq!(parsed.encrypted_keys[1].id.as_deref(), Some("ek2"));

        let serialized = parsed
            .to_xml()
            .expect("failed to serialize EncryptedKeyInfo");
        assert_strict_namespaces(&serialized);
        let reparsed: EncryptedKeyInfo =
            deserialize_xml(&serialized).expect("failed to re-parse EncryptedKeyInfo");
        assert_eq!(reparsed, parsed);
    }

    #[test]
    fn test_encrypted_key_info_multiple_retrieval_methods_round_trip() {
        let xml = r##"<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:RetrievalMethod URI="#k1"/><ds:RetrievalMethod URI="#k2" Type="http://www.w3.org/2001/04/xmlenc#EncryptedKey"/></ds:KeyInfo>"##;
        let parsed: EncryptedKeyInfo = deserialize_xml(xml)
            .expect("failed to parse KeyInfo with multiple RetrievalMethod elements");
        assert_eq!(
            parsed.retrieval_methods,
            vec![
                RetrievalMethod {
                    uri: Some("#k1".to_owned()),
                    retrieval_type: None,
                },
                RetrievalMethod {
                    uri: Some("#k2".to_owned()),
                    retrieval_type: Some(
                        "http://www.w3.org/2001/04/xmlenc#EncryptedKey".to_owned(),
                    ),
                },
            ]
        );
        let serialized = parsed
            .to_xml()
            .expect("failed to serialize EncryptedKeyInfo");
        assert_strict_namespaces(&serialized);
        let reparsed: EncryptedKeyInfo =
            deserialize_xml(&serialized).expect("failed to re-parse EncryptedKeyInfo");
        assert_eq!(reparsed, parsed);
    }

    #[test]
    fn test_encrypted_key_info_interleaved_and_large_ignored_subtree() {
        let mut xml = String::from(
            r##"<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"><ds:RetrievalMethod URI="#r1"/><xenc:EncryptedKey Id="ek1"><xenc:CipherData><xenc:CipherValue>AA</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey><ds:X509Data>"##,
        );
        for _ in 0..13_100 {
            xml.push_str("<ds:X509Certificate>CERT</ds:X509Certificate>");
        }
        xml.push_str(
            r##"</ds:X509Data><ds:RetrievalMethod URI="#r2"/><xenc:EncryptedKey Id="ek2"><xenc:CipherData><xenc:CipherValue>BB</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo>"##,
        );

        let parsed: EncryptedKeyInfo =
            deserialize_xml(&xml).expect("interleaved KeyInfo with large X509Data should parse");
        assert_eq!(parsed.retrieval_methods.len(), 2);
        assert_eq!(parsed.retrieval_methods[0].uri.as_deref(), Some("#r1"));
        assert_eq!(parsed.retrieval_methods[1].uri.as_deref(), Some("#r2"));
        assert_eq!(parsed.encrypted_keys.len(), 2);
        assert_eq!(parsed.encrypted_keys[0].id.as_deref(), Some("ek1"));
        assert_eq!(parsed.encrypted_keys[1].id.as_deref(), Some("ek2"));
    }

    #[test]
    fn test_encrypted_key_info_key_limit_and_write_guards() {
        let no_uri: RetrievalMethod = deserialize_xml(
            r#"<ds:RetrievalMethod xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/>"#,
        )
        .unwrap();
        assert_eq!(no_uri.uri, None);
        assert_eq!(no_uri.retrieval_type, None);
        let mut rm_buf = Vec::new();
        assert!(matches!(
            no_uri.write_xml(&mut XmlWriter::new(&mut rm_buf)),
            Err(XmlWriteError::UnsupportedContent(
                "ds:RetrievalMethod requires a URI attribute"
            ))
        ));
        assert!(rm_buf.is_empty());

        let parsed_empty_ki: EncryptedKeyInfo =
            deserialize_xml(r#"<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/>"#)
                .expect("empty KeyInfo should parse tolerantly");
        assert_eq!(parsed_empty_ki, EncryptedKeyInfo::default());
        for empty_ki in [
            EncryptedKeyInfo::default(),
            EncryptedKeyInfo {
                id: Some("ki1".to_owned()),
                ..Default::default()
            },
            parsed_empty_ki,
        ] {
            let mut ki_buf = Vec::new();
            assert!(matches!(
                empty_ki.write_xml(&mut XmlWriter::new(&mut ki_buf)),
                Err(XmlWriteError::UnsupportedContent(
                    "ds:KeyInfo requires at least one EncryptedKey or RetrievalMethod"
                ))
            ));
            assert!(ki_buf.is_empty());
        }

        let ki_with_missing_uri = EncryptedKeyInfo {
            id: None,
            encrypted_keys: Vec::new(),
            retrieval_methods: vec![no_uri],
        };
        assert!(matches!(
            ki_with_missing_uri.to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "ds:RetrievalMethod requires a URI attribute"
            ))
        ));

        let keys_ok = "<xenc:EncryptedKey/>".repeat(MAX_ENCRYPTED_KEYS);
        let ok_xml = format!(
            r#"<ds:KeyInfo xmlns:ds="{XML_DSIG_NS}" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#">{keys_ok}</ds:KeyInfo>"#
        );
        assert_eq!(
            deserialize_xml::<EncryptedKeyInfo>(&ok_xml)
                .unwrap()
                .encrypted_keys
                .len(),
            MAX_ENCRYPTED_KEYS
        );

        let keys_over = "<xenc:EncryptedKey/>".repeat(MAX_ENCRYPTED_KEYS + 1);
        let over_xml = format!(
            r#"<ds:KeyInfo xmlns:ds="{XML_DSIG_NS}" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#">{keys_over}</ds:KeyInfo>"#
        );
        assert!(matches!(
            deserialize_xml::<EncryptedKeyInfo>(&over_xml),
            Err(samael_core::traits::ParseError::Xml(ref msg)) if msg.contains("EncryptedKey")
        ));
    }
}
