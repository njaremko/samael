use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, Event};
use samael_core::impl_xml_struct_deserialize;
use samael_core::key_info::KeyInfo;
use samael_core::traits::{ToXml, XmlWriteError, XmlWriter, push_opt_attr};

use crate::EncryptionMethod;

const NAME: &str = "md:KeyDescriptor";

/// SAML 2.0 `<md:KeyDescriptor>` element describing a cryptographic key used by a role or affiliation.
///
/// [`ToXml`] returns [`XmlWriteError::UnsupportedContent`] if `key_use` is `Some` with a value
/// other than `"signing"` or `"encryption"`.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct KeyDescriptor {
    /// Optional key usage attribute (`use`: `signing` or `encryption`; valid for both when omitted).
    pub key_use: Option<String>,
    /// Embedded `<ds:KeyInfo>` describing the public key or certificate.
    pub key_info: KeyInfo,
    /// Supported encryption algorithms for this key (`<md:EncryptionMethod>`).
    pub encryption_methods: Vec<EncryptionMethod>,
}

impl_xml_struct_deserialize! {
    for KeyDescriptor ("a KeyDescriptor attribute or child element", "a SAML2 KeyDescriptor element") {
        req {
            "KeyInfo" => key_info,
        }
        opt {
            "@use" => key_use,
        }
        vec {
            "EncryptionMethod" => encryption_methods,
        }
    }
}

impl KeyDescriptor {
    /// Returns `true` if this key may be used for signing (SAML2 Metadata §2.4.1.1:
    /// an omitted `use` attribute is valid for both signing and encryption).
    #[must_use]
    pub fn is_signing(&self) -> bool {
        self.key_use.as_deref().is_none_or(|u| u == "signing")
    }

    /// Returns `true` if this key may be used for encryption (SAML2 Metadata §2.4.1.1:
    /// an omitted `use` attribute is valid for both signing and encryption).
    #[must_use]
    pub fn is_encryption(&self) -> bool {
        self.key_use.as_deref().is_none_or(|u| u == "encryption")
    }
}

impl ToXml for KeyDescriptor {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if let Some(key_use) = self.key_use.as_deref()
            && !matches!(key_use, "signing" | "encryption")
        {
            return Err(XmlWriteError::UnsupportedContent(
                r#"md:KeyDescriptor use must be "signing" or "encryption""#,
            ));
        }
        let mut root = BytesStart::new(NAME);
        push_opt_attr(&mut root, "use", self.key_use.as_deref());
        writer.write_event(Event::Start(root))?;

        self.key_info.write_xml(writer)?;
        for method in &self.encryption_methods {
            method.write_metadata_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::{EncryptionMethod, EntityDescriptor, assert_unsupported_before_write, sp_entity};
    use samael_core::traits::{ToXml, XmlWriteError, assert_strict_namespaces, deserialize_xml};

    use super::KeyDescriptor;

    fn parse(xml: &str) -> KeyDescriptor {
        deserialize_xml(xml).expect("valid KeyDescriptor")
    }

    fn round_trip(key: KeyDescriptor) -> String {
        let mut ed = sp_entity("urn:sp");
        ed.sp_sso_descriptors[0].key_descriptors.push(key);
        let xml = ed.to_xml().unwrap();
        assert_strict_namespaces(&xml);
        assert_eq!(EntityDescriptor::from_xml(&xml).unwrap(), ed);
        xml
    }

    #[test]
    fn rsa_oaep_sha256_round_trips_as_metadata() {
        let mut key = parse(
            r#"<KeyDescriptor use="encryption">
                <KeyInfo><X509Data><X509Certificate>Q0VSVA==</X509Certificate></X509Data></KeyInfo>
            </KeyDescriptor>"#,
        );
        key.encryption_methods
            .push(EncryptionMethod::rsa_oaep_sha256());
        let xml = round_trip(key);
        assert!(xml.contains("<md:EncryptionMethod "));
        assert!(xml.contains("<ds:DigestMethod "));
        assert!(xml.contains("<xenc11:MGF "));
    }

    #[test]
    fn key_use_semantics() {
        let omitted = parse("<KeyDescriptor><KeyInfo/></KeyDescriptor>");
        assert!(omitted.is_signing());
        assert!(omitted.is_encryption());
        assert!(omitted.encryption_methods.is_empty());
        assert!(omitted.key_info.x509_data.is_empty());

        let signing = parse(r#"<KeyDescriptor use="signing"><KeyInfo/></KeyDescriptor>"#);
        assert!(signing.is_signing());
        assert!(!signing.is_encryption());

        let encryption = parse(r#"<KeyDescriptor use="encryption"><KeyInfo/></KeyDescriptor>"#);
        assert!(!encryption.is_signing());
        assert!(encryption.is_encryption());

        let empty = parse(r#"<KeyDescriptor use=""><KeyInfo/></KeyDescriptor>"#);
        assert!(!empty.is_signing());
        assert!(!empty.is_encryption());
    }

    #[test]
    fn key_info_with_multiple_x509_data_round_trips() {
        let xml = r#"<md:KeyDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" use="signing">
          <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
            <ds:X509Data>
              <ds:X509Certificate>CERT_A</ds:X509Certificate>
            </ds:X509Data>
            <ds:X509Data>
              <ds:X509Certificate>CERT_B</ds:X509Certificate>
              <ds:X509Certificate>CERT_C</ds:X509Certificate>
            </ds:X509Data>
          </ds:KeyInfo>
          <md:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/>
        </md:KeyDescriptor>"#;

        let parsed = parse(xml);
        assert_eq!(parsed.key_info.x509_data.len(), 2);
        assert_eq!(parsed.key_info.x509_data[0].certificates, vec!["CERT_A"]);
        assert_eq!(
            parsed.key_info.x509_data[1].certificates,
            vec!["CERT_B", "CERT_C"]
        );
        assert_eq!(parsed.encryption_methods.len(), 1);

        let serialized = round_trip(parsed);
        assert_eq!(serialized.matches("<ds:X509Data>").count(), 2);
    }

    #[test]
    fn key_use_validated_before_writing() {
        let base = parse(
            "<KeyDescriptor><KeyInfo><X509Data><X509Certificate>Q0VSVA==</X509Certificate></X509Data></KeyInfo></KeyDescriptor>",
        );
        for valid in [None, Some("signing"), Some("encryption")] {
            let key = KeyDescriptor {
                key_use: valid.map(str::to_owned),
                ..base.clone()
            };
            round_trip(key);
        }

        for invalid in ["", "both", " signing ", "Signing"] {
            let key = KeyDescriptor {
                key_use: Some(invalid.to_owned()),
                ..base.clone()
            };
            assert_unsupported_before_write(&key);
            assert!(matches!(
                key.to_xml(),
                Err(XmlWriteError::UnsupportedContent(
                    r#"md:KeyDescriptor use must be "signing" or "encryption""#
                ))
            ));
        }
    }
}
