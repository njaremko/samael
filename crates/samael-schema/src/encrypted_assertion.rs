use std::fmt;
use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, Event};
pub use samael_core::encryption::{EncryptionMethod, Mgf};
use samael_core::key_info::KeyInfo;
#[cfg(test)]
use samael_core::ns::{DEFAULT_MAX_XML_DEPTH, DEFAULT_MAX_XML_NODES};
use samael_core::ns::{SAML_ASSERTION_NS, XML_ENC_NS, XMLENC_ELEMENT_TYPE};
use samael_core::traits::{
    IgnoredElement, ParseError, ToXml, XmlWriteError, XmlWriter,
    deserialize_xml_strict_root_with_limits, push_opt_attr, push_xml_attr, set_unique_field,
    trim_xml_ws, write_all, write_opt, write_text_element,
};
use samael_core::{define_field_enum, impl_xml_struct_deserialize};
use serde::{Deserialize, Deserializer, de};

use crate::EncryptedKeyInfo;

const NAME: &str = "saml2:EncryptedAssertion";
const SCHEMA: (&str, &str) = ("xmlns:saml2", SAML_ASSERTION_NS);
const XMLENC_SCHEMA: (&str, &str) = ("xmlns:xenc", XML_ENC_NS);

/// Maximum number of `<xenc:EncryptedKey>` entries accepted per list during deserialization.
///
/// During XML deserialization, this limit bounds [`EncryptedKeyInfo::encrypted_keys`] and
/// [`EncryptedAssertion::encrypted_keys`] independently (up to 8 entries in each list).
/// Decryption enforces this limit across both lists combined (at most 8 keys total).
pub const MAX_ENCRYPTED_KEYS: usize = 8;

fn cipher_method_pair<'a>(
    cipher_data: Option<&'a CipherData>,
    encryption_method: Option<&'a EncryptionMethod>,
) -> Option<(&'a CipherValue, &'a str)> {
    let cv = cipher_data?.cipher_value.as_ref()?;
    let alg = encryption_method?.algorithm.as_str();
    Some((cv, alg))
}

fn encrypted_key_pair(key: &EncryptedKey) -> Option<(&CipherValue, &str)> {
    cipher_method_pair(key.cipher_data.as_ref(), key.encryption_method.as_ref())
}

struct AssertionRootProbe {
    has_direct_signature: bool,
}

impl<'de> Deserialize<'de> for AssertionRootProbe {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        define_field_enum! {
            enum Field("an Assertion attribute or child element") {
                "Signature" => Signature,
            }
        }

        struct ProbeVisitor;

        impl<'de> de::Visitor<'de> for ProbeVisitor {
            type Value = AssertionRootProbe;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a SAML2 Assertion root element")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: de::MapAccess<'de>,
            {
                let mut has_direct_signature = false;
                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::Signature => {
                            has_direct_signature = true;
                            let _ = map.next_value::<IgnoredElement>()?;
                        }
                        Field::Ignore => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(AssertionRootProbe {
                    has_direct_signature,
                })
            }
        }

        deserializer.deserialize_struct("Assertion", &["Signature"], ProbeVisitor)
    }
}

#[cfg(test)]
fn inspect_single_assertion_root(xml: &str) -> Result<bool, ParseError> {
    inspect_single_assertion_root_with_limits(xml, DEFAULT_MAX_XML_DEPTH, DEFAULT_MAX_XML_NODES)
}

/// Validates that `xml` contains exactly one SAML 2.0 `<Assertion>` root element
/// with a valid XML 1.0 UTF-8 prolog (after stripping at most one leading UTF-8 BOM),
/// strict XML Namespaces 1.0 bindings, no DTD, no duplicate or misplaced XML declaration,
/// and no trailing elements, comments, processing instructions, or non-whitespace content
/// after the root element, enforcing caller-supplied maximum element nesting depth
/// (`max_depth`) and total element count (`max_nodes`).
///
/// Returns `Ok(true)` if and only if the root `<Assertion>` contains a direct-child
/// `<Signature>` element in the XML Digital Signature namespace.
#[doc(hidden)]
pub fn inspect_single_assertion_root_with_limits(
    xml: &str,
    max_depth: usize,
    max_nodes: u32,
) -> Result<bool, ParseError> {
    let probe: AssertionRootProbe = deserialize_xml_strict_root_with_limits(
        xml,
        &["Assertion"],
        SAML_ASSERTION_NS,
        max_depth,
        max_nodes,
        false,
    )?;
    Ok(probe.has_direct_signature)
}

/// SAML 2.0 `<saml2:EncryptedAssertion>` element wrapping an encrypted assertion and transport keys.
///
/// `data` is optional to permit incomplete AST construction, but [`ToXml`] requires `data` to be
/// `Some` and `data.ty`, when `Some`, to equal `http://www.w3.org/2001/04/xmlenc#Element`,
/// returning [`XmlWriteError::UnsupportedContent`] otherwise.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct EncryptedAssertion {
    /// Encrypted assertion payload (`<xenc:EncryptedData>`).
    pub data: Option<EncryptedData>,
    /// Sibling `<xenc:EncryptedKey>` elements carrying the wrapped content encryption key.
    pub encrypted_keys: Vec<EncryptedKey>,
}

impl_xml_struct_deserialize! {
    for EncryptedAssertion (
        "an EncryptedAssertion child element",
        "a SAML2 EncryptedAssertion element"
    ) {
        opt {
            "EncryptedData" => data,
        }
        vec {
            "EncryptedKey" => encrypted_keys [max = MAX_ENCRYPTED_KEYS],
        }
    }
}

impl EncryptedAssertion {
    /// Returns the [`CipherValue`] and encryption algorithm URI of the first encrypted key that has both, checking inline keys before siblings.
    #[must_use]
    pub fn encrypted_key_info(&self) -> Option<(&CipherValue, &str)> {
        self.data
            .as_ref()
            .and_then(|ed| ed.inline_key_cipher_and_algorithm())
            .or_else(|| self.encrypted_keys.iter().find_map(encrypted_key_pair))
    }

    /// Returns the encrypted payload's [`CipherValue`] and content encryption algorithm URI.
    #[must_use]
    pub fn encrypted_value_info(&self) -> Option<(&CipherValue, &str)> {
        self.data.as_ref().and_then(|ed| ed.value_info())
    }

    /// Returns the content encryption algorithm URI from `<xenc:EncryptedData>`.
    #[must_use]
    pub fn value_encryption_method(&self) -> Option<&str> {
        self.data
            .as_ref()
            .and_then(|ed| ed.encryption_method.as_ref())
            .map(|em| em.algorithm.as_str())
    }
}

impl ToXml for EncryptedAssertion {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let Some(data) = &self.data else {
            return Err(XmlWriteError::UnsupportedContent(
                "EncryptedAssertion requires EncryptedData",
            ));
        };
        if data
            .ty
            .as_deref()
            .is_some_and(|ty| trim_xml_ws(ty) != XMLENC_ELEMENT_TYPE)
        {
            return Err(XmlWriteError::UnsupportedContent(
                "EncryptedAssertion EncryptedData Type must be \
                 http://www.w3.org/2001/04/xmlenc#Element",
            ));
        }
        let mut root = BytesStart::new(NAME);
        root.push_attribute(SCHEMA);

        writer.write_event(Event::Start(root))?;
        data.write_xml(writer)?;
        write_all(writer, &self.encrypted_keys)?;
        writer.write_event(Event::End(BytesEnd::new(NAME)))
    }

    fn xml_size_hint(&self) -> usize {
        self.data
            .as_ref()
            .and_then(|d| d.cipher_data.as_ref())
            .and_then(|c| c.cipher_value.as_ref())
            .map_or(0, |v| v.value.len())
            .saturating_add(1024)
            .min(1024 * 1024)
    }
}

const ED_NAME: &str = "xenc:EncryptedData";

/// XML-Enc `<xenc:EncryptedData>` element containing encrypted assertion data.
///
/// `cipher_data` is optional to permit incomplete AST construction, but [`ToXml`] requires it to
/// be `Some`, returning [`XmlWriteError::UnsupportedContent`] otherwise.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct EncryptedData {
    /// Optional XML identifier for this `<xenc:EncryptedData>` element (`Id`).
    #[serde(rename = "@Id")]
    pub id: Option<String>,
    /// URI identifying the encrypted content form, typically `http://www.w3.org/2001/04/xmlenc#Element` (`Type`).
    #[serde(rename = "@Type")]
    pub ty: Option<String>,
    /// Content encryption algorithm and parameters (`<xenc:EncryptionMethod>`).
    #[serde(rename = "EncryptionMethod")]
    pub encryption_method: Option<EncryptionMethod>,
    /// Key information locating or wrapping the content encryption key (`<ds:KeyInfo>`).
    #[serde(rename = "KeyInfo")]
    pub key_info: Option<EncryptedKeyInfo>,
    /// Container holding the encrypted payload bytes (`<xenc:CipherData>`).
    #[serde(rename = "CipherData")]
    pub cipher_data: Option<CipherData>,
}

impl EncryptedData {
    /// Returns the [`CipherValue`] and algorithm URI of the first inline `<xenc:EncryptedKey>` that has both, if present.
    #[must_use]
    pub fn inline_key_cipher_and_algorithm(&self) -> Option<(&CipherValue, &str)> {
        self.key_info
            .as_ref()
            .and_then(|k| k.encrypted_keys.iter().find_map(encrypted_key_pair))
    }

    /// Returns this element's [`CipherValue`] and content encryption algorithm URI, if both are present.
    #[must_use]
    pub fn value_info(&self) -> Option<(&CipherValue, &str)> {
        cipher_method_pair(self.cipher_data.as_ref(), self.encryption_method.as_ref())
    }
}

impl ToXml for EncryptedData {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let Some(cipher_data) = &self.cipher_data else {
            return Err(XmlWriteError::UnsupportedContent(
                "EncryptedData requires CipherData",
            ));
        };
        let mut root = BytesStart::new(ED_NAME);
        root.push_attribute(XMLENC_SCHEMA);
        push_opt_attr(&mut root, "Id", self.id.as_deref());
        push_opt_attr(&mut root, "Type", self.ty.as_deref());

        writer.write_event(Event::Start(root))?;
        write_opt(writer, self.encryption_method.as_ref())?;
        write_opt(writer, self.key_info.as_ref())?;
        cipher_data.write_xml(writer)?;
        writer.write_event(Event::End(BytesEnd::new(ED_NAME)))
    }
}

const CD_NAME: &str = "xenc:CipherData";

/// XML-Enc `<xenc:CipherData>` element encapsulating inline encrypted octets.
///
/// `cipher_value` is optional to permit incomplete AST construction, but [`ToXml`] requires it to
/// be `Some`, returning [`XmlWriteError::UnsupportedContent`] otherwise.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct CipherData {
    /// Base64-encoded ciphertext element (`<xenc:CipherValue>`).
    #[serde(rename = "CipherValue")]
    pub cipher_value: Option<CipherValue>,
}

impl ToXml for CipherData {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let Some(cipher_value) = &self.cipher_value else {
            return Err(XmlWriteError::UnsupportedContent(
                "CipherData requires CipherValue",
            ));
        };
        let mut root = BytesStart::new(CD_NAME);
        root.push_attribute(XMLENC_SCHEMA);

        writer.write_event(Event::Start(root))?;
        cipher_value.write_xml(writer)?;
        writer.write_event(Event::End(BytesEnd::new(CD_NAME)))
    }
}

const CV_NAME: &str = "xenc:CipherValue";

/// XML-Enc `<xenc:CipherValue>` element holding base64-encoded ciphertext.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct CipherValue {
    /// Base64-encoded ciphertext string from the element's text content.
    #[serde(rename = "$value", default)]
    pub value: String,
}

impl ToXml for CipherValue {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        write_text_element(writer, CV_NAME, &self.value)
    }
}

const REFERENCE_LIST_NAME: &str = "xenc:ReferenceList";
const DATA_REFERENCE_NAME: &str = "xenc:DataReference";

/// XML-Enc `<xenc:ReferenceList>` element identifying encrypted data associated with an
/// [`EncryptedKey`].
///
/// [`ToXml`] requires `has_unsupported_references` to be `false` and `data_references` to be
/// non-empty, returning [`XmlWriteError::UnsupportedContent`] otherwise.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct ReferenceList {
    /// Target URIs from `<xenc:DataReference URI="..."/>` entries.
    pub data_references: Vec<String>,
    /// Whether unsupported reference entries (such as `<xenc:KeyReference>` or extension
    /// child elements inside `<xenc:DataReference>`) were encountered during deserialization.
    ///
    /// When `true`, [`ToXml`] returns [`XmlWriteError::UnsupportedContent`].
    pub has_unsupported_references: bool,
}

impl<'de> Deserialize<'de> for ReferenceList {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DataReference {
            uri: String,
            has_children: bool,
        }

        impl<'de> Deserialize<'de> for DataReference {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                define_field_enum! {
                    enum Field("a DataReference attribute or child element") {
                        variants { Uri, ChildElement, Ignore }
                        match {
                            "@URI" => Field::Uri,
                            "$text" | "$value" => Field::Ignore,
                            other if other.starts_with('@') => Field::Ignore,
                            _ => Field::ChildElement,
                        }
                    }
                }

                struct DataRefVisitor;

                impl<'de> de::Visitor<'de> for DataRefVisitor {
                    type Value = DataReference;

                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("an XML-Enc DataReference element")
                    }

                    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
                    where
                        A: de::MapAccess<'de>,
                    {
                        let mut uri: Option<String> = None;
                        let mut has_children = false;
                        while let Some(field) = map.next_key::<Field>()? {
                            match field {
                                Field::Uri => set_unique_field(&mut uri, &mut map, "@URI")?,
                                Field::ChildElement => {
                                    has_children = true;
                                    let _ = map.next_value::<IgnoredElement>()?;
                                }
                                Field::Ignore => {
                                    let _ = map.next_value::<de::IgnoredAny>()?;
                                }
                            }
                        }
                        let uri = uri.ok_or_else(|| de::Error::missing_field("@URI"))?;
                        Ok(DataReference { uri, has_children })
                    }
                }

                deserializer.deserialize_struct("DataReference", &["@URI"], DataRefVisitor)
            }
        }

        define_field_enum! {
            enum Field("a ReferenceList child element") {
                variants { DataReference, UnsupportedElement, Ignore }
                match {
                    "DataReference" => Field::DataReference,
                    "$text" | "$value" => Field::Ignore,
                    other if other.starts_with('@') => Field::Ignore,
                    _ => Field::UnsupportedElement,
                }
            }
        }

        struct ReferenceListVisitor;

        impl<'de> de::Visitor<'de> for ReferenceListVisitor {
            type Value = ReferenceList;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an XML-Enc ReferenceList element")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: de::MapAccess<'de>,
            {
                let mut data_references = Vec::new();
                let mut has_unsupported_references = false;
                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::DataReference => {
                            let dr = map.next_value::<DataReference>()?;
                            data_references.push(dr.uri);
                            has_unsupported_references |= dr.has_children;
                        }
                        Field::UnsupportedElement => {
                            has_unsupported_references = true;
                            let _ = map.next_value::<IgnoredElement>()?;
                        }
                        Field::Ignore => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }
                if data_references.is_empty() && !has_unsupported_references {
                    return Err(de::Error::custom(
                        "ReferenceList must contain at least one DataReference or KeyReference",
                    ));
                }
                Ok(ReferenceList {
                    data_references,
                    has_unsupported_references,
                })
            }
        }

        deserializer.deserialize_struct("ReferenceList", &["DataReference"], ReferenceListVisitor)
    }
}

impl ToXml for ReferenceList {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if self.has_unsupported_references {
            return Err(XmlWriteError::UnsupportedContent(
                "ReferenceList contains unsupported reference elements",
            ));
        }
        if self.data_references.is_empty() {
            return Err(XmlWriteError::UnsupportedContent(
                "ReferenceList requires at least one DataReference",
            ));
        }
        writer.write_event(Event::Start(BytesStart::new(REFERENCE_LIST_NAME)))?;
        for uri in &self.data_references {
            let mut elem = BytesStart::new(DATA_REFERENCE_NAME);
            push_xml_attr(&mut elem, "URI", uri);
            writer.write_event(Event::Empty(elem))?;
        }
        writer.write_event(Event::End(BytesEnd::new(REFERENCE_LIST_NAME)))
    }
}

const EK_NAME: &str = "xenc:EncryptedKey";

/// XML-Enc `<xenc:EncryptedKey>` element transporting a wrapped encryption key.
///
/// `cipher_data` is optional to permit incomplete AST construction, but [`ToXml`] requires it to
/// be `Some`, returning [`XmlWriteError::UnsupportedContent`] otherwise.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct EncryptedKey {
    /// Optional XML identifier for referencing this wrapped key (`Id`).
    #[serde(rename = "@Id")]
    pub id: Option<String>,
    /// Optional hint identifying the intended recipient of this wrapped key (`Recipient`).
    #[serde(rename = "@Recipient")]
    pub recipient: Option<String>,
    /// Key-wrapping algorithm and parameters (`<xenc:EncryptionMethod>`).
    #[serde(rename = "EncryptionMethod")]
    pub encryption_method: Option<EncryptionMethod>,
    /// Key information identifying the recipient's decrypting key (`<ds:KeyInfo>`).
    #[serde(rename = "KeyInfo")]
    pub key_info: Option<KeyInfo>,
    /// Container holding the wrapped key ciphertext (`<xenc:CipherData>`).
    #[serde(rename = "CipherData")]
    pub cipher_data: Option<CipherData>,
    /// Optional list of encrypted data references wrapped with this key (`<xenc:ReferenceList>`).
    #[serde(rename = "ReferenceList")]
    pub reference_list: Option<ReferenceList>,
}

impl ToXml for EncryptedKey {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let Some(cipher_data) = &self.cipher_data else {
            return Err(XmlWriteError::UnsupportedContent(
                "EncryptedKey requires CipherData",
            ));
        };
        let mut root = BytesStart::new(EK_NAME);
        root.push_attribute(XMLENC_SCHEMA);
        push_opt_attr(&mut root, "Id", self.id.as_deref());
        push_opt_attr(&mut root, "Recipient", self.recipient.as_deref());

        writer.write_event(Event::Start(root))?;
        write_opt(writer, self.encryption_method.as_ref())?;
        write_opt(writer, self.key_info.as_ref())?;
        cipher_data.write_xml(writer)?;
        write_opt(writer, self.reference_list.as_ref())?;
        writer.write_event(Event::End(BytesEnd::new(EK_NAME)))
    }
}

#[cfg(test)]
mod test {
    use samael_core::algorithms::{AlgorithmUri, DigestAlgorithm, MgfAlgorithm};
    use samael_core::ns::XML_DSIG_NS;
    use samael_core::traits::{assert_strict_namespaces, deserialize_xml};

    use super::*;
    use crate::Response;

    #[test]
    fn test_encrypted_assertion_key_info() {
        let response: Response = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test_vectors/response_encrypted.xml",
        ))
        .parse()
        .expect("failed to parse response_encrypted.xml");

        let encrypted_assertion = response
            .encrypted_assertion
            .expect("EncryptedAssertion missing");
        let key_info = encrypted_assertion.encrypted_key_info();
        assert!(key_info.is_some(), "KeyInfo missing on EncryptedAssertion");
        assert_eq!(
            encrypted_assertion.value_encryption_method(),
            Some("http://www.w3.org/2001/04/xmlenc#aes128-cbc")
        );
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
    <xenc:ReferenceList>
      <xenc:DataReference URI="#ed1"/>
    </xenc:ReferenceList>
  </xenc:EncryptedKey>
  <xenc:EncryptedKey Id="k2">
    <xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/>
    <xenc:CipherData><xenc:CipherValue>CCCC</xenc:CipherValue></xenc:CipherData>
  </xenc:EncryptedKey>
</saml2:EncryptedAssertion>
"##;
        let parsed: EncryptedAssertion =
            deserialize_xml(xml).expect("failed to parse EncryptedAssertion");
        assert_eq!(parsed.encrypted_keys.len(), 2);
        let em = parsed.encrypted_keys[0].encryption_method.as_ref().unwrap();
        assert_eq!(
            em.digest_method.as_ref().map(|dm| &dm.algorithm),
            Some(&AlgorithmUri::Known(DigestAlgorithm::Sha256))
        );
        assert_eq!(
            em.digest_method.as_ref().map(|dm| dm.algorithm.uri()),
            Some("http://www.w3.org/2001/04/xmlenc#sha256")
        );
        assert_eq!(em.oaep_params.as_deref(), Some("cGFyYW1z"));
        assert_eq!(
            em.mgf.as_ref().map(|m| &m.algorithm),
            Some(&AlgorithmUri::Known(MgfAlgorithm::Mgf1Sha256))
        );
        assert_eq!(
            em.mgf.as_ref().map(|m| m.algorithm.uri()),
            Some("http://www.w3.org/2009/xmlenc11#mgf1sha256")
        );
        assert_eq!(
            parsed.encrypted_keys[0].reference_list,
            Some(ReferenceList {
                data_references: vec!["#ed1".to_owned()],
                has_unsupported_references: false,
            })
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
        let mgf_pos = serialized.find("xenc11:MGF").expect("missing xenc11:MGF");
        assert!(
            oaep_pos < digest_pos && digest_pos < mgf_pos,
            "xenc:OAEPparams must precede ds:DigestMethod and xenc11:MGF per XML-Enc XSD"
        );
        let k1_cipher_pos = serialized
            .find("<xenc:CipherValue>BBBB</xenc:CipherValue>")
            .expect("missing k1 CipherValue");
        let ref_list_pos = serialized
            .find("<xenc:ReferenceList>")
            .expect("missing xenc:ReferenceList");
        assert!(
            k1_cipher_pos < ref_list_pos,
            "xenc:ReferenceList must follow xenc:CipherData per XML-Enc XSD"
        );
        assert!(serialized.contains(r##"<xenc:DataReference URI="#ed1"/>"##));
        assert!(serialized.contains(r#"xmlns:ds="http://www.w3.org/2000/09/xmldsig#""#));
        assert_strict_namespaces(&serialized);
        let reparsed: EncryptedAssertion =
            deserialize_xml(&serialized).expect("failed to re-parse EncryptedAssertion");
        assert_eq!(reparsed, parsed);

        let interleaved_xml = r#"<saml2:EncryptedAssertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"><xenc:EncryptedKey Id="k1"><xenc:CipherData><xenc:CipherValue>AA</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey><xenc:EncryptedData Id="ed1"><xenc:CipherData><xenc:CipherValue>DD</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData><xenc:EncryptedKey Id="k2"><xenc:CipherData><xenc:CipherValue>BB</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></saml2:EncryptedAssertion>"#;
        let interleaved: EncryptedAssertion =
            deserialize_xml(interleaved_xml).expect("interleaved EncryptedAssertion should parse");
        assert_eq!(
            interleaved.data.as_ref().and_then(|d| d.id.as_deref()),
            Some("ed1")
        );
        assert_eq!(interleaved.encrypted_keys.len(), 2);
        assert_eq!(interleaved.encrypted_keys[0].id.as_deref(), Some("k1"));
        assert_eq!(interleaved.encrypted_keys[1].id.as_deref(), Some("k2"));
    }

    #[test]
    fn test_reference_list_unsupported_and_invalid_cases() {
        let key_ref_xml = r##"<xenc:EncryptedKey xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"><xenc:CipherData><xenc:CipherValue>AA</xenc:CipherValue></xenc:CipherData><xenc:ReferenceList><xenc:DataReference URI="#ed1"/><xenc:KeyReference URI="#ek2"/></xenc:ReferenceList></xenc:EncryptedKey>"##;
        let parsed: EncryptedKey = deserialize_xml(key_ref_xml).unwrap();
        assert_eq!(
            parsed.reference_list,
            Some(ReferenceList {
                data_references: vec!["#ed1".to_owned()],
                has_unsupported_references: true,
            })
        );
        assert!(matches!(
            parsed.to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "ReferenceList contains unsupported reference elements"
            ))
        ));

        let ext_child_xml = r##"<xenc:ReferenceList xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" xmlns:ext="urn:ext"><xenc:DataReference URI="#ed1"><ext:Extra/></xenc:DataReference></xenc:ReferenceList>"##;
        let ext_parsed: ReferenceList = deserialize_xml(ext_child_xml).unwrap();
        assert_eq!(ext_parsed.data_references, vec!["#ed1"]);
        assert!(ext_parsed.has_unsupported_references);
        assert!(matches!(
            ext_parsed.to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "ReferenceList contains unsupported reference elements"
            ))
        ));

        assert!(matches!(
            deserialize_xml::<ReferenceList>(
                r#"<xenc:ReferenceList xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/>"#
            ),
            Err(ParseError::Xml(_))
        ));
        assert!(matches!(
            deserialize_xml::<ReferenceList>(
                r#"<xenc:ReferenceList xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"><xenc:DataReference/></xenc:ReferenceList>"#
            ),
            Err(ParseError::Xml(ref msg)) if msg.contains("missing field `@URI`")
        ));
        assert!(matches!(
            ReferenceList::default().to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "ReferenceList requires at least one DataReference"
            ))
        ));
    }

    #[test]
    fn test_encrypted_data_ignores_literal_key_info_element() {
        let xml = r##"<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"><key_info/></xenc:EncryptedData>"##;
        let parsed: EncryptedData = deserialize_xml(xml).expect("failed to parse EncryptedData");
        assert!(parsed.key_info.is_none());
    }

    #[test]
    fn test_empty_cipher_value_deserializes() {
        let cv: CipherValue = deserialize_xml(
            r#"<xenc:CipherValue xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/>"#,
        )
        .expect("failed to parse empty CipherValue");
        assert_eq!(cv, CipherValue::default());
        assert_eq!(cv.value, "");
    }

    #[test]
    fn test_encrypted_assertion_key_limit_and_size_hint() {
        let keys_ok = "<xenc:EncryptedKey/>".repeat(MAX_ENCRYPTED_KEYS);
        let ok_xml = format!(
            r#"<saml2:EncryptedAssertion xmlns:saml2="{SAML_ASSERTION_NS}" xmlns:xenc="{XML_ENC_NS}">{keys_ok}</saml2:EncryptedAssertion>"#
        );
        let parsed: EncryptedAssertion = deserialize_xml(&ok_xml).unwrap();
        assert_eq!(parsed.encrypted_keys.len(), MAX_ENCRYPTED_KEYS);
        assert_eq!(parsed.xml_size_hint(), 1024);

        let keys_over = "<xenc:EncryptedKey/>".repeat(MAX_ENCRYPTED_KEYS + 1);
        let over_xml = format!(
            r#"<saml2:EncryptedAssertion xmlns:saml2="{SAML_ASSERTION_NS}" xmlns:xenc="{XML_ENC_NS}">{keys_over}</saml2:EncryptedAssertion>"#
        );
        assert!(matches!(
            deserialize_xml::<EncryptedAssertion>(&over_xml),
            Err(ParseError::Xml(ref msg)) if msg.contains("EncryptedKey")
        ));

        let large = EncryptedAssertion {
            data: Some(EncryptedData {
                cipher_data: Some(CipherData {
                    cipher_value: Some(CipherValue {
                        value: "A".repeat(1024 * 1024),
                    }),
                }),
                ..EncryptedData::default()
            }),
            encrypted_keys: Vec::new(),
        };
        assert_eq!(large.xml_size_hint(), 1024 * 1024);
    }

    #[test]
    fn test_xmlenc_serialization_rejects_missing_required_children() {
        assert!(matches!(
            EncryptedAssertion::default().to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "EncryptedAssertion requires EncryptedData"
            ))
        ));
        assert!(matches!(
            EncryptedData::default().to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "EncryptedData requires CipherData"
            ))
        ));
        assert!(matches!(
            EncryptedKey::default().to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "EncryptedKey requires CipherData"
            ))
        ));
        assert!(matches!(
            CipherData::default().to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "CipherData requires CipherValue"
            ))
        ));

        let ed_missing_cv = EncryptedData {
            cipher_data: Some(CipherData::default()),
            ..EncryptedData::default()
        };
        assert!(matches!(
            ed_missing_cv.to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "CipherData requires CipherValue"
            ))
        ));

        let ea_with_incomplete_key = EncryptedAssertion {
            data: Some(EncryptedData {
                cipher_data: Some(CipherData {
                    cipher_value: Some(CipherValue {
                        value: "AA==".to_owned(),
                    }),
                }),
                ..EncryptedData::default()
            }),
            encrypted_keys: vec![EncryptedKey::default()],
        };
        assert!(matches!(
            ea_with_incomplete_key.to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "EncryptedKey requires CipherData"
            ))
        ));

        let ref_list = ReferenceList {
            data_references: vec!["#ed\t1\n\r".to_owned()],
            has_unsupported_references: false,
        };
        let xml = ref_list.to_xml().unwrap();
        let with_ns = xml.replacen(
            "<xenc:ReferenceList>",
            &format!(r#"<xenc:ReferenceList xmlns:xenc="{XML_ENC_NS}">"#),
            1,
        );
        assert_eq!(
            deserialize_xml::<ReferenceList>(&with_ns).unwrap(),
            ref_list
        );
    }

    #[test]
    fn test_inspect_single_assertion_root() {
        let valid = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Issuer>x</saml:Issuer></saml:Assertion>"#;
        assert!(!inspect_single_assertion_root(valid).unwrap());

        let valid_with_bom = format!("\u{FEFF}{valid}");
        assert!(!inspect_single_assertion_root(&valid_with_bom).unwrap());

        let valid_with_bom_and_decl =
            format!("\u{FEFF}<?xml version=\"1.0\" encoding=\"utf-8\"?>{valid}");
        assert!(!inspect_single_assertion_root(&valid_with_bom_and_decl).unwrap());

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

        assert!(matches!(
            inspect_single_assertion_root(&format!("\u{FEFF}\u{FEFF}{valid}")),
            Err(ParseError::InvalidXmlDeclaration(_))
        ));
        assert!(matches!(
            inspect_single_assertion_root(&format!(
                "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>{valid}"
            )),
            Err(ParseError::InvalidXmlDeclaration(_))
        ));
        assert!(matches!(
            inspect_single_assertion_root(&format!("<?xml version=\"1.1\"?>{valid}")),
            Err(ParseError::InvalidXmlDeclaration(_))
        ));
        assert!(matches!(
            inspect_single_assertion_root(&format!("<!DOCTYPE a>{valid}")),
            Err(ParseError::DtdNotAllowed)
        ));
        assert!(matches!(
            inspect_single_assertion_root(
                r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><!DOCTYPE></saml:Assertion>"#
            ),
            Err(ParseError::DtdNotAllowed)
        ));
        assert!(matches!(
            inspect_single_assertion_root(&format!("{valid}<!-- trailing -->")),
            Err(ParseError::TrailingContent)
        ));
        assert!(matches!(
            inspect_single_assertion_root(&format!("{valid}{valid}")),
            Err(ParseError::TrailingContent)
        ));

        // Valid XML 1.0 prolog PIs are permitted per XML 1.0 §2.8, while trailing PIs remain rejected.
        assert!(!inspect_single_assertion_root(&format!("<?pi?>{valid}")).unwrap());

        for case in [
            "<Assertion/>",
            r#"<saml:Assertion xmlns:saml="urn:evil"/>"#,
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>"#,
        ] {
            assert!(
                matches!(
                    inspect_single_assertion_root(case),
                    Err(ParseError::InvalidValue(_))
                ),
                "expected InvalidValue for: {case}"
            );
        }
        for case in [
            "",
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">"#,
        ] {
            assert!(
                matches!(inspect_single_assertion_root(case), Err(ParseError::Xml(_))),
                "expected Xml error for: {case}"
            );
        }
        for case in [
            "><",
            &format!("<?xml version=\"1.0\"?><?xml version=\"1.0\"?>{valid}"),
            &format!("<!-- before --><?xml version=\"1.0\"?>{valid}"),
            &format!(" <?xml version=\"1.0\"?>{valid}"),
            &format!("<![CDATA[ ]]>{valid}"),
            &format!("&#x20;{valid}"),
        ] {
            assert!(
                matches!(
                    inspect_single_assertion_root(case),
                    Err(ParseError::InvalidXmlDeclaration(_))
                ),
                "expected InvalidXmlDeclaration for: {case}"
            );
        }
        for case in [
            format!("{valid}trailing"),
            format!("{valid}<?pi?>"),
            format!("{valid}<![CDATA[ ]]>"),
            format!("{valid}&#x20;"),
        ] {
            assert!(
                matches!(
                    inspect_single_assertion_root(&case),
                    Err(ParseError::TrailingContent)
                ),
                "expected TrailingContent for: {case}"
            );
        }

        for bad_value in [
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">a\0b</saml:Assertion>",
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">a\u{FFFE}b</saml:Assertion>",
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">a\u{FFFF}b</saml:Assertion>",
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><!-- a--b --></saml:Assertion>"#,
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><!-- trailing ---></saml:Assertion>"#,
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/><!-- a--b -->"#,
        ] {
            assert!(
                matches!(
                    inspect_single_assertion_root(bad_value),
                    Err(ParseError::InvalidValue(_))
                ),
                "expected InvalidValue for: {bad_value:?}"
            );
        }

        for bad_pi in [
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><? ?></saml:Assertion>"#,
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><? foo?></saml:Assertion>"#,
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><??></saml:Assertion>"#,
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><?XML foo?></saml:Assertion>"#,
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/><??>"#,
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/><?XML foo?>"#,
        ] {
            assert!(
                matches!(
                    inspect_single_assertion_root(bad_pi),
                    Err(ParseError::InvalidXmlDeclaration(_))
                ),
                "expected InvalidXmlDeclaration for: {bad_pi:?}"
            );
        }

        // Direct-child <Signature> namespace resolution without NsReader.
        let default_ns_sig = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"/></saml:Assertion>"#;
        assert!(inspect_single_assertion_root(default_ns_sig).unwrap());

        let rebound_sig = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="urn:evil"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/></saml:Assertion>"#;
        assert!(inspect_single_assertion_root(rebound_sig).unwrap());

        let shadowed_sig = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Signature xmlns:ds="urn:evil"/></saml:Assertion>"#;
        assert!(!inspect_single_assertion_root(shadowed_sig).unwrap());

        let default_unbound_sig = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns="http://www.w3.org/2000/09/xmldsig#"><Signature xmlns=""/></saml:Assertion>"#;
        assert!(!inspect_single_assertion_root(default_unbound_sig).unwrap());

        let unbound_prefix_sig = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><other:Signature/></saml:Assertion>"#;
        assert!(matches!(
            inspect_single_assertion_root(unbound_prefix_sig),
            Err(ParseError::InvalidValue(_))
        ));

        let wrong_prefix_sig = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:other="urn:other"><other:Signature/></saml:Assertion>"#;
        assert!(!inspect_single_assertion_root(wrong_prefix_sig).unwrap());

        let inherited_default_ns_sig = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns="http://www.w3.org/2000/09/xmldsig#"><Signature/></saml:Assertion>"#;
        assert!(
            inspect_single_assertion_root(inherited_default_ns_sig)
                .expect("inherited default xmlns Signature should succeed")
        );

        let sibling_no_leak = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="urn:evil"><Other xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/><ds:Signature/></saml:Assertion>"#;
        assert!(
            !inspect_single_assertion_root(sibling_no_leak)
                .expect("sibling xmlns binding must not leak")
        );

        let shadowed_then_inherited = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Signature xmlns:ds="urn:evil"/><ds:Signature/></saml:Assertion>"#;
        assert!(
            inspect_single_assertion_root(shadowed_then_inherited)
                .expect("shadowed sibling must not clear root binding")
        );

        let char_ref_dsig = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig&#x23;"><ds:Signature/></saml:Assertion>"#;
        assert!(
            inspect_single_assertion_root(char_ref_dsig)
                .expect("character-ref-escaped XMLDSig URI should match")
        );

        // Depth limit (128 accepted, 129 and 65_536 rejected without u16 wraparound).
        let depth_128 = format!(
            r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}">{}{}</saml:Assertion>"#,
            "<a>".repeat(DEFAULT_MAX_XML_DEPTH - 1),
            "</a>".repeat(DEFAULT_MAX_XML_DEPTH - 1),
        );
        assert!(!inspect_single_assertion_root(&depth_128).unwrap());

        let depth_129 = format!(
            r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}">{}</saml:Assertion>"#,
            "<a>".repeat(DEFAULT_MAX_XML_DEPTH),
        );
        assert!(matches!(
            inspect_single_assertion_root(&depth_129),
            Err(ParseError::MaxDepthExceeded {
                max: DEFAULT_MAX_XML_DEPTH
            })
        ));

        let depth_65536 = format!(
            r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}">{}</saml:Assertion>"#,
            "<a>".repeat(65_535),
        );
        assert!(matches!(
            inspect_single_assertion_root(&depth_65536),
            Err(ParseError::MaxDepthExceeded {
                max: DEFAULT_MAX_XML_DEPTH
            })
        ));

        // Nested in-scope namespace declarations exceeding 1024 are rejected.
        let mut nested_ns = format!(r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}">"#);
        for level in 0..5 {
            nested_ns.push_str("<a");
            for i in 0..250 {
                nested_ns.push_str(&format!(r#" xmlns:p{level}_{i}="urn:example:{level}:{i}""#));
            }
            nested_ns.push('>');
        }
        for _ in 0..5 {
            nested_ns.push_str("</a>");
        }
        nested_ns.push_str("</saml:Assertion>");
        assert!(matches!(
            inspect_single_assertion_root(&nested_ns),
            Err(ParseError::InvalidValue(_))
        ));

        // Disallowed character and unknown entity references are rejected.
        for bad_ref in ["&#x1;", "&unknown;"] {
            let body = format!(
                r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}">{bad_ref}</saml:Assertion>"#
            );
            assert!(matches!(
                inspect_single_assertion_root(&body),
                Err(ParseError::InvalidValue(_))
            ));
            let attr =
                format!(r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}" ID="{bad_ref}"/>"#);
            assert!(matches!(
                inspect_single_assertion_root(&attr),
                Err(ParseError::InvalidValue(_))
            ));
        }

        // Malformed PI targets are rejected (including non-ASCII non-NCName and bad start chars).
        for pi in [
            "<?pi=1?>",
            "<?pi\u{00A0}x?>",
            "<?pi©x?>",
            "<?xml\u{00A0}x?>",
            "<?1pi?>",
            "<?-pi?>",
            "<?.pi?>",
        ] {
            let bad_pi = format!(
                r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}">{pi}</saml:Assertion>"#
            );
            assert!(
                matches!(
                    inspect_single_assertion_root(&bad_pi),
                    Err(ParseError::InvalidXmlDeclaration(_))
                ),
                "expected InvalidXmlDeclaration for {pi}"
            );
        }

        // Reserved `xmlns` bindings and `depth >= 1` empty-prefix/empty-URI declarations are rejected.
        for bad in [
            format!(r#"<xmlns:Assertion xmlns:xmlns="{SAML_ASSERTION_NS}"/>"#),
            format!(r#"<xml:Assertion xmlns:xml="{SAML_ASSERTION_NS}"/>"#),
            format!(
                r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}"><xmlns:Signature xmlns:xmlns="{XML_DSIG_NS}"/></saml:Assertion>"#
            ),
            format!(
                r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}"><xml:Signature xmlns:xml="{XML_DSIG_NS}"/></saml:Assertion>"#
            ),
            format!(
                r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}" xmlns:a="http://www.w3.org/XML/1998/namespace"/>"#
            ),
            format!(
                r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}" xmlns:b="http://www.w3.org/2000/xmlns/"/>"#
            ),
            format!(
                r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}"><other xmlns:p=""/></saml:Assertion>"#
            ),
            format!(
                r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}"><other xmlns:="urn:example"/></saml:Assertion>"#
            ),
            format!(
                r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}"><ds:Signature xmlns:ds="{XML_DSIG_NS}"/><ds:Signature xmlns:ds=""/></saml:Assertion>"#
            ),
            format!(r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}">a]]>b</saml:Assertion>"#),
            format!(r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}"/>]]>"#),
            format!(
                r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}"><:Signature/></saml:Assertion>"#
            ),
            format!(
                r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}"><Signature:/></saml:Assertion>"#
            ),
            format!(
                r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}"><a:b:Signature/></saml:Assertion>"#
            ),
        ] {
            assert!(
                matches!(
                    inspect_single_assertion_root(&bad),
                    Err(ParseError::InvalidValue(_))
                ),
                "expected InvalidValue for {bad}"
            );
        }
    }

    #[test]
    fn test_inspect_single_assertion_root_many_shared_prefix_xmlns() {
        let base = "a".repeat(64);
        let mut xml = format!(
            r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}" xmlns:{base}_miss="urn:other""#
        );
        for i in 0..254 {
            xml.push_str(&format!(r#" xmlns:{base}_{i}="{XML_DSIG_NS}""#));
        }
        xml.push('>');
        for _ in 0..1_000 {
            xml.push_str(&format!("<{base}_miss:Signature/>"));
        }
        xml.push_str("</saml:Assertion>");
        assert!(!inspect_single_assertion_root(&xml).unwrap());

        let hit = xml.replace(
            "</saml:Assertion>",
            &format!("<{base}_253:Signature/></saml:Assertion>"),
        );
        assert!(inspect_single_assertion_root(&hit).unwrap());
    }

    #[test]
    fn test_inspect_single_assertion_root_node_limit() {
        let open = format!(r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}">"#);
        let close = "</saml:Assertion>";
        let limit = DEFAULT_MAX_XML_NODES as usize;

        let mut at_limit = String::with_capacity(open.len() + close.len() + (limit - 1) * 4);
        at_limit.push_str(&open);
        for _ in 1..limit {
            at_limit.push_str("<a/>");
        }
        at_limit.push_str(close);
        assert!(
            !inspect_single_assertion_root(&at_limit)
                .expect("exactly DEFAULT_MAX_XML_NODES elements should be accepted")
        );

        let mut over_limit = String::with_capacity(open.len() + close.len() + limit * 4);
        over_limit.push_str(&open);
        for _ in 0..limit {
            over_limit.push_str("<a/>");
        }
        over_limit.push_str(close);
        let res = inspect_single_assertion_root(&over_limit);
        assert!(
            matches!(
                res,
                Err(ParseError::MaxNodesExceeded {
                    max: DEFAULT_MAX_XML_NODES
                })
            ),
            "expected MaxNodesExceeded for {limit} child elements, got {res:?}"
        );
    }

    #[test]
    fn test_inspect_single_assertion_root_with_limits() {
        let single = format!(r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}"/>"#);
        let depth_three = format!(
            r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}"><a><b/></a></saml:Assertion>"#
        );
        let three_nodes_flat = format!(
            r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}"><a/><b/></saml:Assertion>"#
        );

        // Zero limits reject the root element cleanly without underflow.
        assert!(matches!(
            inspect_single_assertion_root_with_limits(&single, 1, 0),
            Err(ParseError::MaxNodesExceeded { max: 0 })
        ));
        assert!(matches!(
            inspect_single_assertion_root_with_limits(&single, 0, 1),
            Err(ParseError::MaxDepthExceeded { max: 0 })
        ));

        // Exact limits accept.
        assert!(!inspect_single_assertion_root_with_limits(&single, 1, 1).unwrap());
        assert!(!inspect_single_assertion_root_with_limits(&depth_three, 3, 3).unwrap());
        assert!(!inspect_single_assertion_root_with_limits(&three_nodes_flat, 2, 3).unwrap());

        // Tighter depth limit rejects with MaxDepthExceeded.
        assert!(matches!(
            inspect_single_assertion_root_with_limits(&depth_three, 2, 10),
            Err(ParseError::MaxDepthExceeded { max: 2 })
        ));

        // Tighter node limit rejects with MaxNodesExceeded.
        assert!(matches!(
            inspect_single_assertion_root_with_limits(&three_nodes_flat, 10, 2),
            Err(ParseError::MaxNodesExceeded { max: 2 })
        ));
    }

    mod props {
        use hegel::TestCase;
        use hegel::generators as gs;
        use samael_core::ns::{SAML_ASSERTION_NS, XML_DSIG_NS};
        use samael_core::traits::ParseError;

        use super::inspect_single_assertion_root;
        use crate::test::props::draw_xml_like_string;

        const PREFIXES: &[&str] = &["", "ds", "sig"];
        const OTHER_NS: &str = "urn:other";

        const EXTRA_XML_TOKENS: &[&str] = &[
            "ds",
            "sig",
            "saml",
            "xml",
            "Assertion",
            "Signature",
            "Other",
            SAML_ASSERTION_NS,
            XML_DSIG_NS,
            OTHER_NS,
        ];

        const ROOT_BINDINGS: &[RootBinding] =
            &[RootBinding::None, RootBinding::Dsig, RootBinding::Other];

        #[derive(Clone, Copy, Debug)]
        enum RootBinding {
            None,
            Dsig,
            Other,
        }

        impl RootBinding {
            fn uri(self) -> Option<&'static str> {
                match self {
                    Self::None => None,
                    Self::Dsig => Some(XML_DSIG_NS),
                    Self::Other => Some(OTHER_NS),
                }
            }
        }

        #[derive(Clone, Copy, Debug)]
        enum ChildBinding {
            Inherit,
            Dsig,
            Other,
            Unbind,
        }

        #[derive(Clone, Debug)]
        struct ChildSpec {
            is_signature: bool,
            prefix: &'static str,
            binding: ChildBinding,
            self_closing: bool,
            nested_sig: bool,
        }

        fn draw_child_spec(tc: &TestCase) -> ChildSpec {
            let is_signature = tc.draw_silent(gs::booleans());
            let prefix = tc.draw_silent(gs::sampled_from(PREFIXES));
            let bind_tag = tc.draw_silent(gs::integers::<u8>().min_value(0).max_value(3));
            let self_closing = tc.draw_silent(gs::booleans());
            let nested_sig = tc.draw_silent(gs::booleans());
            // XML Namespaces 1.0 forbids `xmlns:p=""` on prefixed bindings.
            let binding = match bind_tag {
                0 => ChildBinding::Inherit,
                1 => ChildBinding::Dsig,
                2 => ChildBinding::Other,
                _ if prefix.is_empty() => ChildBinding::Unbind,
                _ => ChildBinding::Other,
            };
            ChildSpec {
                is_signature,
                prefix,
                binding,
                self_closing,
                nested_sig,
            }
        }

        #[hegel::test]
        fn inspect_single_assertion_root_no_panic_utf8(tc: TestCase) {
            let input = tc.draw(gs::text().max_size(128));
            let _ = inspect_single_assertion_root(&input);
        }

        #[hegel::test]
        fn inspect_single_assertion_root_no_panic_xml_like(tc: TestCase) {
            let input = draw_xml_like_string(&tc, EXTRA_XML_TOKENS);
            tc.note(&format!("{input:?}"));
            let _ = inspect_single_assertion_root(&input);
        }

        #[hegel::test]
        fn inspect_single_assertion_root_structural_oracle(tc: TestCase) {
            let root_prefixed = tc.draw(gs::booleans());
            let root_default = tc.draw(gs::sampled_from(ROOT_BINDINGS));
            let root_ds = tc.draw(gs::sampled_from(ROOT_BINDINGS));
            let root_sig = tc.draw(gs::sampled_from(ROOT_BINDINGS));
            let child_count = tc.draw(gs::integers::<usize>().min_value(0).max_value(12));
            let children: Vec<ChildSpec> = (0..child_count).map(|_| draw_child_spec(&tc)).collect();

            let (root_tag, effective_default) = if root_prefixed {
                ("saml:Assertion", root_default.uri())
            } else {
                ("Assertion", Some(SAML_ASSERTION_NS))
            };

            let mut xml = format!("<{root_tag}");
            if root_prefixed {
                xml.push_str(&format!(r#" xmlns:saml="{SAML_ASSERTION_NS}""#));
                if let Some(uri) = effective_default {
                    xml.push_str(&format!(r#" xmlns="{uri}""#));
                }
            } else {
                xml.push_str(&format!(r#" xmlns="{SAML_ASSERTION_NS}""#));
            }
            if let Some(uri) = root_ds.uri() {
                xml.push_str(&format!(r#" xmlns:ds="{uri}""#));
            }
            if let Some(uri) = root_sig.uri() {
                xml.push_str(&format!(r#" xmlns:sig="{uri}""#));
            }
            xml.push('>');

            let mut expected_has_sig = false;
            let mut has_unbound_prefix = false;
            for child in &children {
                let local = if child.is_signature {
                    "Signature"
                } else {
                    "Other"
                };
                let qname = if child.prefix.is_empty() {
                    local.to_owned()
                } else {
                    format!("{}:{local}", child.prefix)
                };

                xml.push('<');
                xml.push_str(&qname);
                let (declared, resolved) = match child.binding {
                    ChildBinding::Inherit => {
                        let inherited = match child.prefix {
                            "" => effective_default,
                            "ds" => root_ds.uri(),
                            _ => root_sig.uri(),
                        };
                        (None, inherited)
                    }
                    ChildBinding::Dsig => (Some(XML_DSIG_NS), Some(XML_DSIG_NS)),
                    ChildBinding::Other => (Some(OTHER_NS), Some(OTHER_NS)),
                    ChildBinding::Unbind => (Some(""), None),
                };
                if let Some(uri) = declared {
                    if child.prefix.is_empty() {
                        xml.push_str(&format!(r#" xmlns="{uri}""#));
                    } else {
                        xml.push_str(&format!(r#" xmlns:{}="{uri}""#, child.prefix));
                    }
                }
                if !child.prefix.is_empty() && resolved.is_none() {
                    has_unbound_prefix = true;
                }
                if child.is_signature && resolved == Some(XML_DSIG_NS) {
                    expected_has_sig = true;
                }

                if child.self_closing {
                    xml.push_str("/>");
                } else {
                    xml.push('>');
                    if child.nested_sig {
                        xml.push_str(&format!(r#"<ds:Signature xmlns:ds="{XML_DSIG_NS}"/>"#));
                    }
                    xml.push_str("</");
                    xml.push_str(&qname);
                    xml.push('>');
                }
            }

            xml.push_str(&format!("</{root_tag}>"));

            let actual = inspect_single_assertion_root(&xml);
            if has_unbound_prefix {
                assert!(
                    matches!(actual, Err(ParseError::InvalidValue(_))),
                    "expected InvalidValue for unbound prefix in xml: {xml}, got {actual:?}"
                );
            } else {
                assert_eq!(
                    actual.unwrap_or_else(|err| panic!("unexpected error for {xml}: {err}")),
                    expected_has_sig,
                    "xml: {xml}"
                );
            }
        }
    }
}
