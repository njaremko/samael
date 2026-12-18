use std::collections::HashSet;
use std::io::Write;

use quick_xml::Reader;
use quick_xml::events::{BytesEnd, BytesStart, Event};
use samael_core::impl_xml_struct_deserialize;
use samael_core::key_info::KeyInfo;
use samael_core::ns::{
    DEFAULT_MAX_XML_DEPTH, DEFAULT_MAX_XML_NODES, SAML_ASSERTION_NS, XML_DSIG_NS, XML_ENC_NS,
    XML_ENC11_NS,
};
use samael_core::signature::DigestMethod;
use samael_core::traits::{
    AttrScratch, ParseError, ToXml, XmlWriteError, XmlWriter, find_subslice, is_doctype_read_error,
    is_invalid_xml_comment, is_xml_whitespace, prepare_xml_str, push_opt_attr,
    validate_xml_general_ref, validate_xml_pi, visit_valid_start_tag_attrs, write_all, write_opt,
    write_text_element, write_text_elements,
};
use serde::Deserialize;

use crate::EncryptedKeyInfo;

const NAME: &str = "saml2:EncryptedAssertion";
const SCHEMA: (&str, &str) = ("xmlns:saml2", SAML_ASSERTION_NS);
const XMLENC_SCHEMA: (&str, &str) = ("xmlns:xenc", XML_ENC_NS);
const XMLENC11_SCHEMA: (&str, &str) = ("xmlns:xenc11", XML_ENC11_NS);

/// Maximum number of `<xenc:EncryptedKey>` candidates accepted per `<saml2:EncryptedAssertion>`.
pub const MAX_ENCRYPTED_KEYS: usize = 8;

fn cipher_method_pair<'a>(
    cipher_data: Option<&'a CipherData>,
    encryption_method: Option<&'a EncryptionMethod>,
) -> Option<(&'a CipherValue, &'a str)> {
    cipher_data
        .zip(encryption_method)
        .and_then(|(cd, em)| cd.cipher_value.as_ref().zip(em.algorithm.as_deref()))
}

fn encrypted_key_pair(key: &EncryptedKey) -> Option<(&CipherValue, &str)> {
    cipher_method_pair(key.cipher_data.as_ref(), key.encryption_method.as_ref())
}

// Only consumed inside `visit_valid_start_tag_attrs`'s `on_xmlns` callback, which runs only
// after `visit_valid_start_tag_attrs` validates `tag.name()` as a UTF-8 QName (no leading,
// trailing, or multiple colons).
fn split_qname(name: &[u8]) -> (Option<&[u8]>, &[u8]) {
    match name.iter().position(|&b| b == b':') {
        Some(idx) => (Some(&name[..idx]), &name[idx + 1..]),
        None => (None, name),
    }
}

fn ensure_inside_root(root_closed: bool, at_root_level: bool) -> Result<(), ParseError> {
    if root_closed {
        Err(ParseError::TrailingContent)
    } else if at_root_level {
        Err(ParseError::InvalidValue(
            "unexpected node outside root element".to_owned(),
        ))
    } else {
        Ok(())
    }
}

/// Validates that `xml` contains exactly one SAML 2.0 `<Assertion>` root element
/// with a valid XML 1.0 UTF-8 prolog (after stripping at most one leading UTF-8 BOM),
/// no DTD, no duplicate or misplaced XML declaration, no trailing comment, and no
/// non-whitespace text, PI, CDATA, or entity reference at depth 0.
///
/// Returns `Ok(true)` if and only if the root `<Assertion>` contains a direct-child
/// `<Signature>` element in the XML Digital Signature namespace.
#[doc(hidden)]
pub fn inspect_single_assertion_root(xml: &str) -> Result<bool, ParseError> {
    inspect_single_assertion_root_with_limits(xml, DEFAULT_MAX_XML_DEPTH, DEFAULT_MAX_XML_NODES)
}

/// Like [`inspect_single_assertion_root`], enforcing caller-supplied maximum
/// element nesting depth (`max_depth`) and total element count (`max_nodes`).
#[doc(hidden)]
pub fn inspect_single_assertion_root_with_limits(
    xml: &str,
    max_depth: usize,
    max_nodes: u32,
) -> Result<bool, ParseError> {
    let input = prepare_xml_str(xml)?;

    let mut reader = Reader::from_str(input);
    let mut root_seen = false;
    let mut root_closed = false;
    let mut decl_seen = false;
    let mut seen_before_root = false;
    let mut has_signature = false;
    let mut elem_count: u32 = 0;
    let mut dsig_prefixes: HashSet<Vec<u8>> = HashSet::new();
    let mut xmlns_stack: Vec<usize> = Vec::new();
    let mut in_scope_xmlns = 0usize;
    let mut scratch = AttrScratch::default();

    loop {
        let prev_pos = reader.buffer_position() as usize;
        let event = reader.read_event().map_err(|err| {
            if is_doctype_read_error(input, prev_pos, &err) {
                ParseError::DtdNotAllowed
            } else {
                ParseError::InvalidValue(err.to_string())
            }
        })?;
        let is_empty = matches!(event, Event::Empty(_));
        match event {
            Event::Decl(_) => {
                if root_closed {
                    return Err(ParseError::TrailingContent);
                }
                if root_seen || decl_seen || seen_before_root {
                    return Err(ParseError::InvalidXmlDeclaration(
                        "duplicate or misplaced XML declaration".to_owned(),
                    ));
                }
                decl_seen = true;
            }
            Event::DocType(_) => return Err(ParseError::DtdNotAllowed),
            Event::Start(tag) | Event::Empty(tag) => {
                if elem_count >= max_nodes {
                    return Err(ParseError::MaxNodesExceeded { max: max_nodes });
                }
                elem_count += 1;
                if root_closed {
                    return Err(ParseError::TrailingContent);
                }
                let depth = xmlns_stack.len();
                if depth >= max_depth {
                    return Err(ParseError::MaxDepthExceeded { max: max_depth });
                }
                let tag_name = tag.name();
                let (raw_prefix, raw_local) = split_qname(tag_name.as_ref());
                let prefix_key = raw_prefix.unwrap_or(b"");
                let is_root = !root_seen;
                let is_assertion_local = is_root && raw_local == b"Assertion";
                let check_sig = depth == 1 && !has_signature && raw_local == b"Signature";
                let mut is_saml_assertion = false;
                let mut own_sig_binding = None;
                let (_, own) = visit_valid_start_tag_attrs(
                    &tag,
                    in_scope_xmlns,
                    &mut scratch,
                    |xmlns_prefix, uri| {
                        let key = xmlns_prefix.unwrap_or("").as_bytes();
                        if is_assertion_local {
                            if key == prefix_key && uri == SAML_ASSERTION_NS {
                                is_saml_assertion = true;
                            }
                            if !is_empty && uri == XML_DSIG_NS {
                                dsig_prefixes.insert(key.to_vec());
                            }
                        } else if check_sig && key == prefix_key {
                            own_sig_binding = Some(uri == XML_DSIG_NS);
                        }
                        Ok(())
                    },
                    |_, _, _| Ok(()),
                )?;
                if is_root {
                    if !is_saml_assertion {
                        return Err(ParseError::InvalidValue(
                            "root element must be a SAML 2.0 Assertion".to_owned(),
                        ));
                    }
                    root_seen = true;
                    if is_empty {
                        root_closed = true;
                    }
                } else if check_sig
                    && own_sig_binding.unwrap_or_else(|| dsig_prefixes.contains(prefix_key))
                {
                    has_signature = true;
                }
                if !is_empty {
                    xmlns_stack.push(own);
                    in_scope_xmlns += own;
                }
            }
            Event::End(_) => {
                let Some(own) = xmlns_stack.pop() else {
                    return Err(if root_closed {
                        ParseError::TrailingContent
                    } else {
                        ParseError::InvalidValue("unexpected closing XML tag".to_owned())
                    });
                };
                in_scope_xmlns -= own;
                if xmlns_stack.is_empty() {
                    root_closed = true;
                }
            }
            Event::Text(text) => {
                if find_subslice(text.as_ref(), b"]]>").is_some() {
                    return Err(ParseError::InvalidValue(
                        "literal ']]>' is not allowed in XML text".to_owned(),
                    ));
                }
                if xmlns_stack.is_empty() {
                    if !is_xml_whitespace(text.as_ref()) {
                        return Err(if root_closed {
                            ParseError::TrailingContent
                        } else {
                            ParseError::InvalidValue(
                                "unexpected text before root element".to_owned(),
                            )
                        });
                    }
                    seen_before_root = true;
                }
            }
            Event::Comment(comment) => {
                if is_invalid_xml_comment(comment.as_ref()) {
                    return Err(ParseError::InvalidValue(
                        "invalid '--' or trailing '-' in XML comment".to_owned(),
                    ));
                }
                if !root_seen {
                    seen_before_root = true;
                } else if root_closed {
                    return Err(ParseError::TrailingContent);
                }
            }
            Event::PI(pi) => {
                validate_xml_pi(pi.as_ref())?;
                ensure_inside_root(root_closed, xmlns_stack.is_empty())?;
            }
            Event::GeneralRef(r) => {
                ensure_inside_root(root_closed, xmlns_stack.is_empty())?;
                validate_xml_general_ref(r.as_ref())?;
            }
            Event::CData(_) => {
                ensure_inside_root(root_closed, xmlns_stack.is_empty())?;
            }
            Event::Eof => {
                return if root_seen && root_closed && xmlns_stack.is_empty() {
                    Ok(has_signature)
                } else {
                    Err(ParseError::InvalidValue(
                        "expected a complete SAML 2.0 Assertion root element".to_owned(),
                    ))
                };
            }
        }
    }
}

/// SAML 2.0 `<saml2:EncryptedAssertion>` element wrapping an encrypted assertion and transport keys.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct EncryptedAssertion {
    /// Encrypted assertion payload (`<xenc:EncryptedData>`).
    pub data: Option<EncryptedData>,
    /// Sibling `<xenc:EncryptedKey>` elements carrying the wrapped content encryption key.
    pub encrypted_key: Vec<EncryptedKey>,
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
            "EncryptedKey" => encrypted_key [max = MAX_ENCRYPTED_KEYS],
        }
    }
}

impl EncryptedAssertion {
    /// Returns the [`CipherValue`] and encryption algorithm URI of the first encrypted key that has both, checking inline keys before siblings.
    #[must_use]
    pub fn encrypted_key_info(&self) -> Option<(&CipherValue, &str)> {
        self.data
            .as_ref()
            .and_then(|ed| ed.key_info())
            .or_else(|| self.encrypted_key.iter().find_map(encrypted_key_pair))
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
            .and_then(|em| em.algorithm.as_deref())
    }
}

impl ToXml for EncryptedAssertion {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NAME);
        root.push_attribute(SCHEMA);

        writer.inner_mut().write_event(Event::Start(root))?;
        write_opt(writer, self.data.as_ref())?;
        write_all(writer, &self.encrypted_key)?;
        writer
            .inner_mut()
            .write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }

    fn xml_size_hint(&self) -> usize {
        self.data
            .as_ref()
            .and_then(|d| d.cipher_data.as_ref())
            .and_then(|c| c.cipher_value.as_ref())
            .map_or(0, |v| v.value.len())
            .saturating_add(1024)
            .clamp(512, 1024 * 1024)
    }
}

const ED_NAME: &str = "xenc:EncryptedData";

/// XML-Enc `<xenc:EncryptedData>` element containing encrypted assertion data.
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
    pub fn key_info(&self) -> Option<(&CipherValue, &str)> {
        self.key_info
            .as_ref()
            .and_then(|k| k.encrypted_key.iter().find_map(encrypted_key_pair))
    }

    /// Returns this element's [`CipherValue`] and content encryption algorithm URI, if both are present.
    #[must_use]
    pub fn value_info(&self) -> Option<(&CipherValue, &str)> {
        cipher_method_pair(self.cipher_data.as_ref(), self.encryption_method.as_ref())
    }
}

impl ToXml for EncryptedData {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(ED_NAME);
        root.push_attribute(XMLENC_SCHEMA);
        push_opt_attr(&mut root, "Id", self.id.as_deref());
        push_opt_attr(&mut root, "Type", self.ty.as_deref());

        writer.inner_mut().write_event(Event::Start(root))?;
        write_opt(writer, self.encryption_method.as_ref())?;
        write_opt(writer, self.key_info.as_ref())?;
        write_opt(writer, self.cipher_data.as_ref())?;
        writer
            .inner_mut()
            .write_event(Event::End(BytesEnd::new(ED_NAME)))?;
        Ok(())
    }
}

const MGF_NAME: &str = "xenc11:MGF";

/// XML-Enc 1.1 `<xenc11:MGF>` element specifying the RSA-OAEP mask generation function.
#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Mgf {
    /// Mask generation function algorithm URI (`Algorithm`).
    #[serde(rename = "@Algorithm")]
    pub algorithm: String,
}

impl ToXml for Mgf {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(MGF_NAME);
        root.push_attribute(XMLENC11_SCHEMA);
        root.push_attribute(("Algorithm", self.algorithm.as_str()));
        writer.inner_mut().write_event(Event::Empty(root))?;
        Ok(())
    }
}

const EM_NAME: &str = "xenc:EncryptionMethod";
const OAEP_PARAMS_NAME: &str = "xenc:OAEPparams";

/// XML-Enc `<xenc:EncryptionMethod>` element describing an encryption algorithm and parameters.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct EncryptionMethod {
    /// Encryption algorithm URI (`Algorithm`).
    #[serde(rename = "@Algorithm")]
    pub algorithm: Option<String>,
    /// Digest algorithm used with RSA-OAEP key transport (`<ds:DigestMethod>`).
    #[serde(rename = "DigestMethod")]
    pub digest_method: Option<DigestMethod>,
    /// Optional base64-encoded RSA-OAEP encoding parameters (`<xenc:OAEPparams>`).
    #[serde(rename = "OAEPparams")]
    pub oaep_params: Option<String>,
    /// Optional XML-Enc 1.1 mask generation function for RSA-OAEP (`<xenc11:MGF>`).
    #[serde(rename = "MGF")]
    pub mgf: Option<Mgf>,
}

impl ToXml for EncryptionMethod {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(EM_NAME);
        root.push_attribute(XMLENC_SCHEMA);
        if self.digest_method.is_some() {
            root.push_attribute(("xmlns:ds", XML_DSIG_NS));
        }
        push_opt_attr(&mut root, "Algorithm", self.algorithm.as_deref());

        writer.inner_mut().write_event(Event::Start(root))?;

        // XML-Enc XSD EncryptionMethodType order: KeySize?, xenc:OAEPparams?, ##other*.
        write_text_elements(
            writer.inner_mut(),
            OAEP_PARAMS_NAME,
            self.oaep_params.as_slice(),
        )?;
        write_opt(writer, self.digest_method.as_ref())?;
        write_opt(writer, self.mgf.as_ref())?;

        writer
            .inner_mut()
            .write_event(Event::End(BytesEnd::new(EM_NAME)))?;
        Ok(())
    }
}

const CD_NAME: &str = "xenc:CipherData";

/// XML-Enc `<xenc:CipherData>` element encapsulating inline encrypted octets.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct CipherData {
    /// Base64-encoded ciphertext element (`<xenc:CipherValue>`).
    #[serde(rename = "CipherValue")]
    pub cipher_value: Option<CipherValue>,
}

impl ToXml for CipherData {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(CD_NAME);
        root.push_attribute(XMLENC_SCHEMA);

        writer.inner_mut().write_event(Event::Start(root))?;
        write_opt(writer, self.cipher_value.as_ref())?;
        writer
            .inner_mut()
            .write_event(Event::End(BytesEnd::new(CD_NAME)))?;
        Ok(())
    }
}

const CV_NAME: &str = "xenc:CipherValue";

/// XML-Enc `<xenc:CipherValue>` element holding base64-encoded ciphertext.
#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct CipherValue {
    /// Base64-encoded ciphertext string from the element's text content.
    #[serde(rename = "$value", default)]
    pub value: String,
}

impl ToXml for CipherValue {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        write_text_element(writer.inner_mut(), CV_NAME, &self.value)
    }
}

const EK_NAME: &str = "xenc:EncryptedKey";

/// XML-Enc `<xenc:EncryptedKey>` element transporting a wrapped encryption key.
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
}

impl ToXml for EncryptedKey {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(EK_NAME);
        root.push_attribute(XMLENC_SCHEMA);
        push_opt_attr(&mut root, "Id", self.id.as_deref());
        push_opt_attr(&mut root, "Recipient", self.recipient.as_deref());

        writer.inner_mut().write_event(Event::Start(root))?;
        write_opt(writer, self.encryption_method.as_ref())?;
        write_opt(writer, self.key_info.as_ref())?;
        write_opt(writer, self.cipher_data.as_ref())?;
        writer
            .inner_mut()
            .write_event(Event::End(BytesEnd::new(EK_NAME)))?;
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use samael_core::algorithms::{AlgorithmUri, DigestAlgorithm};
    use samael_core::traits::{assert_strict_namespaces, deserialize_xml};

    use super::*;
    use crate::Response;

    #[test]
    fn test_encrypted_assertion_key_info() {
        let response_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test_vectors/response_encrypted.xml",
        ));
        let response: Response = response_xml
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
  </xenc:EncryptedKey>
  <xenc:EncryptedKey Id="k2">
    <xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/>
    <xenc:CipherData><xenc:CipherValue>CCCC</xenc:CipherValue></xenc:CipherData>
  </xenc:EncryptedKey>
</saml2:EncryptedAssertion>
"##;
        let parsed: EncryptedAssertion =
            deserialize_xml(xml).expect("failed to parse EncryptedAssertion");
        assert_eq!(parsed.encrypted_key.len(), 2);
        let em = parsed.encrypted_key[0].encryption_method.as_ref().unwrap();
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
        let mgf_pos = serialized.find("xenc11:MGF").expect("missing xenc11:MGF");
        assert!(
            oaep_pos < digest_pos && digest_pos < mgf_pos,
            "xenc:OAEPparams must precede ds:DigestMethod and xenc11:MGF per XML-Enc XSD"
        );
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
        assert_eq!(interleaved.encrypted_key.len(), 2);
        assert_eq!(interleaved.encrypted_key[0].id.as_deref(), Some("k1"));
        assert_eq!(interleaved.encrypted_key[1].id.as_deref(), Some("k2"));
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
        assert_eq!(cv.value, "");
    }

    #[test]
    fn test_encrypted_assertion_key_limit_and_size_hint() {
        let keys_ok = "<xenc:EncryptedKey/>".repeat(MAX_ENCRYPTED_KEYS);
        let ok_xml = format!(
            r#"<saml2:EncryptedAssertion xmlns:saml2="{SAML_ASSERTION_NS}" xmlns:xenc="{XML_ENC_NS}">{keys_ok}</saml2:EncryptedAssertion>"#
        );
        let parsed: EncryptedAssertion = deserialize_xml(&ok_xml).unwrap();
        assert_eq!(parsed.encrypted_key.len(), MAX_ENCRYPTED_KEYS);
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
            encrypted_key: Vec::new(),
        };
        assert_eq!(large.xml_size_hint(), 1024 * 1024);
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

        for case in [
            "",
            "<Assertion/>",
            r#"<saml:Assertion xmlns:saml="urn:evil"/>"#,
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>"#,
            &format!("<?pi?>{valid}"),
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">"#,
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

        let wrong_prefix_sig = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><other:Signature/></saml:Assertion>"#;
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
        let mut xml = format!(r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}""#);
        for i in 0..255 {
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
            &format!("<{base}_254:Signature/></saml:Assertion>"),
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

    mod proptests {
        use proptest::prelude::*;
        use samael_core::ns::{SAML_ASSERTION_NS, XML_DSIG_NS};

        use super::inspect_single_assertion_root;
        use crate::test::proptests::{prop_config, xml_like_string};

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

        fn root_binding_strategy() -> impl Strategy<Value = RootBinding> {
            prop_oneof![
                Just(RootBinding::None),
                Just(RootBinding::Dsig),
                Just(RootBinding::Other),
            ]
        }

        fn child_spec_strategy() -> impl Strategy<Value = ChildSpec> {
            (
                any::<bool>(),
                prop::sample::select(PREFIXES),
                0u8..4u8,
                any::<bool>(),
                any::<bool>(),
            )
                .prop_map(
                    |(is_signature, prefix, bind_tag, self_closing, nested_sig)| {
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
                    },
                )
        }

        proptest! {
            #![proptest_config(prop_config(96))]

            #[test]
            fn inspect_single_assertion_root_no_panic_utf8(
                chars in prop::collection::vec(any::<char>(), 0..=128)
            ) {
                let input: String = chars.into_iter().collect();
                let _ = inspect_single_assertion_root(&input);
            }

            #[test]
            fn inspect_single_assertion_root_no_panic_xml_like(
                input in xml_like_string(EXTRA_XML_TOKENS),
            ) {
                let _ = inspect_single_assertion_root(&input);
            }
        }

        proptest! {
            #![proptest_config(prop_config(128))]

            #[test]
            fn inspect_single_assertion_root_structural_oracle(
                root_prefixed in any::<bool>(),
                root_default in root_binding_strategy(),
                root_ds in root_binding_strategy(),
                root_sig in root_binding_strategy(),
                children in prop::collection::vec(child_spec_strategy(), 0..=8),
            ) {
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
                for child in &children {
                    let local = if child.is_signature { "Signature" } else { "Other" };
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

                let actual = inspect_single_assertion_root(&xml)
                    .map_err(|err| TestCaseError::fail(format!("unexpected error for {xml}: {err}")))?;
                prop_assert_eq!(actual, expected_has_sig, "xml: {}", xml);
            }
        }
    }
}
