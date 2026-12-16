use crate::crypto::{SAML_ASSERTION_NS, SAML_PROTOCOL_NS};
use jiff::Timestamp;
use quick_xml::{
    de::Deserializer,
    events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event},
    name::ResolveResult,
    DeError, NsReader, Reader, Writer,
};
use serde::{de::DeserializeOwned, Deserialize};
use std::io::Write;
use std::num::NonZeroUsize;
use thiserror::Error;

/// Default upper bound on skipped events buffered by `quick-xml` when
/// deserializing interleaved sequences from untrusted XML.
pub(crate) const DEFAULT_EVENT_BUFFER_SIZE: usize = 65_536;

/// Error returned while serializing a SAML2 value to XML.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum XmlWriteError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid UTF-8 in serialized XML: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
}

/// Streams a SAML2 or metadata value directly into a single `quick_xml::Writer`.
///
/// Implementations must NOT emit an XML declaration (`<?xml ...?>`); callers
/// that need a standalone document declaration should call [`ToXml::to_xml_document`]
/// or [`ToXml::write_xml_document`]. All leaf text values must be emitted with
/// `BytesText::new` (never `BytesText::from_escaped`).
pub trait ToXml {
    /// Writes this element and its descendants into `writer`.
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError>;

    /// Writes `<?xml version="1.0" encoding="UTF-8"?>` followed by [`Self::write_xml`].
    fn write_xml_document<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        writer.write_event(Event::Decl(BytesDecl::new("1.0", Some("UTF-8"), None)))?;
        self.write_xml(writer)
    }

    /// Serializes this value into an XML byte vector (without an XML declaration).
    fn to_vec(&self) -> Result<Vec<u8>, XmlWriteError> {
        let mut buf = Vec::with_capacity(256);
        self.to_writer(&mut buf)?;
        Ok(buf)
    }

    /// Serializes this value into a UTF-8 XML string (without an XML declaration).
    fn to_xml(&self) -> Result<String, XmlWriteError> {
        Ok(String::from_utf8(self.to_vec()?)?)
    }

    /// Serializes this value as a standalone UTF-8 XML document with an XML declaration.
    fn to_xml_document(&self) -> Result<String, XmlWriteError> {
        let mut buf = Vec::with_capacity(512);
        let mut writer = Writer::new(&mut buf);
        self.write_xml_document(&mut writer)?;
        Ok(String::from_utf8(buf)?)
    }

    /// Serializes this value into `writer` (without an XML declaration).
    fn to_writer(&self, writer: impl Write) -> Result<(), XmlWriteError> {
        let mut xml_writer = Writer::new(writer);
        self.write_xml(&mut xml_writer)
    }
}

impl<T: ToXml + ?Sized> ToXml for &T {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        (**self).write_xml(writer)
    }
}

/// Writes `<name>escaped_text</name>` using `BytesText::new` (safe against XML injection).
pub fn write_text_element<W: Write>(
    writer: &mut Writer<W>,
    name: &str,
    text: &str,
) -> Result<(), XmlWriteError> {
    writer.write_event(Event::Start(BytesStart::new(name)))?;
    writer.write_event(Event::Text(BytesText::new(text)))?;
    writer.write_event(Event::End(BytesEnd::new(name)))?;
    Ok(())
}

/// Formats a UTC `Timestamp` in RFC 3339 (`Z` suffix), preserving full subsecond precision.
pub fn format_timestamp(ts: Timestamp) -> String {
    ts.to_string()
}

/// Formats a UTC `Timestamp` in RFC 3339 with whole-second precision (truncated toward
/// negative infinity / floor, matching SAML2 `xs:dateTime` UTC `Z` form).
pub fn format_timestamp_secs(ts: Timestamp) -> String {
    let sec = if ts.subsec_nanosecond() < 0 {
        ts.as_second().saturating_sub(1)
    } else {
        ts.as_second()
    };
    Timestamp::new(sec, 0).unwrap_or(ts).to_string()
}

/// Returns `true` if `bytes` consists solely of XML 1.0 whitespace characters
/// (`#x20`, `#x9`, `#xD`, `#xA`).
pub(crate) fn is_xml_whitespace(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

/// Returns the trimmed string slice when `value` is `Some` and non-empty after trimming.
pub(crate) fn non_empty_trimmed(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

/// Returns `true` if a metadata `protocolSupportEnumeration` attribute is omitted
/// or lists the SAML 2.0 protocol namespace.
pub(crate) fn supports_saml2_protocol(enumeration: Option<&str>) -> bool {
    enumeration.is_none_or(|protos| {
        protos
            .split_ascii_whitespace()
            .any(|proto| proto == SAML_PROTOCOL_NS)
    })
}

/// Consumes and ignores an arbitrary XML element subtree iteratively without recursion.
#[derive(Debug, Clone, Copy, Default, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct IgnoredElement;

impl<'de> Deserialize<'de> for IgnoredElement {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let _ = serde::de::IgnoredAny::deserialize(deserializer)?;
        Ok(Self)
    }
}

/// Returns `true` if `xml` contains a `<!DOCTYPE ...>` declaration outside comments and CDATA.
pub(crate) fn contains_doctype(xml: &str) -> bool {
    let mut reader = Reader::from_str(xml);
    loop {
        match reader.read_event() {
            Ok(Event::DocType(_)) => return true,
            Ok(Event::Eof) | Err(_) => return false,
            Ok(_) => {}
        }
    }
}

fn has_trailing_xml_content(xml: &str) -> Result<bool, DeError> {
    let mut reader = Reader::from_str(xml);
    let mut depth = 0usize;
    let mut root_closed = false;
    loop {
        match reader.read_event()? {
            Event::Start(_) => {
                if root_closed {
                    return Ok(true);
                }
                depth += 1;
            }
            Event::Empty(_) => {
                if root_closed {
                    return Ok(true);
                }
                if depth == 0 {
                    root_closed = true;
                }
            }
            Event::End(_) => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    root_closed = true;
                }
            }
            Event::Text(text) if root_closed && !is_xml_whitespace(text.as_ref()) => {
                return Ok(true);
            }
            Event::CData(_) | Event::GeneralRef(_) | Event::Decl(_) | Event::DocType(_)
                if root_closed =>
            {
                return Ok(true);
            }
            Event::Eof => return Ok(false),
            _ => {}
        }
    }
}

/// Deserializes a single XML root element with a bounded `overlapped-lists` event buffer,
/// rejecting `<!DOCTYPE>` declarations and unexpected trailing content after the root element.
pub(crate) fn deserialize_xml<T: DeserializeOwned>(xml: &str) -> Result<T, DeError> {
    if contains_doctype(xml) {
        return Err(DeError::Custom(
            "XML DOCTYPE / DTD declarations are not allowed".to_string(),
        ));
    }
    let trimmed = xml.trim_end_matches([' ', '\t', '\r', '\n']);
    let mut de = Deserializer::from_str(trimmed);
    de.event_buffer_size(NonZeroUsize::new(DEFAULT_EVENT_BUFFER_SIZE));
    let value = T::deserialize(&mut de)?;
    if !de.is_empty() && has_trailing_xml_content(trimmed)? {
        return Err(DeError::Custom(
            "unexpected trailing content after XML root element".to_string(),
        ));
    }
    Ok(value)
}

/// Returns `true` when an XML element's resolved namespace and local name match the expected pair.
pub(crate) fn element_is(
    namespace: &ResolveResult<'_>,
    local_name: &[u8],
    expected_namespace: &str,
    expected_local_name: &str,
) -> bool {
    matches!(
        namespace,
        ResolveResult::Bound(bound) if bound.as_ref() == expected_namespace.as_bytes()
    ) && local_name == expected_local_name.as_bytes()
}

/// Classification of the root XML element of a SAML 2.0 document.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum SamlRootElement {
    ProtocolResponse,
    Assertion,
    AuthnRequest,
    Unsupported,
}

/// Inspects the first element of `xml` and classifies its namespace-qualified SAML 2.0 root type.
pub(crate) fn saml_root_element(xml: &str) -> Result<Option<SamlRootElement>, quick_xml::Error> {
    let mut reader = NsReader::from_str(xml);

    loop {
        match reader.read_resolved_event()? {
            (namespace, Event::Start(start)) | (namespace, Event::Empty(start)) => {
                let local_name = start.local_name();
                let local = local_name.as_ref();
                let root = if element_is(&namespace, local, SAML_PROTOCOL_NS, "Response") {
                    SamlRootElement::ProtocolResponse
                } else if element_is(&namespace, local, SAML_PROTOCOL_NS, "AuthnRequest") {
                    SamlRootElement::AuthnRequest
                } else if element_is(&namespace, local, SAML_ASSERTION_NS, "Assertion") {
                    SamlRootElement::Assertion
                } else {
                    SamlRootElement::Unsupported
                };
                return Ok(Some(root));
            }
            (_, Event::Eof) => return Ok(None),
            _ => {}
        }
    }
}

#[cfg(test)]
pub(crate) fn assert_strict_namespaces(xml: &str) {
    let mut reader = NsReader::from_str(xml);
    let mut saw_root = false;
    loop {
        let event = reader
            .read_event()
            .unwrap_or_else(|e| panic!("invalid XML `{xml}`: {e}"));
        match event {
            Event::Start(e) | Event::Empty(e) => {
                saw_root = true;
                let resolver = reader.resolver();
                let (ns, _) = resolver.resolve_element(e.name());
                assert!(
                    !matches!(ns, ResolveResult::Unknown(_)),
                    "unbound element prefix on `{}` in `{xml}`",
                    String::from_utf8_lossy(e.name().as_ref())
                );
                for attr in e.attributes() {
                    let attr =
                        attr.unwrap_or_else(|err| panic!("invalid attribute in `{xml}`: {err}"));
                    if attr.key.as_namespace_binding().is_some() {
                        continue;
                    }
                    let (attr_ns, _) = resolver.resolve_attribute(attr.key);
                    assert!(
                        !matches!(attr_ns, ResolveResult::Unknown(_)),
                        "unbound attribute prefix on `{}` in `{xml}`",
                        String::from_utf8_lossy(attr.key.as_ref())
                    );
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    assert!(saw_root, "expected at least one root element in `{xml}`");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_timestamp_secs_floors_toward_neg_inf() {
        assert_eq!(
            format_timestamp_secs(Timestamp::new(-2, 999_500_000).unwrap()),
            "1969-12-31T23:59:58Z"
        );
        assert_eq!(
            format_timestamp_secs(Timestamp::new(-1, -1).unwrap()),
            "1969-12-31T23:59:58Z"
        );
        assert_eq!(
            format_timestamp_secs(Timestamp::new(-1, 0).unwrap()),
            "1969-12-31T23:59:59Z"
        );
        assert_eq!(
            format_timestamp_secs(Timestamp::new(0, -1).unwrap()),
            "1969-12-31T23:59:59Z"
        );
        assert_eq!(
            format_timestamp_secs(Timestamp::UNIX_EPOCH),
            "1970-01-01T00:00:00Z"
        );
        assert_eq!(
            format_timestamp_secs(Timestamp::new(1, 0).unwrap()),
            "1970-01-01T00:00:01Z"
        );
        assert_eq!(
            format_timestamp_secs(Timestamp::new(1, 999_999_999).unwrap()),
            "1970-01-01T00:00:01Z"
        );
    }

    #[test]
    fn test_is_xml_whitespace() {
        assert!(is_xml_whitespace(b""));
        assert!(is_xml_whitespace(b" \t\r\n"));
        assert!(!is_xml_whitespace(b" a "));
        assert!(!is_xml_whitespace(b"\x0c"));
    }

    #[test]
    fn test_non_empty_trimmed_and_supports_saml2() {
        assert_eq!(non_empty_trimmed(None), None);
        assert_eq!(non_empty_trimmed(Some("")), None);
        assert_eq!(non_empty_trimmed(Some("  \t\r\n ")), None);
        assert_eq!(non_empty_trimmed(Some("  value \n")), Some("value"));

        assert!(supports_saml2_protocol(None));
        assert!(!supports_saml2_protocol(Some("")));
        assert!(!supports_saml2_protocol(Some(
            "urn:oasis:names:tc:SAML:1.1:protocol"
        )));
        assert!(supports_saml2_protocol(Some(
            "urn:oasis:names:tc:SAML:1.1:protocol urn:oasis:names:tc:SAML:2.0:protocol"
        )));
    }

    #[test]
    fn test_deserialize_xml_doctype_and_trailing_content() {
        #[derive(Debug, Deserialize, PartialEq, Eq)]
        struct Item {
            #[serde(rename = "@name")]
            name: String,
            #[serde(rename = "$value", default)]
            body: String,
        }

        let parsed: Item = deserialize_xml(r#"<Item name="x">hello</Item>"#).unwrap();
        assert_eq!(
            parsed,
            Item {
                name: "x".to_string(),
                body: "hello".to_string(),
            }
        );

        let with_misc: Item = deserialize_xml(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- <!DOCTYPE fake> --><Item name=\"y\"/>  <!-- ok -->\n",
        )
        .unwrap();
        assert_eq!(with_misc.name, "y");

        let with_cdata: Item =
            deserialize_xml(r#"<Item name="z"><![CDATA[<!DOCTYPE fake>]]></Item>"#).unwrap();
        assert_eq!(with_cdata.body, "<!DOCTYPE fake>");

        for rejected in [
            r#"<!DOCTYPE foo><Item name="x"/>"#,
            r#"<!DOCTYPE foo [<!ENTITY e "bar">]><Item name="x"/>"#,
            r#"<Item name="x"/><!DOCTYPE foo>"#,
            r#"<Item name="x"/><Other/>"#,
            r#"<Item name="x"/>trailing"#,
            r#"<Item name="x"/>  <Other/>"#,
            r#"<Item name="x"/><![CDATA[extra]]>"#,
            r#"<Item name="x"/>&#x20;"#,
        ] {
            assert!(
                deserialize_xml::<Item>(rejected).is_err(),
                "expected deserialize_xml to reject: {rejected}"
            );
        }
    }

    #[test]
    fn test_saml_root_element() {
        assert_eq!(
            saml_root_element(
                r#"<saml2p:Response xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"/>"#
            )
            .unwrap(),
            Some(SamlRootElement::ProtocolResponse)
        );
        assert_eq!(
            saml_root_element(
                r#"<saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"/>"#
            )
            .unwrap(),
            Some(SamlRootElement::AuthnRequest)
        );
        assert_eq!(
            saml_root_element(
                r#"<saml2:Assertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"/>"#
            )
            .unwrap(),
            Some(SamlRootElement::Assertion)
        );
        assert_eq!(
            saml_root_element(r#"<Response xmlns="urn:example:wrong"/>"#).unwrap(),
            Some(SamlRootElement::Unsupported)
        );
        assert_eq!(saml_root_element(" \n\t ").unwrap(), None);
    }
}
