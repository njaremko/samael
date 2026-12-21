//! XML serialization, error types, and whitespace handling.
//!
//! [`ToXml`] writes elements to an [`XmlWriter`]. [`ToXmlDocument`] adds an XML declaration
//! for standalone documents. [`XmlWriteError`] and [`ParseError`] describe serialization and
//! parsing failures, respectively. [`trim_xml_ws`] trims leading and trailing XML whitespace.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher, BuildHasherDefault, Hasher};
use std::io::Write;
use std::thread::LocalKey;

use jiff::Timestamp;
#[cfg(any(test, feature = "__test-utils"))]
use quick_xml::Reader;
use quick_xml::Writer;
use quick_xml::escape::{normalize_attribute_value, resolve_xml_entity};
use quick_xml::events::attributes::Attribute;
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use quick_xml::name::QName;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use thiserror::Error;

use crate::ns::{
    MAX_XML_ATTRS_PER_ELEMENT, MAX_XML_NS_IN_SCOPE, MAX_XML_NS_PER_ELEMENT, MAX_XMLNS_URI_BYTES,
    SAML_PROTOCOL_NS, XML_NAMESPACE, XMLNS_NAMESPACE,
};

const MIN_SAML_TIMESTAMP: Timestamp = Timestamp::constant(-62_135_596_800, 0);
const MAX_FORMATTED_TIMESTAMP_LEN: usize = 36;

/// Error returned while serializing a SAML2 value to XML.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum XmlWriteError {
    /// Underlying I/O error returned by the output writer.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Input contained a character forbidden by XML 1.0 §2.2 (e.g. control character or U+FFFE/U+FFFF).
    #[error("disallowed XML 1.0 character U+{:04X}", u32::from(*.0))]
    InvalidChar(char),
    /// Value contains state that cannot be serialized losslessly or conformantly to SAML 2.0 XML.
    #[error("unsupported XML content for serialization: {0}")]
    UnsupportedContent(&'static str),
}

/// Unified error returned when parsing SAML2 or metadata XML values.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ParseError {
    /// Input contained a disallowed XML `<!DOCTYPE` / DTD declaration.
    #[error("XML DOCTYPE / DTD declarations are not allowed")]
    DtdNotAllowed,
    /// Input contained non-whitespace content or additional markup after the root element.
    #[error("unexpected trailing content after XML root element")]
    TrailingContent,
    /// XML declaration or prolog was malformed, unsupported, or misplaced.
    #[error("invalid XML declaration or prolog: {0}")]
    InvalidXmlDeclaration(String),
    /// Element nesting depth exceeded the configured maximum.
    #[error("XML nesting depth exceeds maximum allowed ({max})")]
    MaxDepthExceeded {
        /// Maximum permitted element nesting depth.
        max: usize,
    },
    /// Total XML element count exceeded the configured maximum.
    #[error("XML element count exceeds maximum allowed ({max})")]
    MaxNodesExceeded {
        /// Maximum permitted number of elements in a document.
        max: u32,
    },
    /// Input byte length exceeded the configured maximum.
    #[error("XML input size {actual} exceeds maximum allowed ({max})")]
    InputTooLarge {
        /// Observed input size in bytes.
        actual: usize,
        /// Maximum permitted input size in bytes.
        max: usize,
    },
    /// Input violated an XML 1.0, namespace, or typed-value constraint.
    #[error("invalid XML value: {0}")]
    InvalidValue(String),
    /// Structural XML syntax or serde deserialization failure.
    #[error("XML deserialization error: {0}")]
    Xml(String),
}

/// Opaque streaming XML writer wrapping the crate's internal serializer.
pub struct XmlWriter<W>(Writer<W>);

impl<W> fmt::Debug for XmlWriter<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XmlWriter").finish_non_exhaustive()
    }
}

impl<W> XmlWriter<W> {
    /// Creates a new XML writer targeting `inner`.
    #[must_use]
    pub fn new(inner: W) -> Self {
        Self(Writer::new(inner))
    }

    /// Consumes the writer and returns the underlying sink.
    #[must_use]
    pub fn into_inner(self) -> W {
        self.0.into_inner()
    }

    /// Writes a validated `quick_xml` event, rejecting characters disallowed by XML 1.0 §2.2.
    #[doc(hidden)]
    pub fn write_event(&mut self, event: Event<'_>) -> Result<(), XmlWriteError>
    where
        W: Write,
    {
        validate_xml_write_str(&event)?;
        self.0.write_event(event)?;
        Ok(())
    }
}

#[inline]
fn validate_xml_write_str(text: &str) -> Result<(), XmlWriteError> {
    if let Some(ch) = find_disallowed_xml_char(text) {
        return Err(XmlWriteError::InvalidChar(ch));
    }
    Ok(())
}

/// Streams a SAML2 or metadata value directly into a single [`XmlWriter`].
///
/// [`XmlWriter`]'s documented public API is intentionally opaque (internal workspace serializers
/// use hidden implementation hooks), so external crates can consume `ToXml` or implement
/// delegating wrappers without coupling to internal XML writer types.
///
/// Implementations must NOT emit an XML declaration (`<?xml ...?>`); callers
/// that need a standalone document declaration on a self-contained root type should call
/// [`ToXmlDocument::to_xml_document`], [`ToXmlDocument::to_writer_document`], or
/// [`ToXmlDocument::write_xml_document`]. All leaf text values must be properly escaped
/// (never written raw). Nested element structs rely on enclosing elements to declare their
/// namespace prefixes.
pub trait ToXml {
    /// Writes this element and its descendants into `writer`.
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError>;

    /// Returns an initial buffer-capacity hint in bytes for serialized XML (excluding any
    /// XML declaration).
    #[must_use]
    fn xml_size_hint(&self) -> usize {
        256
    }

    /// Serializes this value into an XML byte vector (without an XML declaration).
    fn to_vec(&self) -> Result<Vec<u8>, XmlWriteError> {
        let mut buf = Vec::with_capacity(self.xml_size_hint());
        self.to_writer(&mut buf)?;
        Ok(buf)
    }

    /// Serializes this value into a UTF-8 XML string (without an XML declaration).
    fn to_xml(&self) -> Result<String, XmlWriteError> {
        let buf = self.to_vec()?;
        Ok(String::from_utf8(buf).expect("XmlWriter only emits valid UTF-8"))
    }

    /// Serializes this value into `writer` (without an XML declaration).
    fn to_writer<W: Write>(&self, writer: W) -> Result<(), XmlWriteError> {
        let mut xml_writer = XmlWriter::new(writer);
        self.write_xml(&mut xml_writer)
    }
}

impl<T: ToXml + ?Sized> ToXml for &T {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        (**self).write_xml(writer)
    }

    fn xml_size_hint(&self) -> usize {
        (**self).xml_size_hint()
    }
}

/// Extension of [`ToXml`] for self-contained SAML 2.0 and metadata root elements that declare
/// their own XML namespaces and can therefore be serialized as standalone XML documents with
/// an `<?xml version="1.0" encoding="UTF-8"?>` declaration.
pub trait ToXmlDocument: ToXml {
    /// Writes `<?xml version="1.0" encoding="UTF-8"?>` followed by [`ToXml::write_xml`].
    fn write_xml_document<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        writer.write_event(Event::Decl(BytesDecl::new("1.0", Some("UTF-8"), None)))?;
        self.write_xml(writer)
    }

    /// Serializes this value as a standalone UTF-8 XML document with an XML declaration.
    fn to_xml_document(&self) -> Result<String, XmlWriteError> {
        let mut buf = Vec::with_capacity(self.xml_size_hint().saturating_add(48));
        self.to_writer_document(&mut buf)?;
        Ok(String::from_utf8(buf).expect("XmlWriter only emits valid UTF-8"))
    }

    /// Serializes this value as a standalone XML document with an XML declaration into `writer`.
    fn to_writer_document<W: Write>(&self, writer: W) -> Result<(), XmlWriteError> {
        let mut xml_writer = XmlWriter::new(writer);
        self.write_xml_document(&mut xml_writer)
    }
}

impl<T: ToXmlDocument + ?Sized> ToXmlDocument for &T {}

/// Pushes `name="value"` onto `elem`, escaping XML markup and XML 1.0 §3.3.3 normalized
/// whitespace (`\t`, `\n`, `\r`) as character references so attribute values round-trip
/// losslessly. Escaping apostrophes inside double quotes can push an otherwise valid
/// namespace declaration over the raw `xmlns` byte limit.
#[doc(hidden)]
#[inline]
pub fn push_xml_attr(elem: &mut BytesStart<'_>, name: &str, value: &str) {
    if !value
        .as_bytes()
        .iter()
        .any(|&b| matches!(b, b'&' | b'<' | b'>' | b'"' | b'\t' | b'\n' | b'\r'))
    {
        elem.push_attribute(Attribute {
            key: QName(name),
            value: Cow::Borrowed(value),
        });
        return;
    }
    let mut escaped = String::with_capacity(value.len() + 8);
    for ch in value.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\t' => escaped.push_str("&#x9;"),
            '\n' => escaped.push_str("&#xA;"),
            '\r' => escaped.push_str("&#xD;"),
            _ => escaped.push(ch),
        }
    }
    elem.push_attribute(Attribute {
        key: QName(name),
        value: Cow::Borrowed(escaped.as_str()),
    });
}

/// Pushes `name="value"` onto `elem` when `value` is `Some`.
#[doc(hidden)]
#[inline]
pub fn push_opt_attr(elem: &mut BytesStart<'_>, name: &str, value: Option<&str>) {
    if let Some(value) = value {
        push_xml_attr(elem, name, value);
    }
}

/// Pushes `name="true"` or `name="false"` onto `elem` when `value` is `Some`.
#[doc(hidden)]
#[inline]
pub fn push_opt_bool_attr(elem: &mut BytesStart<'_>, name: &str, value: Option<bool>) {
    if let Some(value) = value {
        elem.push_attribute((name, if value { "true" } else { "false" }));
    }
}

/// Pushes a full-precision RFC 3339 UTC timestamp attribute onto `elem` when `value` is `Some`.
#[doc(hidden)]
#[inline]
pub fn push_opt_timestamp_attr(
    elem: &mut BytesStart<'_>,
    name: &str,
    value: Option<Timestamp>,
) -> Result<(), XmlWriteError> {
    if let Some(ts) = value {
        push_timestamp_attr(elem, name, ts)?;
    }
    Ok(())
}

/// Writes `value` into `writer` when `value` is `Some`.
#[doc(hidden)]
#[inline]
pub fn write_opt<W: Write, T: ToXml>(
    writer: &mut XmlWriter<W>,
    value: Option<&T>,
) -> Result<(), XmlWriteError> {
    if let Some(value) = value {
        value.write_xml(writer)?;
    }
    Ok(())
}

/// Writes every item in `items` into `writer` in order.
#[doc(hidden)]
#[inline]
pub fn write_all<W: Write, T: ToXml>(
    writer: &mut XmlWriter<W>,
    items: &[T],
) -> Result<(), XmlWriteError> {
    for item in items {
        item.write_xml(writer)?;
    }
    Ok(())
}

/// Writes `<name>escaped_text</name>` for every entry in `items` in order.
#[doc(hidden)]
#[inline]
pub fn write_text_elements<W: Write, S: AsRef<str>>(
    writer: &mut XmlWriter<W>,
    name: &str,
    items: &[S],
) -> Result<(), XmlWriteError> {
    for item in items {
        write_text_element(writer, name, item.as_ref())?;
    }
    Ok(())
}

/// Writes escaped XML character data, encoding literal `\r` as `&#xD;` so XML 1.0 §2.11
/// end-of-line normalization does not alter round-tripped text.
#[doc(hidden)]
pub fn write_xml_text<W: Write>(
    writer: &mut XmlWriter<W>,
    text: &str,
) -> Result<(), XmlWriteError> {
    if !text.as_bytes().contains(&b'\r') {
        return writer.write_event(Event::Text(BytesText::new(text)));
    }
    let mut escaped = String::with_capacity(text.len() + 8);
    for ch in text.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '\r' => escaped.push_str("&#xD;"),
            _ => escaped.push(ch),
        }
    }
    writer.write_event(Event::Text(BytesText::from_escaped(escaped)))
}

/// Writes `<name>escaped_text</name>`, escaping XML markup and literal `\r`.
#[doc(hidden)]
pub fn write_text_element<W: Write>(
    writer: &mut XmlWriter<W>,
    name: &str,
    text: &str,
) -> Result<(), XmlWriteError> {
    writer.write_event(Event::Start(BytesStart::new(name)))?;
    write_xml_text(writer, text)?;
    writer.write_event(Event::End(BytesEnd::new(name)))?;
    Ok(())
}

struct TimestampBuf {
    buf: [u8; MAX_FORMATTED_TIMESTAMP_LEN],
    len: u8,
}

impl fmt::Write for TimestampBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let start = usize::from(self.len);
        let bytes = s.as_bytes();
        let end = start.checked_add(bytes.len()).ok_or(fmt::Error)?;
        if end > self.buf.len() {
            return Err(fmt::Error);
        }
        self.buf[start..end].copy_from_slice(bytes);
        self.len = end as u8;
        Ok(())
    }
}

/// Pushes a full-precision RFC 3339 UTC timestamp attribute onto `elem`, formatting
/// into a stack buffer without an intermediate `String` (`BytesStart::push_attribute`
/// may still grow `elem`). Rejects timestamps before year 0001 UTC.
#[doc(hidden)]
pub fn push_timestamp_attr(
    elem: &mut BytesStart<'_>,
    name: &str,
    ts: Timestamp,
) -> Result<(), XmlWriteError> {
    if ts < MIN_SAML_TIMESTAMP {
        return Err(XmlWriteError::UnsupportedContent(
            "SAML 2.0 timestamps must be at or after 0001-01-01T00:00:00Z",
        ));
    }
    let mut out = TimestampBuf {
        buf: [0u8; MAX_FORMATTED_TIMESTAMP_LEN],
        len: 0,
    };
    fmt::write(&mut out, format_args!("{ts}"))
        .expect("RFC 3339 jiff::Timestamp always fits in 36 bytes");
    let formatted = std::str::from_utf8(&out.buf[..usize::from(out.len)])
        .expect("TimestampBuf always holds valid UTF-8");
    elem.push_attribute((name, formatted));
    Ok(())
}

/// Defines a private field identifier enum with a streaming `serde::Deserialize`
/// implementation that routes unrecognized names to `Ignore`.
#[doc(hidden)]
#[macro_export]
macro_rules! define_field_enum {
    (
        enum $name:ident ($expecting:literal) {
            $($lit:literal => $variant:ident),* $(,)?
        }
    ) => {
        $crate::define_field_enum! {
            enum $name ($expecting) {
                variants { $($variant,)* Ignore }
                match {
                    $($lit => $name::$variant,)*
                    _ => $name::Ignore,
                }
            }
        }
    };
    (
        enum $name:ident ($expecting:literal) {
            variants { $($variant:ident),+ $(,)? }
            match { $($pat:pat $(if $guard:expr)? => $arm:expr),+ $(,)? }
        }
    ) => {
        #[allow(non_camel_case_types)]
        enum $name {
            $($variant,)+
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> ::core::result::Result<Self, D::Error>
            where
                D: ::serde::Deserializer<'de>,
            {
                struct FieldVisitor;

                impl ::serde::de::Visitor<'_> for FieldVisitor {
                    type Value = $name;

                    fn expecting(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                        f.write_str($expecting)
                    }

                    fn visit_str<E>(self, value: &str) -> ::core::result::Result<Self::Value, E>
                    where
                        E: ::serde::de::Error,
                    {
                        ::core::result::Result::Ok(match value {
                            $($pat $(if $guard)? => $arm,)+
                        })
                    }
                }

                deserializer.deserialize_identifier(FieldVisitor)
            }
        }
    };
}

/// Implements `serde::Deserialize` for a plain XML struct whose unknown fields are ignored
/// and whose single-occurrence fields reject duplicates via [`crate::traits::set_unique_field`].
///
/// `non_empty_vec` fields are checked for emptiness *before* `req` fields are checked for
/// presence.
#[doc(hidden)]
#[macro_export]
macro_rules! impl_xml_struct_deserialize {
    (
        for $ty:ident ($expecting_field:literal, $expecting_struct:literal) {
            $(req { $($req_xml:literal => $req_field:ident $([$req_kind:ident])?),* $(,)? })?
            $(opt { $($opt_xml:literal => $opt_field:ident $([$opt_kind:ident])?),* $(,)? })?
            $(vec { $($vec_xml:literal => $vec_field:ident $([max = $vec_max:expr])?),* $(,)? })?
            $(non_empty_vec { $($nev_xml:literal => $nev_field:ident),* $(,)? })?
        }
    ) => {
        impl<'de> ::serde::Deserialize<'de> for $ty {
            fn deserialize<D>(deserializer: D) -> ::core::result::Result<Self, D::Error>
            where
                D: ::serde::Deserializer<'de>,
            {
                const FIELDS: &[&str] = &[
                    $($($req_xml,)*)?
                    $($($opt_xml,)*)?
                    $($($vec_xml,)*)?
                    $($($nev_xml,)*)?
                ];

                $crate::define_field_enum! {
                    enum Field($expecting_field) {
                        $($($req_xml => $req_field,)*)?
                        $($($opt_xml => $opt_field,)*)?
                        $($($vec_xml => $vec_field,)*)?
                        $($($nev_xml => $nev_field,)*)?
                    }
                }

                struct StructVisitor;

                impl<'de> ::serde::de::Visitor<'de> for StructVisitor {
                    type Value = $ty;

                    fn expecting(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                        f.write_str($expecting_struct)
                    }

                    fn visit_map<A>(self, mut map: A) -> ::core::result::Result<Self::Value, A::Error>
                    where
                        A: ::serde::de::MapAccess<'de>,
                    {
                        $($(let mut $req_field = ::core::option::Option::None;)*)?
                        $($(let mut $opt_field = ::core::option::Option::None;)*)?
                        $($(let mut $vec_field = ::std::vec::Vec::new();)*)?
                        $($(let mut $nev_field = ::std::vec::Vec::new();)*)?

                        while let ::core::option::Option::Some(field) = map.next_key::<Field>()? {
                            match field {
                                $($(
                                    Field::$req_field => {
                                        $crate::impl_xml_struct_deserialize!(
                                            @set_unique $req_field,
                                            map,
                                            $req_xml
                                            $(, $req_kind)?
                                        )?;
                                    }
                                )*)?
                                $($(
                                    Field::$opt_field => {
                                        $crate::impl_xml_struct_deserialize!(
                                            @set_unique $opt_field,
                                            map,
                                            $opt_xml
                                            $(, $opt_kind)?
                                        )?;
                                    }
                                )*)?
                                $($(
                                    Field::$vec_field => {
                                        $(
                                            let max: usize = $vec_max;
                                            if $vec_field.len() >= max {
                                                return ::core::result::Result::Err(
                                                    ::serde::de::Error::custom(
                                                        ::core::format_args!(
                                                            "too many `{}` elements (maximum {})",
                                                            $vec_xml,
                                                            max
                                                        ),
                                                    ),
                                                );
                                            }
                                        )?
                                        $vec_field.push(map.next_value()?);
                                    }
                                )*)?
                                $($(
                                    Field::$nev_field => {
                                        $nev_field.push(map.next_value()?);
                                    }
                                )*)?
                                Field::Ignore => {
                                    let _ = map.next_value::<::serde::de::IgnoredAny>()?;
                                }
                            }
                        }

                        $($(
                            if $nev_field.is_empty() {
                                return ::core::result::Result::Err(
                                    ::serde::de::Error::missing_field($nev_xml),
                                );
                            }
                        )*)?

                        $($(
                            $crate::impl_xml_struct_deserialize!(
                                @maybe_shrink $vec_field $(, $vec_max)?
                            );
                        )*)?

                        ::core::result::Result::Ok($ty {
                            $($(
                                $req_field: $req_field.ok_or_else(|| {
                                    ::serde::de::Error::missing_field($req_xml)
                                })?,
                            )*)?
                            $($($opt_field,)*)?
                            $($($vec_field,)*)?
                            $($($nev_field,)*)?
                        })
                    }
                }

                deserializer.deserialize_struct(::core::stringify!($ty), FIELDS, StructVisitor)
            }
        }
    };
    (@set_unique $slot:ident, $map:ident, $xml:literal) => {
        $crate::traits::set_unique_field(&mut $slot, &mut $map, $xml)
    };
    (@set_unique $slot:ident, $map:ident, $xml:literal, timestamp) => {
        $crate::timing::set_unique_saml_timestamp(&mut $slot, &mut $map, $xml)
    };
    (@maybe_shrink $vec:ident) => {};
    (@maybe_shrink $vec:ident, $max:expr) => {
        if $vec.len() > 8 && $vec.capacity() > $vec.len() {
            $vec.shrink_to_fit();
        }
    };
}

/// Implements `from_xml`, `from_xml_with_max_bytes`, and `core::str::FromStr` for a top-level XML type.
#[doc(hidden)]
#[macro_export]
macro_rules! impl_xml_parse {
    ($ty:ty, $doc_target:literal, [$($local:literal),+ $(,)?], $ns:expr $(,)?) => {
        impl $ty {
            #[doc = concat!(
                "Parses ", $doc_target, " XML document with the default ",
                "4 MiB (`DEFAULT_MAX_XML_BYTES`) size limit."
            )]
            pub fn from_xml(
                xml: &str,
            ) -> ::core::result::Result<Self, $crate::traits::ParseError> {
                Self::from_xml_with_max_bytes(xml, $crate::ns::DEFAULT_MAX_XML_BYTES)
            }

            #[doc = concat!("Parses ", $doc_target, " XML document, rejecting inputs whose UTF-8 byte length exceeds `max_bytes`.")]
            pub fn from_xml_with_max_bytes(
                xml: &str,
                max_bytes: usize,
            ) -> ::core::result::Result<Self, $crate::traits::ParseError> {
                $crate::traits::deserialize_xml_bounded_with_root(
                    xml,
                    max_bytes,
                    &[$($local),+],
                    $ns,
                )
            }
        }

        impl ::core::str::FromStr for $ty {
            type Err = $crate::traits::ParseError;

            #[doc = concat!(
                "Parses ", $doc_target, " XML document without an input byte-length limit.\n\n",
                "Callers parsing untrusted XML should prefer [`Self::from_xml`] (bounded at 4 MiB) ",
                "or [`Self::from_xml_with_max_bytes`]."
            )]
            fn from_str(s: &str) -> ::core::result::Result<Self, Self::Err> {
                $crate::traits::deserialize_xml_with_root(s, &[$($local),+], $ns)
            }
        }
    };
}

/// Deserializes a single-occurrence field from `map` into `slot`, rejecting duplicates
/// via `serde::de::Error::duplicate_field`.
#[doc(hidden)]
#[inline]
pub fn set_unique_field<'de, A, T>(
    slot: &mut Option<T>,
    map: &mut A,
    name: &'static str,
) -> Result<(), A::Error>
where
    A: serde::de::MapAccess<'de>,
    T: Deserialize<'de>,
{
    if slot.is_some() {
        return Err(serde::de::Error::duplicate_field(name));
    }
    *slot = Some(map.next_value()?);
    Ok(())
}

/// Consumes and ignores an arbitrary XML element subtree iteratively without recursion.
#[doc(hidden)]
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

/// Strips at most one leading UTF-8 BOM (`\u{FEFF}`) from `xml`.
#[inline]
fn strip_utf8_bom(xml: &str) -> &str {
    xml.strip_prefix('\u{FEFF}').unwrap_or(xml)
}

/// Strips at most one leading UTF-8 BOM, rejects disallowed XML 1.0 characters, and
/// validates the XML prolog before parsing.
#[doc(hidden)]
pub fn prepare_xml_str(xml: &str) -> Result<&str, ParseError> {
    let input = strip_utf8_bom(xml);
    if let Some(ch) = find_disallowed_xml_char(input) {
        return Err(ParseError::InvalidValue(format!(
            "XML 1.0 input contains disallowed character U+{:04X}",
            ch as u32
        )));
    }
    validate_xml_prolog(input).map_err(PrologError::into_parse_error)?;
    Ok(input)
}

/// Error returned by [`validate_xml_prolog`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
enum PrologError {
    #[error("XML DOCTYPE / DTD declarations are not allowed")]
    DtdNotAllowed,
    #[error("invalid XML declaration or prolog: {0}")]
    InvalidDeclaration(String),
}

impl PrologError {
    fn into_parse_error(self) -> ParseError {
        match self {
            Self::DtdNotAllowed => ParseError::DtdNotAllowed,
            Self::InvalidDeclaration(msg) => ParseError::InvalidXmlDeclaration(msg),
        }
    }
}

/// Returns `true` if `b` is an XML 1.0 whitespace byte (`#x20`, `#x9`, `#xD`, `#xA`).
#[doc(hidden)]
pub const fn is_xml_ws_byte(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// Advances `idx` past any contiguous XML 1.0 whitespace bytes in `bytes`.
#[inline]
fn skip_xml_ws(bytes: &[u8], idx: &mut usize) {
    while let Some(&b) = bytes.get(*idx) {
        if !is_xml_ws_byte(b) {
            break;
        }
        *idx += 1;
    }
}

/// Returns the byte offset of the first occurrence of `needle` within `haystack`.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let Some((&first, _)) = needle.split_first() else {
        return Some(0);
    };
    let last_start = haystack.len().checked_sub(needle.len())?;
    let mut offset = 0;
    while offset <= last_start {
        let rel = haystack[offset..=last_start]
            .iter()
            .position(|&b| b == first)?;
        let pos = offset + rel;
        if haystack[pos..].starts_with(needle) {
            return Some(pos);
        }
        offset = pos + 1;
    }
    None
}

/// Returns the first character disallowed by XML 1.0 §2.2 in `input`
/// (ASCII controls other than HT/LF/CR, or `U+FFFE`/`U+FFFF`).
pub(crate) fn find_disallowed_xml_char(input: &str) -> Option<char> {
    let b = input.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            byte @ (0x00..=0x08 | 0x0B | 0x0C | 0x0E..=0x1F) => return Some(char::from(byte)),
            0xEF if b.get(i + 1) == Some(&0xBF) => match b.get(i + 2) {
                Some(&0xBE) => return Some('\u{FFFE}'),
                Some(&0xBF) => return Some('\u{FFFF}'),
                _ => {}
            },
            _ => {}
        }
        i += 1;
    }
    None
}

/// Returns `true` if `code` is a valid XML 1.0 §2.2 `Char` code point.
fn is_valid_xml_char_code(code: u32) -> bool {
    matches!(
        code,
        0x9 | 0xA | 0xD | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF
    )
}

/// Validates and resolves an XML 1.0 predefined entity or character reference body
/// (the bytes between `&` and `;`).
#[doc(hidden)]
pub fn resolve_xml_general_ref(name: &[u8]) -> Result<char, ParseError> {
    match name {
        b"amp" => return Ok('&'),
        b"lt" => return Ok('<'),
        b"gt" => return Ok('>'),
        b"quot" => return Ok('"'),
        b"apos" => return Ok('\''),
        _ => {}
    }
    if let Some(num) = name.strip_prefix(b"#") {
        let (digits, radix) = match num.strip_prefix(b"x") {
            Some(hex) => (hex, 16),
            None => (num, 10),
        };
        let valid_digits = !digits.is_empty()
            && digits.iter().all(|b| {
                if radix == 16 {
                    b.is_ascii_hexdigit()
                } else {
                    b.is_ascii_digit()
                }
            });
        if valid_digits {
            let start = digits
                .iter()
                .position(|&b| b != b'0')
                .unwrap_or(digits.len());
            let trimmed = &digits[start..];
            let code = std::str::from_utf8(trimmed)
                .ok()
                .and_then(|s| u32::from_str_radix(s, radix).ok());
            if let Some(code) = code.filter(|&c| is_valid_xml_char_code(c))
                && let Some(ch) = char::from_u32(code)
            {
                return Ok(ch);
            }
        }
    }
    Err(ParseError::InvalidValue(
        "unknown or invalid XML entity/character reference".to_owned(),
    ))
}

/// Validates an XML 1.0 general entity or character reference body (the bytes between `&` and `;`).
#[doc(hidden)]
pub fn validate_xml_general_ref(name: &[u8]) -> Result<(), ParseError> {
    resolve_xml_general_ref(name).map(|_| ())
}

/// Validates all entity and character references inside a raw (unescaped) XML attribute value.
fn validate_xml_attr_value_refs(raw_val: &[u8]) -> Result<(), ParseError> {
    let mut offset = 0;
    while let Some(rel_amp) = raw_val[offset..].iter().position(|&b| b == b'&') {
        let amp = offset + rel_amp;
        let Some(rel_semi) = raw_val[amp + 1..].iter().position(|&b| b == b';') else {
            return Err(ParseError::InvalidValue(
                "unterminated XML entity/character reference in attribute".to_owned(),
            ));
        };
        let semi = amp + 1 + rel_semi;
        validate_xml_general_ref(&raw_val[amp + 1..semi])?;
        offset = semi + 1;
    }
    Ok(())
}

/// Returns the byte offset of borrowed slice `sub` within `input` (or `0` when `sub` is empty).
///
/// # Panics
///
/// Panics if a non-empty `sub` does not start at or after `input.as_ptr()`.
#[doc(hidden)]
#[must_use]
#[inline]
pub fn input_offset(input: &str, sub: &str) -> usize {
    if sub.is_empty() {
        return 0;
    }
    let start = (sub.as_ptr() as usize)
        .checked_sub(input.as_ptr() as usize)
        .expect("borrowed XML slice lies within input");
    debug_assert!(
        start
            .checked_add(sub.len())
            .is_some_and(|end| end <= input.len())
    );
    start
}

/// Re-borrows `sub` with `input`'s lifetime `'a` when `sub` is a subslice of `input`.
#[doc(hidden)]
#[must_use]
#[inline]
pub fn borrow_input_str<'a>(input: &'a str, sub: &str) -> &'a str {
    let start = input_offset(input, sub);
    let borrowed = &input[start..start + sub.len()];
    debug_assert_eq!(borrowed, sub);
    borrowed
}

/// Formats a `quick-xml` error together with its full `Error::source()` chain.
///
/// Starting with `quick-xml` 0.43, `quick_xml::Error::Display` only emits generic category
/// messages (such as `"ill-formed XML"` or `"syntax error"`) and places the underlying cause
/// in `Error::source()`.
#[doc(hidden)]
pub fn format_quick_xml_error(err: &(dyn std::error::Error + 'static)) -> String {
    use std::fmt::Write as _;

    let mut out = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        let _ = write!(out, ": {cause}");
        source = cause.source();
    }
    out
}

fn normalize_xml10_eol_step(normalized: &mut String, text: &str, index: usize, ch: char) -> usize {
    let bytes = text.as_bytes();
    match bytes.get(index) {
        Some(b'\r') => {
            normalized.push(ch);
            if bytes.get(index + 1) == Some(&b'\n') {
                index + 2
            } else {
                index + 1
            }
        }
        Some(b'\n') => {
            normalized.push(ch);
            index + 1
        }
        _ => index.saturating_add(1),
    }
}

/// Normalizes an XML 1.0 attribute value, resolving built-in and character references.
///
/// Uses `attr.value.len()` as the entity-expansion bound rather than `quick-xml`'s hardcoded
/// 10 MB default because `resolve_xml_entity` only resolves single-character built-in entities
/// (strictly shrinking the value), so valid attributes above 10 MB still round-trip under
/// unbounded `FromStr` or enlarged input limits.
#[doc(hidden)]
#[inline]
pub fn normalize_xml_attr<'a>(attr: &Attribute<'a>) -> Result<Cow<'a, str>, ParseError> {
    match normalize_attribute_value(
        &attr.value,
        1,
        attr.value.len(),
        |b| matches!(*b, b'\t' | b'\r' | b'\n' | b'&'),
        normalize_xml10_eol_step,
        resolve_xml_entity,
    )
    .map_err(|err| ParseError::InvalidValue(format_quick_xml_error(&err)))?
    {
        Cow::Borrowed(_) => Ok(attr.value.clone()),
        Cow::Owned(s) => Ok(Cow::Owned(s)),
    }
}

const fn capped_reserve_additional(
    len: usize,
    cap: usize,
    additional: usize,
    min_cap: usize,
    max_cap: usize,
) -> usize {
    let needed = len.saturating_add(additional);
    let grown = if cap == 0 {
        min_cap
    } else {
        cap.saturating_mul(2)
    };
    let capped = if grown < max_cap { grown } else { max_cap };
    let target = if capped > needed { capped } else { needed };
    target - len
}

/// Reserves space for at least `additional` more elements in `vec`, starting from `min_cap` on
/// first allocation and doubling up to `max_cap` (or `vec.len() + additional` when larger).
#[doc(hidden)]
#[inline]
pub fn reserve_capped<T>(vec: &mut Vec<T>, additional: usize, min_cap: usize, max_cap: usize) {
    if vec.capacity() - vec.len() >= additional {
        return;
    }
    let extra = capped_reserve_additional(vec.len(), vec.capacity(), additional, min_cap, max_cap);
    vec.reserve_exact(extra);
}

/// Reserves space for at least `additional` more bytes in `buf`, starting from `min_cap` on first
/// allocation and doubling up to `max_cap` (or `buf.len() + additional` when larger).
#[doc(hidden)]
#[inline]
pub fn reserve_str_capped(buf: &mut String, additional: usize, min_cap: usize, max_cap: usize) {
    if buf.capacity() - buf.len() >= additional {
        return;
    }
    let extra = capped_reserve_additional(buf.len(), buf.capacity(), additional, min_cap, max_cap);
    buf.reserve_exact(extra);
}

/// Validates an XML Namespaces 1.0 `QName` (`NCName` or `NCName:NCName`), returning
/// `(prefix, local_name)`.
fn is_valid_qname(s: &str) -> Result<(Option<&str>, &str), ParseError> {
    match s.split_once(':') {
        Some((prefix, local)) if is_valid_ncname(prefix) && is_valid_ncname(local) => {
            Ok((Some(prefix), local))
        }
        None if is_valid_ncname(s) => Ok((None, s)),
        _ => Err(ParseError::InvalidValue(format!(
            "invalid XML qualified name '{s}'"
        ))),
    }
}

const SMALL_ATTR_SCAN_LIMIT: usize = 16;

/// Pass-through hasher for pre-hashed 64-bit keys in internal hash maps.
#[doc(hidden)]
#[derive(Default)]
pub struct IdentityHasher(u64);

impl Hasher for IdentityHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(b);
        }
    }
    fn write_u64(&mut self, i: u64) {
        self.0 = i;
    }
}

/// Reusable scratch buffer for duplicate XML attribute detection without per-tag allocations.
///
/// Uses linear scanning for up to 16 entries and promotes to a random-seeded hash table above 16.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct AttrScratch {
    bytes: Vec<u8>,
    spans: Vec<(usize, usize)>,
    hasher: RandomState,
    buckets: HashMap<u64, usize, BuildHasherDefault<IdentityHasher>>,
    next: Vec<usize>,
    hashed: bool,
    small_hash_streak: u8,
}

impl AttrScratch {
    /// Creates an empty reusable scratch buffer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears all recorded entries while reusing backing storage (dropping oversized byte buffers
    /// immediately and shrinking oversized hash buckets after repeated small tags).
    pub fn clear(&mut self) {
        self.bytes.clear();
        if self.bytes.capacity() > 64 * 1024 {
            self.bytes = Vec::new();
        }
        self.spans.clear();
        if self.hashed {
            self.next.clear();
            if self.buckets.len() <= 64 {
                self.small_hash_streak = self.small_hash_streak.saturating_add(1);
            } else {
                self.small_hash_streak = 0;
            }
            if self.buckets.capacity() > 256 && self.small_hash_streak >= 8 {
                self.buckets = HashMap::default();
                self.small_hash_streak = 0;
            } else {
                self.buckets.clear();
            }
            self.hashed = false;
        }
    }

    fn insert_parts(&mut self, first: &[u8], second: &[u8]) -> bool {
        let start = self.bytes.len();
        self.bytes.extend_from_slice(first);
        self.bytes.extend_from_slice(second);
        let end = self.bytes.len();

        if !self.hashed && self.spans.len() < SMALL_ATTR_SCAN_LIMIT {
            if self
                .spans
                .iter()
                .any(|&(s, e)| self.bytes[s..e] == self.bytes[start..end])
            {
                self.bytes.truncate(start);
                return false;
            }
            self.spans.push((start, end));
            return true;
        }

        if !self.hashed {
            self.buckets.reserve(SMALL_ATTR_SCAN_LIMIT * 2);
            self.next.reserve(SMALL_ATTR_SCAN_LIMIT * 2);
            for (idx, &(s, e)) in self.spans.iter().enumerate() {
                let h = self.hasher.hash_one(&self.bytes[s..e]);
                let prev = self.buckets.insert(h, idx).unwrap_or(usize::MAX);
                self.next.push(prev);
            }
            self.hashed = true;
        }

        let hash = self.hasher.hash_one(&self.bytes[start..end]);
        let mut cursor = self.buckets.get(&hash).copied().unwrap_or(usize::MAX);
        while cursor != usize::MAX {
            let (s, e) = self.spans[cursor];
            if self.bytes[s..e] == self.bytes[start..end] {
                self.bytes.truncate(start);
                return false;
            }
            cursor = self.next[cursor];
        }
        let idx = self.spans.len();
        self.spans.push((start, end));
        let prev = self.buckets.insert(hash, idx).unwrap_or(usize::MAX);
        self.next.push(prev);
        true
    }

    pub(crate) fn insert(&mut self, key: &[u8]) -> bool {
        self.insert_parts(key, &[])
    }

    /// Inserts a `(ns_id, local)` expanded attribute-name key, returning `true` if it was not
    /// already present.
    ///
    /// Callers must call [`Self::clear`] before switching between `insert` and `insert_pair` so
    /// raw attribute-name keys cannot mix with `(ns_id, local)` keys.
    pub fn insert_pair(&mut self, ns_id: u32, local: &[u8]) -> bool {
        self.insert_parts(&ns_id.to_ne_bytes(), local)
    }
}

/// Validates start/empty tag attributes in a single pass (QNames, whitespace separation,
/// literal uniqueness via `scratch`, attribute/namespace bounds, reserved `xmlns` rules,
/// literal `<` rejection, and entity/character references), invoking `on_xmlns` for each
/// `xmlns`/`xmlns:*` declaration (passing `None` for the default `xmlns` declaration or
/// `Some(prefix)` for `xmlns:prefix`, along with its normalized URI as `Cow<'t, str>`) and
/// `on_attr` for each remaining attribute. Returns `((elem_prefix, elem_local), own_xmlns)`.
#[doc(hidden)]
pub fn visit_valid_start_tag_attrs<'t>(
    tag: &'t BytesStart<'_>,
    in_scope_xmlns: usize,
    scratch: &mut AttrScratch,
    mut on_xmlns: impl FnMut(Option<&'t str>, Cow<'t, str>) -> Result<(), ParseError>,
    mut on_attr: impl FnMut(Option<&'t str>, &'t str, Attribute<'t>) -> Result<(), ParseError>,
) -> Result<((Option<&'t str>, &'t str), usize), ParseError> {
    scratch.clear();
    let mut attr_count = 0usize;
    let mut own_xmlns = 0usize;
    let (elem_prefix, elem_local) = is_valid_qname(tag.name().into_inner())?;
    if elem_prefix == Some("xmlns") {
        return Err(ParseError::InvalidValue(
            "element name must not use the 'xmlns' prefix".to_owned(),
        ));
    }

    let raw = tag.as_bytes();
    let base = raw.as_ptr() as usize;
    let mut attrs = tag.attributes();
    for attr in attrs.with_checks(false) {
        let attr = attr.map_err(|err| ParseError::Xml(err.to_string()))?;
        let key = attr.key.into_inner();
        let key_ptr = key.as_ptr() as usize;
        if key_ptr > base && key_ptr - base <= raw.len() && !is_xml_ws_byte(raw[key_ptr - base - 1])
        {
            return Err(ParseError::Xml(
                "missing whitespace between XML attributes".to_owned(),
            ));
        }
        attr_count += 1;
        if attr_count > MAX_XML_ATTRS_PER_ELEMENT {
            return Err(ParseError::InvalidValue(format!(
                "XML element attribute count exceeds maximum allowed ({MAX_XML_ATTRS_PER_ELEMENT})"
            )));
        }
        if !scratch.insert(key.as_bytes()) {
            return Err(ParseError::InvalidValue(format!(
                "duplicate XML attribute '{key}'"
            )));
        }
        let (prefix, local) = is_valid_qname(key)?;
        if prefix == Some("xmlns") && local == "xmlns" {
            return Err(ParseError::InvalidValue(
                "the 'xmlns' prefix cannot be declared".to_owned(),
            ));
        }
        if attr.value.contains('<') {
            return Err(ParseError::InvalidValue(
                "'<' is not allowed in XML attribute value".to_owned(),
            ));
        }

        let xmlns_prefix = match (prefix, local) {
            (None, "xmlns") => Some(None),
            (Some("xmlns"), p) => Some(Some(p)),
            _ => None,
        };
        if let Some(xmlns_prefix) = xmlns_prefix {
            own_xmlns += 1;
            if own_xmlns > MAX_XML_NS_PER_ELEMENT {
                return Err(ParseError::InvalidValue(format!(
                    "XML element namespace count exceeds maximum allowed ({MAX_XML_NS_PER_ELEMENT})"
                )));
            }
            if in_scope_xmlns.saturating_add(own_xmlns) > MAX_XML_NS_IN_SCOPE {
                return Err(ParseError::InvalidValue(format!(
                    "in-scope XML namespace count exceeds maximum allowed ({MAX_XML_NS_IN_SCOPE})"
                )));
            }
            if attr.value.len() > MAX_XMLNS_URI_BYTES {
                return Err(ParseError::InvalidValue(format!(
                    "XML namespace URI length {} exceeds maximum allowed ({MAX_XMLNS_URI_BYTES})",
                    attr.value.len()
                )));
            }
            validate_xml_attr_value_refs(attr.value.as_bytes())?;
            let uri = normalize_xml_attr(&attr)?;
            match (xmlns_prefix, uri.as_ref()) {
                (Some(_), "") => {
                    return Err(ParseError::InvalidValue(
                        "cannot bind non-empty namespace prefix to empty URI".to_owned(),
                    ));
                }
                (Some("xml"), XML_NAMESPACE) => {}
                (Some("xml"), _) => {
                    return Err(ParseError::InvalidValue(
                        "the 'xml' prefix may only be bound to the XML namespace".to_owned(),
                    ));
                }
                (_, XML_NAMESPACE | XMLNS_NAMESPACE) => {
                    return Err(ParseError::InvalidValue(
                        "reserved XML namespace URI may not be bound to this prefix".to_owned(),
                    ));
                }
                _ => {}
            }
            on_xmlns(xmlns_prefix, uri)?;
        } else {
            validate_xml_attr_value_refs(attr.value.as_bytes())?;
            on_attr(prefix, local, attr)?;
        }
    }

    Ok(((elem_prefix, elem_local), own_xmlns))
}

/// Validates an XML 1.0 (5th edition) `NCName` (`NameStartChar NameChar*` excluding `':'`).
#[doc(hidden)]
pub fn is_valid_ncname(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    is_ncname_start_char(first) && chars.all(is_ncname_char)
}

/// Validates an XML 1.0 (5th edition) `Name` (`NameStartChar NameChar*`, allowing `':'`).
#[doc(hidden)]
pub fn is_valid_xml_name(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first == ':' || is_ncname_start_char(first)) && chars.all(|c| c == ':' || is_ncname_char(c))
}

const fn is_ncname_start_char(c: char) -> bool {
    matches!(
        c,
        'A'..='Z'
            | '_'
            | 'a'..='z'
            | '\u{C0}'..='\u{D6}'
            | '\u{D8}'..='\u{F6}'
            | '\u{F8}'..='\u{2FF}'
            | '\u{370}'..='\u{37D}'
            | '\u{37F}'..='\u{1FFF}'
            | '\u{200C}'..='\u{200D}'
            | '\u{2070}'..='\u{218F}'
            | '\u{2C00}'..='\u{2FEF}'
            | '\u{3001}'..='\u{D7FF}'
            | '\u{F900}'..='\u{FDCF}'
            | '\u{FDF0}'..='\u{FFFD}'
            | '\u{10000}'..='\u{EFFFF}'
    )
}

const fn is_ncname_char(c: char) -> bool {
    is_ncname_start_char(c)
        || matches!(
            c,
            '-' | '.' | '0'..='9' | '\u{B7}' | '\u{0300}'..='\u{036F}' | '\u{203F}'..='\u{2040}'
        )
}

fn check_pi_target(body: &[u8]) -> Result<(), &'static str> {
    let target_len = body
        .iter()
        .position(|&b| is_xml_ws_byte(b))
        .unwrap_or(body.len());
    let target = &body[..target_len];
    if target.is_empty() {
        return Err("empty processing instruction target");
    }
    if !std::str::from_utf8(target).is_ok_and(is_valid_ncname) {
        return Err("invalid processing instruction target");
    }
    if target.eq_ignore_ascii_case(b"xml") {
        return Err("processing instruction target 'xml' is reserved");
    }
    Ok(())
}

/// Validates a processing instruction body (the bytes between `<?` and `?>`), rejecting empty
/// targets, non-`NCName` targets, and the reserved `xml` target.
#[doc(hidden)]
pub fn validate_xml_pi(body: &[u8]) -> Result<(), ParseError> {
    check_pi_target(body).map_err(|msg| ParseError::InvalidXmlDeclaration(msg.to_owned()))
}

/// Returns `true` if an XML comment body contains `--` or ends with `-`.
#[doc(hidden)]
pub fn is_invalid_xml_comment(body: &[u8]) -> bool {
    find_subslice(body, b"--").is_some() || body.ends_with(b"-")
}

fn read_pseudo_attr(bytes: &[u8], mut idx: usize) -> Result<(&[u8], &[u8], usize), PrologError> {
    let name_start = idx;
    while let Some(&b) = bytes.get(idx) {
        if !b.is_ascii_alphabetic() {
            break;
        }
        idx += 1;
    }
    if idx == name_start {
        return Err(PrologError::InvalidDeclaration(
            "expected attribute name in XML declaration".to_owned(),
        ));
    }
    let name = &bytes[name_start..idx];

    skip_xml_ws(bytes, &mut idx);
    if bytes.get(idx) != Some(&b'=') {
        return Err(PrologError::InvalidDeclaration(
            "expected '=' in XML declaration".to_owned(),
        ));
    }
    idx += 1;

    skip_xml_ws(bytes, &mut idx);
    let Some(quote @ (b'"' | b'\'')) = bytes.get(idx).copied() else {
        return Err(PrologError::InvalidDeclaration(
            "expected quoted value in XML declaration".to_owned(),
        ));
    };
    idx += 1;

    let val_start = idx;
    let Some(rel_end) = bytes[val_start..].iter().position(|&b| b == quote) else {
        return Err(PrologError::InvalidDeclaration(
            "unclosed attribute value in XML declaration".to_owned(),
        ));
    };
    let val = &bytes[val_start..val_start + rel_end];
    Ok((name, val, val_start + rel_end + 1))
}

fn parse_xml_decl(bytes: &[u8]) -> Result<usize, PrologError> {
    // Caller verified `bytes` starts with `b"<?xml"` followed by XML whitespace.
    let mut idx = 5;
    skip_xml_ws(bytes, &mut idx);

    let (name, val, next) = read_pseudo_attr(bytes, idx)?;
    if name != b"version" {
        return Err(PrologError::InvalidDeclaration(
            "XML declaration must begin with version".to_owned(),
        ));
    }
    if val != b"1.0" {
        return Err(PrologError::InvalidDeclaration(
            "only XML version 1.0 is supported".to_owned(),
        ));
    }
    idx = next;

    let mut saw_encoding = false;
    let mut saw_standalone = false;
    loop {
        let ws_start = idx;
        skip_xml_ws(bytes, &mut idx);
        let had_ws = idx > ws_start;

        let rest = bytes.get(idx..).unwrap_or_default();
        if rest.starts_with(b"?>") {
            return Ok(idx + 2);
        }
        if rest.is_empty() {
            return Err(PrologError::InvalidDeclaration(
                "unclosed XML declaration".to_owned(),
            ));
        }
        if !had_ws {
            return Err(PrologError::InvalidDeclaration(
                "missing whitespace in XML declaration".to_owned(),
            ));
        }

        let (name, val, next) = read_pseudo_attr(bytes, idx)?;
        match name {
            b"encoding" => {
                if saw_encoding || saw_standalone {
                    return Err(PrologError::InvalidDeclaration(
                        "duplicate or misplaced encoding in XML declaration".to_owned(),
                    ));
                }
                if !val.eq_ignore_ascii_case(b"UTF-8") {
                    return Err(PrologError::InvalidDeclaration(
                        "only UTF-8 XML encoding is supported".to_owned(),
                    ));
                }
                saw_encoding = true;
            }
            b"standalone" => {
                if saw_standalone {
                    return Err(PrologError::InvalidDeclaration(
                        "duplicate standalone in XML declaration".to_owned(),
                    ));
                }
                if val != b"yes" && val != b"no" {
                    return Err(PrologError::InvalidDeclaration(
                        "standalone must be 'yes' or 'no' in XML declaration".to_owned(),
                    ));
                }
                saw_standalone = true;
            }
            b"version" => {
                return Err(PrologError::InvalidDeclaration(
                    "duplicate version in XML declaration".to_owned(),
                ));
            }
            _ => {
                return Err(PrologError::InvalidDeclaration(
                    "unknown attribute in XML declaration".to_owned(),
                ));
            }
        }
        idx = next;
    }
}

/// Validates an XML 1.0 prolog (`XMLDecl? Misc*`) prior to parsing.
///
/// Expects callers to have already called [`strip_utf8_bom`] so a second leading BOM is rejected.
/// Rejects non-1.0 versions, non-UTF-8 encodings, misplaced/malformed XML declarations,
/// unclosed comments/PIs, `<!DOCTYPE` declarations, and unexpected markup or text before the
/// root element. Empty or whitespace-only inputs return `Ok(())` so the caller's parser reports
/// the missing root element.
fn validate_xml_prolog(input: &str) -> Result<(), PrologError> {
    let bytes = input.as_bytes();
    let mut idx = 0;

    if bytes.starts_with(b"<?xml") && bytes.get(5).is_some_and(|&b| is_xml_ws_byte(b)) {
        idx = parse_xml_decl(bytes)?;
    }

    loop {
        skip_xml_ws(bytes, &mut idx);
        let Some(&first) = bytes.get(idx) else {
            return Ok(());
        };
        if first != b'<' {
            return Err(PrologError::InvalidDeclaration(
                "unexpected content in XML prolog".to_owned(),
            ));
        }

        let rest = &bytes[idx..];
        if let Some(after_comment) = rest.strip_prefix(b"<!--") {
            let Some(end_rel) = find_subslice(after_comment, b"-->") else {
                return Err(PrologError::InvalidDeclaration(
                    "unclosed comment in XML prolog".to_owned(),
                ));
            };
            let body = &after_comment[..end_rel];
            if is_invalid_xml_comment(body) {
                return Err(PrologError::InvalidDeclaration(
                    "invalid '--' or trailing '-' in XML prolog comment".to_owned(),
                ));
            }
            idx += 4 + end_rel + 3;
        } else if let Some(after_pi) = rest.strip_prefix(b"<?") {
            let Some(end_rel) = find_subslice(after_pi, b"?>") else {
                return Err(PrologError::InvalidDeclaration(
                    "unclosed processing instruction in XML prolog".to_owned(),
                ));
            };
            let body = &after_pi[..end_rel];
            check_pi_target(body).map_err(|msg| PrologError::InvalidDeclaration(msg.to_owned()))?;
            idx += 2 + end_rel + 2;
        } else if rest.starts_with(b"<!") {
            let prefix_len = rest.len().min(9);
            if prefix_len >= 3
                && rest[..prefix_len].eq_ignore_ascii_case(&b"<!DOCTYPE"[..prefix_len])
            {
                return Err(PrologError::DtdNotAllowed);
            }
            return Err(PrologError::InvalidDeclaration(
                "unexpected markup declaration in XML prolog".to_owned(),
            ));
        } else {
            return Ok(());
        }
    }
}

thread_local! {
    static DEPTH_EXCEEDED: Cell<Option<usize>> = const { Cell::new(None) };
}

/// RAII guard returned by [`enter_depth`] that decrements its thread-local counter on drop.
#[doc(hidden)]
pub struct DepthGuard {
    key: &'static LocalKey<Cell<usize>>,
}

impl Drop for DepthGuard {
    fn drop(&mut self) {
        self.key
            .with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

/// Enters a bounded recursive deserialization frame, returning `Err(max)` and recording
/// the exceeded limit for [`deserialize_xml`] when `key` is already at or above `max`.
#[doc(hidden)]
pub fn enter_depth(key: &'static LocalKey<Cell<usize>>, max: usize) -> Result<DepthGuard, usize> {
    key.with(|depth| {
        let current = depth.get();
        if current >= max {
            DEPTH_EXCEEDED.with(|flag| {
                if flag.get().is_none() {
                    flag.set(Some(max));
                }
            });
            return Err(max);
        }
        depth.set(current + 1);
        Ok(DepthGuard { key })
    })
}

struct DepthExceededScope {
    prev: Option<usize>,
}

impl DepthExceededScope {
    fn enter() -> Self {
        Self {
            prev: DEPTH_EXCEEDED.with(|flag| flag.replace(None)),
        }
    }

    fn take() -> Option<usize> {
        DEPTH_EXCEEDED.with(Cell::take)
    }
}

impl Drop for DepthExceededScope {
    fn drop(&mut self) {
        DEPTH_EXCEEDED.with(|flag| flag.set(self.prev));
    }
}

/// Returns `true` if a `quick_xml::Reader::read_event` error corresponds to a malformed or
/// unclosed `<!DOCTYPE` declaration starting at `prev_pos` in `input`.
#[doc(hidden)]
pub fn is_doctype_read_error(input: &str, prev_pos: usize, err: &quick_xml::Error) -> bool {
    if matches!(
        err,
        quick_xml::Error::IllFormed(quick_xml::errors::IllFormedError::MissingDoctypeName)
    ) {
        return true;
    }
    const DOCTYPE: &[u8] = b"<!DOCTYPE";
    let bytes = input.as_bytes();
    let mut idx = prev_pos.min(bytes.len());
    skip_xml_ws(bytes, &mut idx);
    let rest = &bytes[idx..];
    if rest.len() >= DOCTYPE.len() {
        return rest[..DOCTYPE.len()].eq_ignore_ascii_case(DOCTYPE);
    }
    matches!(
        err,
        quick_xml::Error::Syntax(quick_xml::errors::SyntaxError::UnclosedDoctype)
    ) && !rest.is_empty()
        && DOCTYPE[..rest.len()].eq_ignore_ascii_case(rest)
}

/// Returns `true` if `bytes` consists solely of XML 1.0 whitespace characters
/// (`#x20`, `#x9`, `#xD`, `#xA`).
#[doc(hidden)]
#[inline]
pub fn is_xml_whitespace(bytes: &[u8]) -> bool {
    bytes.iter().copied().all(is_xml_ws_byte)
}

/// Trims leading and trailing XML 1.0 whitespace (`#x20`, `#x9`, `#xD`, `#xA`) from `s`.
#[must_use]
pub fn trim_xml_ws(s: &str) -> &str {
    s.trim_matches([' ', '\t', '\r', '\n'])
}

/// Returns the trimmed string slice when `value` is `Some` and non-empty after trimming XML 1.0
/// whitespace.
#[doc(hidden)]
pub fn non_empty_trimmed(value: Option<&str>) -> Option<&str> {
    value.map(trim_xml_ws).filter(|s| !s.is_empty())
}

/// Returns `true` if a metadata `protocolSupportEnumeration` attribute explicitly lists
/// the SAML 2.0 protocol namespace (per SAML 2.0 Metadata §2.4.1).
#[doc(hidden)]
pub fn supports_saml2_protocol(enumeration: Option<&str>) -> bool {
    enumeration.is_some_and(|protos| {
        protos
            .split([' ', '\t', '\r', '\n'])
            .any(|proto| proto == SAML_PROTOCOL_NS)
    })
}

fn deserialize_xml_inner<T: DeserializeOwned>(
    xml: &str,
    parse: impl FnOnce(&str) -> Result<T, ParseError>,
) -> Result<T, ParseError> {
    let input = prepare_xml_str(xml)?;
    let scope = DepthExceededScope::enter();
    let parsed = parse(input);
    let exceeded = DepthExceededScope::take();
    drop(scope);
    match parsed {
        Ok(value) => Ok(value),
        Err(err) => Err(match exceeded {
            Some(max) => ParseError::MaxDepthExceeded { max },
            None => err,
        }),
    }
}

/// Deserializes a single XML root element in a single pass, stripping at most one leading
/// UTF-8 BOM, rejecting disallowed XML 1.0 characters, validating the XML prolog, and
/// rejecting `<!DOCTYPE>` declarations, misplaced XML declarations, invalid processing
/// instructions or comments, invalid QNames/attributes/namespaces, exceeded nesting guards,
/// and trailing content.
#[doc(hidden)]
pub fn deserialize_xml<T: DeserializeOwned>(xml: &str) -> Result<T, ParseError> {
    deserialize_xml_inner(xml, crate::xml_de::deserialize_xml_str)
}

/// Like [`deserialize_xml`], additionally requiring the root element's local name to be in
/// `expected_locals` and its namespace URI to equal `expected_ns`.
#[doc(hidden)]
pub fn deserialize_xml_with_root<T: DeserializeOwned>(
    xml: &str,
    expected_locals: &[&str],
    expected_ns: &str,
) -> Result<T, ParseError> {
    deserialize_xml_inner(xml, |input| {
        crate::xml_de::deserialize_xml_str_with_root(input, expected_locals, expected_ns)
    })
}

fn check_xml_len(xml: &str, max_bytes: usize) -> Result<(), ParseError> {
    if xml.len() > max_bytes {
        return Err(ParseError::InputTooLarge {
            actual: xml.len(),
            max: max_bytes,
        });
    }
    Ok(())
}

/// Like [`deserialize_xml`], rejecting inputs whose UTF-8 byte length exceeds `max_bytes`.
#[doc(hidden)]
pub fn deserialize_xml_bounded<T: DeserializeOwned>(
    xml: &str,
    max_bytes: usize,
) -> Result<T, ParseError> {
    check_xml_len(xml, max_bytes)?;
    deserialize_xml(xml)
}

/// Like [`deserialize_xml_with_root`], rejecting inputs whose UTF-8 byte length exceeds
/// `max_bytes` before parsing.
#[doc(hidden)]
pub fn deserialize_xml_bounded_with_root<T: DeserializeOwned>(
    xml: &str,
    max_bytes: usize,
    expected_locals: &[&str],
    expected_ns: &str,
) -> Result<T, ParseError> {
    check_xml_len(xml, max_bytes)?;
    deserialize_xml_with_root(xml, expected_locals, expected_ns)
}

/// Like [`deserialize_xml_bounded_with_root`], additionally returning `(value, node_count, max_depth)`,
/// where `node_count` is `elem_count.saturating_add(1)` (counting the synthetic document root node to
/// match `samael-crypto`'s XML parser) and `max_depth` is the peak element nesting depth.
#[doc(hidden)]
pub fn deserialize_xml_bounded_strict_root<T: DeserializeOwned>(
    xml: &str,
    max_bytes: usize,
    expected_locals: &[&str],
    expected_ns: &str,
) -> Result<(T, u32, usize), ParseError> {
    check_xml_len(xml, max_bytes)?;
    deserialize_xml_inner(xml, |input| {
        crate::xml_de::deserialize_xml_str_strict_root(input, expected_locals, expected_ns)
    })
}

/// Like [`deserialize_xml_bounded_strict_root`], enforcing caller-supplied element nesting depth
/// and element count limits and optionally rejecting trailing comments/PIs after the root element.
#[doc(hidden)]
pub fn deserialize_xml_strict_root_with_limits<T: DeserializeOwned>(
    xml: &str,
    expected_locals: &[&str],
    expected_ns: &str,
    max_depth: usize,
    max_nodes: u32,
    allow_trailing_misc: bool,
) -> Result<T, ParseError> {
    deserialize_xml_inner(xml, |input| {
        crate::xml_de::deserialize_xml_str_strict_root_with_limits(
            input,
            expected_locals,
            expected_ns,
            max_depth,
            max_nodes,
            allow_trailing_misc,
        )
    })
}

/// Test helper that panics if `xml` is malformed, has no root element, or contains
/// any unbound element or attribute namespace prefix.
#[cfg(any(test, feature = "__test-utils"))]
#[doc(hidden)]
#[allow(clippy::panic)]
pub fn assert_strict_namespaces(xml: &str) {
    let mut reader = Reader::from_str(xml);
    let mut saw_root = false;
    let mut scratch = AttrScratch::new();
    let mut prefixes: Vec<Vec<u8>> = Vec::new();
    let mut frame_starts: Vec<usize> = Vec::new();
    let is_bound = |prefixes: &[Vec<u8>], prefix: &str| {
        prefix == "xml"
            || prefixes
                .iter()
                .rev()
                .any(|p| p.as_slice() == prefix.as_bytes())
    };
    loop {
        let event = reader
            .read_event()
            .unwrap_or_else(|e| panic!("invalid XML `{xml}`: {e}"));
        let is_empty = matches!(event, Event::Empty(_));
        match event {
            Event::Start(e) | Event::Empty(e) => {
                saw_root = true;
                let frame_start = prefixes.len();
                let mut attr_prefixes: Vec<&str> = Vec::new();
                let ((elem_prefix, _), _) = visit_valid_start_tag_attrs(
                    &e,
                    0,
                    &mut scratch,
                    |xmlns_prefix, _| {
                        if let Some(p) = xmlns_prefix {
                            prefixes.push(p.as_bytes().to_vec());
                        }
                        Ok(())
                    },
                    |attr_prefix, _, _| {
                        if let Some(p) = attr_prefix {
                            attr_prefixes.push(p);
                        }
                        Ok(())
                    },
                )
                .unwrap_or_else(|err| panic!("invalid start tag in `{xml}`: {err}"));
                for prefix in elem_prefix.into_iter().chain(attr_prefixes) {
                    assert!(
                        is_bound(&prefixes, prefix),
                        "unbound namespace prefix `{prefix}` on `{}` in `{xml}`",
                        e.name().as_ref()
                    );
                }
                if is_empty {
                    prefixes.truncate(frame_start);
                } else {
                    frame_starts.push(frame_start);
                }
            }
            Event::End(_) => {
                if let Some(frame_start) = frame_starts.pop() {
                    prefixes.truncate(frame_start);
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    assert!(frame_starts.is_empty(), "unclosed XML element in `{xml}`");
    assert!(saw_root, "expected at least one root element in `{xml}`");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ns::DEFAULT_MAX_XML_DEPTH;
    use jiff::SignedDuration;

    #[test]
    fn formatted_timestamp_extremes_and_flooring() {
        assert_eq!(MIN_SAML_TIMESTAMP.to_string(), "0001-01-01T00:00:00Z");
        let before_min = MIN_SAML_TIMESTAMP
            .checked_sub(SignedDuration::from_nanos(1))
            .unwrap();
        assert_eq!(before_min.to_string(), "0000-12-31T23:59:59.999999999Z");
        for ts in [Timestamp::MIN, before_min] {
            let mut start = BytesStart::new("Event");
            assert!(matches!(
                push_timestamp_attr(&mut start, "Ts", ts),
                Err(XmlWriteError::UnsupportedContent(_))
            ));
            assert!(matches!(
                push_opt_timestamp_attr(&mut start, "Opt", Some(ts)),
                Err(XmlWriteError::UnsupportedContent(_))
            ));
            assert!(start.attributes().next().is_none());
        }

        let min_plus = MIN_SAML_TIMESTAMP
            .checked_add(SignedDuration::from_nanos(999_999_999))
            .unwrap();
        for ts in [
            MIN_SAML_TIMESTAMP,
            min_plus,
            Timestamp::new(-2, 999_500_000).unwrap(),
            Timestamp::new(-1, -1).unwrap(),
            Timestamp::UNIX_EPOCH,
            Timestamp::new(1, 999_999_999).unwrap(),
            Timestamp::MAX,
        ] {
            let mut start = BytesStart::new("Event");
            push_timestamp_attr(&mut start, "Ts", ts).unwrap();
            let attr = start.try_get_attribute("Ts").unwrap().unwrap();
            assert_eq!(attr.value.as_ref(), ts.to_string());
        }

        let mut start = BytesStart::new("Event");
        let ts = Timestamp::new(1, 500_000_000).unwrap();
        push_timestamp_attr(&mut start, "Full", ts).unwrap();
        push_opt_timestamp_attr(&mut start, "Opt", Some(ts)).unwrap();
        push_opt_timestamp_attr(&mut start, "None", None).unwrap();
        push_opt_bool_attr(&mut start, "Flag", Some(true));
        push_opt_attr(&mut start, "Label", Some("ok"));
        let mut buf = Vec::new();
        Writer::new(&mut buf)
            .write_event(Event::Empty(start))
            .unwrap();
        assert_eq!(
            String::from_utf8(buf).unwrap(),
            r#"<Event Full="1970-01-01T00:00:01.5Z" Opt="1970-01-01T00:00:01.5Z" Flag="true" Label="ok"/>"#
        );
    }

    #[test]
    fn xml_name_allows_colons_and_requires_a_name_start_char() {
        for valid in [":foo", "a:b", "foo-bar_1.2", "a:b:c", "_", "名"] {
            assert!(is_valid_xml_name(valid), "{valid:?}");
        }
        for invalid in ["", "1foo", "first name", "-foo", ".foo"] {
            assert!(!is_valid_xml_name(invalid), "{invalid:?}");
        }
    }

    #[test]
    fn validate_xml_prolog_accepts_and_rejects_cases() {
        for valid in [
            "",
            " \t\r\n",
            "<root/>",
            r#"<?xml version="1.0"?><root/>"#,
            r#"<?xml version='1.0' encoding='utf-8' standalone='no'?><root/>"#,
            r#"<?xml version = "1.0" encoding = "UTF-8" standalone = "yes" ?><root/>"#,
            r#"<?xml-stylesheet type="text/xsl" href="s.xsl"?><root/>"#,
            r#"<?xml version="1.0"?><!-- comment --><?pi data?><root/>"#,
            r#"<?xml version="1.0"?><!----><root/>"#,
        ] {
            assert_eq!(
                validate_xml_prolog(valid),
                Ok(()),
                "expected valid prolog: {valid:?}"
            );
        }

        assert_eq!(
            validate_xml_prolog(strip_utf8_bom("\u{FEFF}<root/>")),
            Ok(())
        );
        assert!(matches!(
            validate_xml_prolog(strip_utf8_bom("\u{FEFF}\u{FEFF}<root/>")),
            Err(PrologError::InvalidDeclaration(_))
        ));

        for invalid in [
            r#" <?xml version="1.0"?><root/>"#,
            r#"<!-- c --><?xml version="1.0"?><root/>"#,
            r#"<?XML version="1.0"?><root/>"#,
            r#"<?xml?><root/>"#,
            r#"<?xml version="1.1"?><root/>"#,
            r#"<?xml version="1.0" encoding="ISO-8859-1"?><root/>"#,
            r#"<?xml version="1.0" encoding="UTF-16"?><root/>"#,
            r#"<?xml version="1.0" standalone="maybe"?><root/>"#,
            r#"<?xml version="1.0" standalone="yes" encoding="UTF-8"?><root/>"#,
            r#"<?xml version="1.0" version="1.0"?><root/>"#,
            r#"<?xml version="1.0"encoding="UTF-8"?><root/>"#,
            r#"<?xml version="1.0" extra="1"?><root/>"#,
            r#"<?xml encoding="UTF-8"?><root/>"#,
            r#"<?xml version="1.0""#,
            r#"<?xml version="1.0" "#,
            "<!-- unclosed<root/>",
            "<!-- a--b --><root/>",
            "<!-- trailing ---><root/>",
            "<!-----><root/>",
            "<?pi unclosed<root/>",
            "<??><root/>",
            "&#x20;<root/>",
            "text<root/>",
            "<![CDATA[x]]><root/>",
            "<!ELEMENT root EMPTY><root/>",
            "<!",
            "<!Dog>",
        ] {
            assert!(
                matches!(
                    validate_xml_prolog(invalid),
                    Err(PrologError::InvalidDeclaration(_))
                ),
                "expected InvalidDeclaration for: {invalid:?}"
            );
        }

        for dtd in [
            "<!DOCTYPE foo><root/>",
            "<!doctype foo><root/>",
            r#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY e "x">]><root/>"#,
            "<!-- ok --> <!DOCTYPE foo SYSTEM \"a.dtd\"><root/>",
            "<!D",
            "<!DO",
            "<!doctyp",
        ] {
            assert_eq!(
                validate_xml_prolog(dtd),
                Err(PrologError::DtdNotAllowed),
                "expected DtdNotAllowed for: {dtd:?}"
            );
        }
    }

    #[test]
    fn depth_guard_tracks_and_reports_max_depth() {
        thread_local! {
            static TEST_DEPTH: Cell<usize> = const { Cell::new(0) };
        }

        #[derive(Debug, PartialEq, Eq)]
        struct Node(Option<Box<Node>>);

        impl<'de> Deserialize<'de> for Node {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                let _guard = enter_depth(&TEST_DEPTH, 3)
                    .map_err(|max| serde::de::Error::custom(format!("max depth {max}")))?;
                #[derive(Deserialize)]
                struct Raw {
                    #[serde(rename = "Node")]
                    child: Option<Box<Node>>,
                }
                Ok(Node(Raw::deserialize(deserializer)?.child))
            }
        }

        let ok: Node = deserialize_xml("<Node><Node><Node/></Node></Node>").unwrap();
        assert!(ok.0.is_some());
        assert_eq!(TEST_DEPTH.with(Cell::get), 0);
        assert_eq!(DEPTH_EXCEEDED.with(Cell::get), None);

        let err =
            deserialize_xml::<Node>("<Node><Node><Node><Node/></Node></Node></Node>").unwrap_err();
        assert!(matches!(err, ParseError::MaxDepthExceeded { max: 3 }));
        assert_eq!(TEST_DEPTH.with(Cell::get), 0);
        assert_eq!(DEPTH_EXCEEDED.with(Cell::get), None);
    }

    #[test]
    fn depth_exceeded_scope_handles_ok_nesting_and_panic() {
        thread_local! {
            static INNER_DEPTH: Cell<usize> = const { Cell::new(0) };
        }

        #[derive(Debug, PartialEq, Eq)]
        struct SwallowLimit;

        impl<'de> Deserialize<'de> for SwallowLimit {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                let _ = serde::de::IgnoredAny::deserialize(deserializer)?;
                assert_eq!(enter_depth(&INNER_DEPTH, 0).err(), Some(0));
                Ok(Self)
            }
        }

        #[derive(Debug, PartialEq, Eq)]
        struct PanicAfterLimit;

        impl<'de> Deserialize<'de> for PanicAfterLimit {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                let _ = serde::de::IgnoredAny::deserialize(deserializer)?;
                assert_eq!(enter_depth(&INNER_DEPTH, 0).err(), Some(0));
                panic!("intentional unwind during deserialization");
            }
        }

        #[derive(Debug, PartialEq, Eq)]
        struct OuterNested;

        impl<'de> Deserialize<'de> for OuterNested {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                let _ = serde::de::IgnoredAny::deserialize(deserializer)?;
                let _g1 = enter_depth(&INNER_DEPTH, 2).unwrap();
                let _g2 = enter_depth(&INNER_DEPTH, 2).unwrap();
                assert_eq!(enter_depth(&INNER_DEPTH, 2).err(), Some(2));
                assert_eq!(
                    deserialize_xml::<SwallowLimit>("<S/>").unwrap(),
                    SwallowLimit
                );
                assert!(
                    std::panic::catch_unwind(|| deserialize_xml::<PanicAfterLimit>("<P/>"))
                        .is_err()
                );
                assert_eq!(DEPTH_EXCEEDED.with(Cell::get), Some(2));
                Err(serde::de::Error::custom("outer limit"))
            }
        }

        // Recording DEPTH_EXCEEDED without returning Err must not turn Ok into MaxDepthExceeded.
        assert_eq!(
            deserialize_xml::<SwallowLimit>("<S/>").unwrap(),
            SwallowLimit
        );
        assert_eq!(DEPTH_EXCEEDED.with(Cell::get), None);

        // Top-level unwind restores DEPTH_EXCEEDED cleanly.
        assert!(std::panic::catch_unwind(|| deserialize_xml::<PanicAfterLimit>("<P/>")).is_err());
        assert_eq!(DEPTH_EXCEEDED.with(Cell::get), None);

        // Nested calls isolate and restore the outer scope's recorded limit.
        let err = deserialize_xml::<OuterNested>("<O/>").unwrap_err();
        assert!(matches!(err, ParseError::MaxDepthExceeded { max: 2 }));
        assert_eq!(INNER_DEPTH.with(Cell::get), 0);
        assert_eq!(DEPTH_EXCEEDED.with(Cell::get), None);
    }

    #[test]
    fn deserialize_xml_bom_bounds_doctype_and_trailing() {
        #[derive(Debug, Deserialize, PartialEq, Eq)]
        struct Item {
            #[serde(rename = "@name")]
            name: String,
            #[serde(rename = "$value", default)]
            body: String,
        }

        let with_bom: Item = deserialize_xml("\u{FEFF}<Item name=\"x\">hello</Item>").unwrap();
        assert_eq!(
            with_bom,
            Item {
                name: "x".to_owned(),
                body: "hello".to_owned(),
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

        let with_bom_decl: Item =
            deserialize_xml("\u{FEFF}<?xml version=\"1.0\" encoding=\"UTF-8\"?><Item name=\"w\"/>")
                .unwrap();
        assert_eq!(with_bom_decl.name, "w");

        let with_pi: Item = deserialize_xml(
            r#"<Item name="p"><?xml-stylesheet type="text/xsl" href="s.xsl"?></Item>"#,
        )
        .unwrap();
        assert_eq!(with_pi.name, "p");

        for bad_ctrl in [
            "<Item name=\"x\">a\0b</Item>",
            "<Item name=\"x\">a\x01b</Item>",
            "<Item name=\"x\">a\x0Cb</Item>",
            "<Item name=\"x\">a\x1Fb</Item>",
            "<Item name=\"x\">a\u{FFFE}b</Item>",
            "<Item name=\"x\">a\u{FFFF}b</Item>",
        ] {
            assert!(
                matches!(
                    deserialize_xml::<Item>(bad_ctrl),
                    Err(ParseError::InvalidValue(_))
                ),
                "expected InvalidValue for disallowed char in: {bad_ctrl:?}"
            );
        }

        for bad_comment in [
            r#"<Item name="x"><!-- a--b --></Item>"#,
            r#"<Item name="x"><!-- trailing ---></Item>"#,
            r#"<Item name="x"><!-----></Item>"#,
            r#"<Item name="x"/><!-- a--b -->"#,
            r#"<Item name="x"/><!-- trailing --->"#,
            r#"<Item name="x"/><!----->"#,
        ] {
            assert!(
                matches!(
                    deserialize_xml::<Item>(bad_comment),
                    Err(ParseError::InvalidValue(_))
                ),
                "expected InvalidValue for invalid comment in: {bad_comment:?}"
            );
        }

        for bad_decl in [
            r#"<Item name="x"><?xml version="1.1"?></Item>"#,
            r#"<Item name="x"><?xml?></Item>"#,
            r#"<Item name="x"><?XML foo?></Item>"#,
            r#"<Item name="x"><? ?></Item>"#,
            r#"<Item name="x"><? foo?></Item>"#,
            r#"<Item name="x"><??></Item>"#,
            r#"<Item name="x"/><?xml version="1.0"?>"#,
            r#"<Item name="x"/><?XML foo?>"#,
            r#"<Item name="x"/><??>"#,
            r#"<Item name="x"/><? foo?>"#,
            r#"<? foo?><Item name="x"/>"#,
        ] {
            assert!(
                matches!(
                    deserialize_xml::<Item>(bad_decl),
                    Err(ParseError::InvalidXmlDeclaration(_))
                ),
                "expected InvalidXmlDeclaration for: {bad_decl}"
            );
        }

        assert!(matches!(
            deserialize_xml::<Item>(r#"<!DOCTYPE foo><Item name="x"/>"#),
            Err(ParseError::DtdNotAllowed)
        ));
        assert!(matches!(
            deserialize_xml::<Item>(r#"<Item name="x"/><!DOCTYPE foo>"#),
            Err(ParseError::DtdNotAllowed)
        ));
        assert!(matches!(
            deserialize_xml::<Item>(r#"<Item name="x"/><Other><!DOCTYPE foo>"#),
            Err(ParseError::DtdNotAllowed)
        ));
        assert!(matches!(
            deserialize_xml::<Item>(r#"<Item name="x"/><!-- unclosed"#),
            Err(ParseError::Xml(_))
        ));
        for trailing in [
            r#"<Item name="x"/><Other/>"#,
            r#"<Item name="x"/>trailing"#,
            r#"<Item name="x"/>  <Other/>"#,
            r#"<Item name="x"/><![CDATA[extra]]>"#,
            r#"<Item name="x"/>&#x20;"#,
        ] {
            assert!(
                matches!(
                    deserialize_xml::<Item>(trailing),
                    Err(ParseError::TrailingContent)
                ),
                "expected TrailingContent for: {trailing}"
            );
        }

        assert!(matches!(
            deserialize_xml::<Item>(""),
            Err(ParseError::Xml(_))
        ));
        assert!(matches!(
            deserialize_xml_bounded::<Item>(r#"<Item name="x"/>"#, 4),
            Err(ParseError::InputTooLarge { actual: 16, max: 4 })
        ));
    }

    #[test]
    fn helpers() {
        assert!(is_xml_whitespace(b""));
        assert!(is_xml_whitespace(b" \t\r\n"));
        assert!(!is_xml_whitespace(b"\x0c"));
        assert_eq!(non_empty_trimmed(Some("  hi \n")), Some("hi"));
        assert_eq!(non_empty_trimmed(Some("  ")), None);
        assert_eq!(
            non_empty_trimmed(Some("\u{00A0}hi\u{00A0}")),
            Some("\u{00A0}hi\u{00A0}")
        );
        assert_eq!(non_empty_trimmed(Some("\u{00A0}")), Some("\u{00A0}"));
        assert!(!supports_saml2_protocol(None));
        assert!(supports_saml2_protocol(Some(SAML_PROTOCOL_NS)));
        assert!(!supports_saml2_protocol(Some("")));
        assert!(!supports_saml2_protocol(Some(&format!(
            "urn:example\x0c{SAML_PROTOCOL_NS}"
        ))));
        assert!(!supports_saml2_protocol(Some(&format!(
            "{SAML_PROTOCOL_NS}\x0c"
        ))));
        assert!(supports_saml2_protocol(Some(&format!(
            "urn:example\t\r\n {SAML_PROTOCOL_NS}"
        ))));
        assert_eq!(find_subslice(b"abc--def", b"--"), Some(3));
        assert_eq!(find_subslice(b"ab", b"abc"), None);
        assert_eq!(find_subslice(b"abc", b""), Some(0));
    }

    #[test]
    fn xml_hardening_and_formatted_timestamp_traits() {
        assert_eq!(find_disallowed_xml_char("\u{FFFE}\x01"), Some('\u{FFFE}'));
        assert_eq!(find_disallowed_xml_char("\x01\u{FFFE}"), Some('\x01'));
        assert_eq!(find_disallowed_xml_char("ok\u{FFFF}"), Some('\u{FFFF}'));

        #[derive(Debug, Deserialize)]
        struct Wrapper {
            #[serde(rename = "@name")]
            name: String,
        }

        #[derive(Debug, Deserialize)]
        struct Item {
            #[serde(rename = "@name")]
            name: String,
            #[serde(rename = "$value", default)]
            body: String,
        }

        let depth_128 = format!(
            "<Wrapper name=\"ok\">{}{}</Wrapper>",
            "<a>".repeat(DEFAULT_MAX_XML_DEPTH - 1),
            "</a>".repeat(DEFAULT_MAX_XML_DEPTH - 1),
        );
        assert_eq!(deserialize_xml::<Wrapper>(&depth_128).unwrap().name, "ok");

        let depth_129 = format!(
            "<Wrapper name=\"no\">{}{}</Wrapper>",
            "<a>".repeat(DEFAULT_MAX_XML_DEPTH),
            "</a>".repeat(DEFAULT_MAX_XML_DEPTH),
        );
        assert!(matches!(
            deserialize_xml::<Wrapper>(&depth_129),
            Err(ParseError::MaxDepthExceeded {
                max: DEFAULT_MAX_XML_DEPTH
            })
        ));

        let mut too_many_ns = String::from(r#"<Wrapper name="x""#);
        for i in 0..=MAX_XML_NS_PER_ELEMENT {
            too_many_ns.push_str(&format!(r#" xmlns:p{i}="urn:example:{i}""#));
        }
        too_many_ns.push_str("/>");
        assert!(matches!(
            deserialize_xml::<Wrapper>(&too_many_ns),
            Err(ParseError::InvalidValue(_))
        ));

        for bad_ref in [
            "&#x1;",
            "&#x0;",
            "&#x0000;",
            "&#xFFFE;",
            "&#xFFFF;",
            "&#xD800;",
            "&#x110000;",
            "&unknown;",
        ] {
            let xml = format!(r#"<Item name="x">{bad_ref}</Item>"#);
            assert!(
                matches!(
                    deserialize_xml::<Item>(&xml),
                    Err(ParseError::InvalidValue(_))
                ),
                "expected InvalidValue for ref {bad_ref}"
            );
            let attr_xml = format!(r#"<Item name="{bad_ref}"/>"#);
            assert!(
                matches!(
                    deserialize_xml::<Item>(&attr_xml),
                    Err(ParseError::InvalidValue(_))
                ),
                "expected InvalidValue for attr ref {bad_ref}"
            );
        }

        let leading_zero_text: Item =
            deserialize_xml(r#"<Item name="&#x00000041;">&#x00000041;</Item>"#).unwrap();
        assert_eq!(leading_zero_text.name, "A");
        assert_eq!(leading_zero_text.body, "A");
        assert!(validate_xml_general_ref(b"#x000000000041").is_ok());
        assert!(matches!(
            validate_xml_general_ref(b"#x0000"),
            Err(ParseError::InvalidValue(_))
        ));

        assert!(matches!(
            deserialize_xml::<Wrapper>(r#"<Wrapper name="x"><Ignored a="1" a="1"/></Wrapper>"#),
            Err(ParseError::InvalidValue(_))
        ));
        assert!(matches!(
            deserialize_xml::<Wrapper>(r#"<Wrapper name="x"><Ignored a="&#x1;"/></Wrapper>"#),
            Err(ParseError::InvalidValue(_))
        ));

        for bad_pi in [
            "<?pi=1?>",
            "<?pi:sub?>",
            "<?xml=1?>",
            "<?pi?x?>",
            "<?pi\u{00A0}x?>",
            "<?pi©x?>",
            "<?xml\u{00A0}x?>",
            "<?1pi?>",
            "<?-pi?>",
            "<?.pi?>",
        ] {
            assert!(
                matches!(
                    deserialize_xml::<Wrapper>(&format!(r#"{bad_pi}<Wrapper name="x"/>"#)),
                    Err(ParseError::InvalidXmlDeclaration(_))
                ),
                "expected InvalidXmlDeclaration for prolog PI {bad_pi}"
            );
            assert!(
                matches!(
                    deserialize_xml::<Wrapper>(&format!(r#"<Wrapper name="x">{bad_pi}</Wrapper>"#)),
                    Err(ParseError::InvalidXmlDeclaration(_))
                ),
                "expected InvalidXmlDeclaration for body PI {bad_pi}"
            );
        }
        for ok_pi in [
            r#"<?xml-stylesheet type="text/xsl" href="a.xsl"?>"#,
            "<?pi.v1 data?>",
            "<?pi_1?>",
            "<?\u{03C0} data?>",
        ] {
            assert!(
                deserialize_xml::<Wrapper>(&format!(r#"{ok_pi}<Wrapper name="x"/>"#)).is_ok(),
                "expected Ok for valid PI {ok_pi}"
            );
        }

        // Reserved `xmlns` bindings and empty prefixes/URIs are rejected even inside ignored elements.
        for bad_ns in [
            r#"xmlns:="urn:example""#,
            r#"xmlns:p="""#,
            r#"xmlns:xmlns="urn:example""#,
            r#"xmlns:xml="urn:example""#,
            r#"xmlns:xml="http://www.w3.org/2000/xmlns/""#,
            r#"xmlns:a="http://www.w3.org/XML/1998/namespace""#,
            r#"xmlns:b="http://www.w3.org/2000/xmlns/""#,
            r#"xmlns="http://www.w3.org/XML/1998/namespace""#,
            r#"xmlns="http://www.w3.org/2000/xmlns/""#,
        ] {
            let xml = format!(r#"<Wrapper name="x"><Ignored {bad_ns}/></Wrapper>"#);
            assert!(
                matches!(
                    deserialize_xml::<Wrapper>(&xml),
                    Err(ParseError::InvalidValue(_))
                ),
                "expected InvalidValue for ignored-element {bad_ns}"
            );
        }
        assert!(
            deserialize_xml::<Wrapper>(&format!(
                r#"<Wrapper name="x"><Ignored xmlns="" xmlns:xml="{XML_NAMESPACE}"/></Wrapper>"#
            ))
            .is_ok()
        );

        // Many long distinct prefixes with a shared prefix resolve in O(1) via `NsScope`'s map
        // rather than triggering a quadratic `NsReader` scan budget.
        let mut heavy = String::from(r#"<Wrapper name="x""#);
        let pad = "a".repeat(994);
        for i in 0..256 {
            heavy.push_str(&format!(r#" xmlns:{pad}{i:05}="urn:example:{i}""#));
        }
        for i in 0..200 {
            heavy.push_str(&format!(r#" {pad}{i:05}:k="v""#));
        }
        heavy.push_str("/>");
        assert_eq!(deserialize_xml::<Wrapper>(&heavy).unwrap().name, "x");
    }

    #[test]
    fn xml_de_regression_f1_f3_f5_f6_f7() {
        use crate::attribute::AttributeValue;
        use crate::ns::{XML_XS_NS, XML_XSI_NS};

        #[derive(Debug, Deserialize, PartialEq, Eq)]
        struct Root {
            #[serde(rename = "@ID")]
            id: Option<String>,
            #[serde(rename = "@xml:lang")]
            lang: Option<String>,
            #[serde(rename = "Val")]
            val: Option<AttributeValue>,
        }

        // F1: sibling scoped xmlns declarations never leak across elements (even when > 1024 total).
        let mut f1 = String::from("<Root>");
        for i in 0..1_200 {
            f1.push_str(&format!(r#"<a xmlns:p{i:04}="urn:example:{i}"><b/></a>"#));
        }
        f1.push_str(&format!(r#"<ext xmlns:xsi="{XML_XSI_NS}"><c/></ext>"#));
        // Because `xsi` does not leak from `<ext>`, an unbound `xsi:` prefix fails XML Namespaces 1.0,
        // and rebinding `xsi` to a non-XSI URI treats `xsi:nil` as a foreign attribute (not XMLSchema-instance).
        let mut f1_unbound = f1.clone();
        f1_unbound.push_str(r#"<Val xsi:nil="true">admin</Val></Root>"#);
        assert!(matches!(
            deserialize_xml::<Root>(&f1_unbound),
            Err(ParseError::InvalidValue(_))
        ));
        f1.push_str(r#"<Val xmlns:xsi="urn:not-xsi" xsi:nil="true">admin</Val></Root>"#);
        let parsed_f1: Root = deserialize_xml(&f1).expect("sibling xmlns must not leak");
        assert_eq!(
            parsed_f1.val.as_ref().and_then(|v| v.value.as_deref()),
            Some("admin")
        );

        // F3: xml:* and non-xmlns prefixed `foo:xmlns` attributes are valid per Namespaces 1.0 §3;
        // invalid QNames, xmlns:xmlns, expanded duplicates, and <xmlns:Foo/> are rejected.
        let with_lang: Root = deserialize_xml(r#"<Root xml:lang="en-US"/>"#).unwrap();
        assert_eq!(with_lang.lang.as_deref(), Some("en-US"));
        let with_foo_xmlns: Root =
            deserialize_xml(r#"<Root xmlns:foo="urn:example" foo:xmlns="1"/>"#).unwrap();
        assert_eq!(with_foo_xmlns.lang, None);
        assert_eq!(with_foo_xmlns.id, None);

        for bad_qname in [
            r#"<Root :foo="1"/>"#,
            r#"<Root foo:="1"/>"#,
            r#"<Root xmlns:a:b="urn:example"/>"#,
            r#"<Root xmlns:xmlns="urn:example"/>"#,
            r#"<Root xmlns:a="urn:same" xmlns:b="urn:same" a:x="1" b:x="2"/>"#,
            r#"<xmlns:Foo/>"#,
            r#"<Root><:Bad/></Root>"#,
            r#"<Root><a:b:c/></Root>"#,
        ] {
            assert!(
                matches!(
                    deserialize_xml::<Root>(bad_qname),
                    Err(ParseError::InvalidValue(_))
                ),
                "expected InvalidValue for {bad_qname}"
            );
        }

        // Duplicate detection past the 16-attribute hash-table promotion threshold.
        let mut many_attrs = String::from("<Root");
        for i in 0..24 {
            many_attrs.push_str(&format!(r#" a{i}="{i}""#));
        }
        many_attrs.push_str(r#" a7="dup"/>"#);
        assert!(matches!(
            deserialize_xml::<Root>(&many_attrs),
            Err(ParseError::InvalidValue(_))
        ));

        // F5: foreign prefixed attributes cannot spoof unprefixed `@ID`.
        let spoofed: Root =
            deserialize_xml(r#"<Root xmlns:ext="urn:evil" ext:ID="evil"/>"#).unwrap();
        assert_eq!(spoofed.id, None);
        let both: Root =
            deserialize_xml(r#"<Root xmlns:ext="urn:evil" ext:ID="evil" ID="real"/>"#).unwrap();
        assert_eq!(both.id.as_deref(), Some("real"));

        // F6: literal `<` in attribute value, `]]>` in text, and embedded `<!DOCTYPE>` rejected.
        assert!(matches!(
            deserialize_xml::<Root>(r#"<Root ID="a<b"/>"#),
            Err(ParseError::InvalidValue(_))
        ));
        assert!(matches!(
            deserialize_xml::<Root>(r#"<Root>abc]]>def</Root>"#),
            Err(ParseError::InvalidValue(_))
        ));
        assert!(matches!(
            deserialize_xml::<Root>(r#"<Root><!DOCTYPE></Root>"#),
            Err(ParseError::DtdNotAllowed)
        ));
        assert!(matches!(
            deserialize_xml::<Root>(r#"<Root><!DOCTYPE foo></Root>"#),
            Err(ParseError::DtdNotAllowed)
        ));

        // Overlong xmlns URI exceeds MAX_XMLNS_URI_BYTES.
        let long_uri = format!(
            r#"<Root xmlns:p="{}"/>"#,
            "a".repeat(MAX_XMLNS_URI_BYTES + 1)
        );
        assert!(matches!(
            deserialize_xml::<Root>(&long_uri),
            Err(ParseError::InvalidValue(_))
        ));

        // F7: xsi:nil="true" rejects non-empty text (including whitespace) and child elements;
        // empty xsi:nil="true" yields value: None; structured child elements fail AttributeValue.
        let nil_empty: AttributeValue = deserialize_xml(&format!(
            r#"<AttributeValue xmlns:xsi="{XML_XSI_NS}" xsi:nil="true"/>"#
        ))
        .unwrap();
        assert_eq!(nil_empty.value, None);
        let nil_open_close: AttributeValue = deserialize_xml(&format!(
            r#"<AttributeValue xmlns:xsi="{XML_XSI_NS}" xmlns:xs="{XML_XS_NS}" xsi:type="xs:string" xsi:nil="1"></AttributeValue>"#
        ))
        .unwrap();
        assert_eq!(nil_open_close.attribute_type.as_deref(), Some("xs:string"));
        assert_eq!(nil_open_close.value, None);

        for bad_nil in [
            format!(
                r#"<AttributeValue xmlns:xsi="{XML_XSI_NS}" xsi:nil="true">admin</AttributeValue>"#
            ),
            format!(
                r#"<AttributeValue xmlns:xsi="{XML_XSI_NS}" xsi:nil="true"> </AttributeValue>"#
            ),
            format!(
                r#"<AttributeValue xmlns:xsi="{XML_XSI_NS}" xsi:nil="true"><child/></AttributeValue>"#
            ),
            r#"<AttributeValue><child/></AttributeValue>"#.to_owned(),
            r#"<AttributeValue><child>x</child></AttributeValue>"#.to_owned(),
        ] {
            assert!(
                matches!(
                    deserialize_xml::<AttributeValue>(&bad_nil),
                    Err(ParseError::InvalidValue(_))
                ),
                "expected InvalidValue for {bad_nil}"
            );
        }

        // Externally-tagged enum and unit-enum-from-element-text dispatch.
        #[derive(Debug, Deserialize, PartialEq, Eq)]
        struct Leaf {
            #[serde(rename = "@v")]
            v: String,
        }
        #[derive(Debug, Deserialize, PartialEq, Eq)]
        enum Choice {
            #[serde(rename = "Alpha")]
            Alpha(Leaf),
        }
        #[derive(Debug, Deserialize, PartialEq, Eq)]
        enum Format {
            #[serde(rename = "urn:fmt:a")]
            A,
        }
        assert_eq!(
            deserialize_xml::<Choice>(r#"<Alpha v="1"/>"#).unwrap(),
            Choice::Alpha(Leaf { v: "1".to_owned() })
        );
        // Foreign namespace must not match externally-tagged variant name.
        assert!(matches!(
            deserialize_xml::<Choice>(r#"<ext:Alpha xmlns:ext="urn:evil" v="1"/>"#),
            Err(ParseError::Xml(_))
        ));
        // Text matching a newtype variant name inside an unknown root must not be accepted.
        assert!(matches!(
            deserialize_xml::<Choice>(r#"<Other>Alpha</Other>"#),
            Err(ParseError::Xml(_))
        ));
        assert_eq!(
            deserialize_xml::<Format>(
                r#"<md:Fmt xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"> urn:fmt:a </md:Fmt>"#
            )
            .unwrap(),
            Format::A
        );

        // Coalesced text across comments and whitespace-only text elimination.
        #[derive(Debug, Deserialize, PartialEq, Eq)]
        struct TextBox {
            #[serde(rename = "$text")]
            text: Option<String>,
        }
        assert_eq!(
            deserialize_xml::<TextBox>("<T>foo<!-- c -->   <!-- d -->bar</T>")
                .unwrap()
                .text
                .as_deref(),
            Some("foo   bar")
        );
        assert_eq!(
            deserialize_xml::<TextBox>("<T>   <!-- c -->   </T>")
                .unwrap()
                .text,
            None
        );

        // Conditions child namespace isolation and explicit-map repeated elements.
        #[derive(Debug, Default, PartialEq, Eq)]
        struct SeqWrap {
            items: Vec<String>,
        }
        crate::impl_xml_struct_deserialize! {
            for SeqWrap ("SeqWrap child", "SeqWrap") {
                vec {
                    "Item" => items,
                }
            }
        }
        assert_eq!(
            deserialize_xml::<SeqWrap>("<W><Item>a</Item><!-- c --><Item>b</Item></W>")
                .unwrap()
                .items,
            vec!["a", "b"]
        );
        // Derived Conditions ignores/qualifies non-assertion namespace children.
        #[derive(Debug, Deserialize, PartialEq, Eq)]
        struct Conditions {
            #[serde(rename = "OneTimeUse")]
            one_time_use: Option<IgnoredElement>,
        }
        let foreign_cond: Conditions = deserialize_xml(
            r#"<saml2:Conditions xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ext="urn:evil"><ext:OneTimeUse/></saml2:Conditions>"#,
        )
        .unwrap();
        assert_eq!(foreign_cond.one_time_use, None);
        let real_cond: Conditions = deserialize_xml(
            r#"<saml2:Conditions xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"><saml2:OneTimeUse/></saml2:Conditions>"#,
        )
        .unwrap();
        assert_eq!(real_cond.one_time_use, Some(IgnoredElement));

        // remd:contactType maps to @remd:contactType when bound to REMD_NAMESPACE.
        #[derive(Debug, Deserialize, PartialEq, Eq)]
        struct Contact {
            #[serde(rename = "@contactType")]
            contact_type: Option<String>,
            #[serde(rename = "@remd:contactType")]
            remd: Option<String>,
        }
        let contact: Contact = deserialize_xml(
            r#"<Contact xmlns:r="http://refeds.org/metadata" xmlns:ext="urn:ext" contactType="other" r:contactType="urn:sec" ext:contactType="spoof"/>"#,
        )
        .unwrap();
        assert_eq!(contact.contact_type.as_deref(), Some("other"));
        assert_eq!(contact.remd.as_deref(), Some("urn:sec"));
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Conditions(Vec<String>);

    impl<'de> Deserialize<'de> for Conditions {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> serde::de::Visitor<'de> for V {
                type Value = Conditions;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("Conditions")
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut keys = Vec::new();
                    while let Some(k) = map.next_key::<String>()? {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        keys.push(k);
                    }
                    Ok(Conditions(keys))
                }
            }
            d.deserialize_struct("Conditions", &["OneTimeUse"], V)
        }
    }

    #[test]
    fn xml_de_regression_r7() {
        use crate::ns::XML_XSI_NS;

        #[derive(Debug, Deserialize, PartialEq, Eq)]
        struct Wrapper {
            #[serde(rename = "@name")]
            name: String,
        }

        #[derive(Debug, Deserialize, PartialEq, Eq)]
        struct Node {
            #[serde(rename = "Node")]
            child: Option<Box<Node>>,
        }

        // R7-H1: long namespace URI with many prefixed attrs across nested elements stays compact,
        // while duplicate expanded-name attributes with the same 2048-byte URI are still rejected.
        let long_uri = "a".repeat(MAX_XMLNS_URI_BYTES);
        let mut attr_chunk = String::new();
        for i in 0..500 {
            attr_chunk.push_str(&format!(r#" p:k{i:04}="""#));
        }
        let mut nested_xml = format!(r#"<Node xmlns:p="{long_uri}"{attr_chunk}>"#);
        for _ in 0..63 {
            nested_xml.push_str("<Node");
            nested_xml.push_str(&attr_chunk);
            nested_xml.push('>');
        }
        for _ in 0..64 {
            nested_xml.push_str("</Node>");
        }
        assert!(
            deserialize_xml::<Node>(&nested_xml)
                .unwrap()
                .child
                .is_some()
        );
        assert_eq!(
            deserialize_xml::<Wrapper>(&format!(r#"<Wrapper name="ok">{nested_xml}</Wrapper>"#))
                .unwrap()
                .name,
            "ok"
        );

        let dup_long = format!(
            r#"<Wrapper name="x" xmlns:a="{long_uri}" xmlns:b="{long_uri}" a:foo="1" b:foo="2"/>"#
        );
        assert!(matches!(
            deserialize_xml::<Wrapper>(&dup_long),
            Err(ParseError::InvalidValue(_))
        ));
        let dup_long_ignored = format!(
            r#"<Wrapper name="x"><Ignored xmlns:a="{long_uri}" xmlns:b="{long_uri}" a:foo="1" b:foo="2"/></Wrapper>"#
        );
        assert!(matches!(
            deserialize_xml::<Wrapper>(&dup_long_ignored),
            Err(ParseError::InvalidValue(_))
        ));

        // R7-M2: xsi:nil="true" enforced on unit, unit_struct, ignored_any, unit_variant, and
        // nested elements inside ignored subtrees; empty xsi:nil="true" succeeds.
        #[derive(Debug, Deserialize, PartialEq, Eq)]
        struct UnitStruct;

        #[derive(Debug, Deserialize, PartialEq, Eq)]
        enum UnitChoice {
            Tag,
        }

        for bad in [
            format!(
                r#"<Wrapper name="x"><Ignored xmlns:xsi="{XML_XSI_NS}" xsi:nil="true">bad</Ignored></Wrapper>"#
            ),
            format!(
                r#"<Wrapper name="x"><Ignored xmlns:xsi="{XML_XSI_NS}" xsi:nil="true"> </Ignored></Wrapper>"#
            ),
            format!(
                r#"<Wrapper name="x"><Ignored xmlns:xsi="{XML_XSI_NS}" xsi:nil="true"><c/></Ignored></Wrapper>"#
            ),
            format!(
                r#"<Wrapper name="x"><Outer><Inner xmlns:xsi="{XML_XSI_NS}" xsi:nil="true">bad</Inner></Outer></Wrapper>"#
            ),
            format!(
                r#"<Wrapper name="x">text<Ignored xmlns:xsi="{XML_XSI_NS}" xsi:nil="true">bad</Ignored></Wrapper>"#
            ),
        ] {
            assert!(
                matches!(
                    deserialize_xml::<Wrapper>(&bad),
                    Err(ParseError::InvalidValue(_))
                ),
                "expected InvalidValue for {bad}"
            );
        }
        assert!(matches!(
            deserialize_xml::<()>(&format!(
                r#"<Tag xmlns:xsi="{XML_XSI_NS}" xsi:nil="true">bad</Tag>"#
            )),
            Err(ParseError::InvalidValue(_))
        ));
        assert!(matches!(
            deserialize_xml::<UnitStruct>(&format!(
                r#"<Tag xmlns:xsi="{XML_XSI_NS}" xsi:nil="true"><c/></Tag>"#
            )),
            Err(ParseError::InvalidValue(_))
        ));
        assert!(matches!(
            deserialize_xml::<UnitChoice>(&format!(
                r#"<Tag xmlns:xsi="{XML_XSI_NS}" xsi:nil="true">bad</Tag>"#
            )),
            Err(ParseError::InvalidValue(_))
        ));
        assert!(
            deserialize_xml::<()>(&format!(
                r#"<Tag xmlns:xsi="{XML_XSI_NS}" xsi:nil="true"/>"#
            ))
            .is_ok()
        );
        assert!(
            deserialize_xml::<UnitChoice>(&format!(
                r#"<Tag xmlns:xsi="{XML_XSI_NS}" xsi:nil="true"/>"#
            ))
            .is_ok()
        );
        assert_eq!(
            deserialize_xml::<Wrapper>(&format!(
                r#"<Wrapper name="x"><Ignored xmlns:xsi="{XML_XSI_NS}" xsi:nil="true"/><Outer>hi<Empty/></Outer></Wrapper>"#
            ))
            .unwrap()
            .name,
            "x"
        );

        // R7-L5: visitor returning early with a pending child skips both child and parent
        // while enforcing xsi:nil on the unconsumed child.
        #[derive(Debug, PartialEq, Eq)]
        struct StopOnFirstKey;

        impl<'de> Deserialize<'de> for StopOnFirstKey {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> serde::de::Visitor<'de> for V {
                    type Value = StopOnFirstKey;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("element")
                    }
                    fn visit_map<A: serde::de::MapAccess<'de>>(
                        self,
                        mut map: A,
                    ) -> Result<Self::Value, A::Error> {
                        let _ = map.next_key::<String>()?;
                        Ok(StopOnFirstKey)
                    }
                }
                d.deserialize_struct("Stop", &[], V)
            }
        }
        assert_eq!(
            deserialize_xml::<StopOnFirstKey>("<Outer><Child>ok</Child><After/></Outer>").unwrap(),
            StopOnFirstKey
        );
        assert!(matches!(
            deserialize_xml::<StopOnFirstKey>(&format!(
                r#"<Outer><Child xmlns:xsi="{XML_XSI_NS}" xsi:nil="true">bad</Child></Outer>"#
            )),
            Err(ParseError::InvalidValue(_))
        ));

        // R7-M3: explicit `xmlns=""` and unbound prefixes inside bound `<Conditions>` emit a
        // qualified unknown key (`"{}"`), while legacy un-namespaced `<Conditions>` still works.
        assert_eq!(
            deserialize_xml::<Conditions>(
                r#"<saml2:Conditions xmlns="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"><OneTimeUse xmlns=""/></saml2:Conditions>"#,
            )
            .unwrap()
            .0,
            vec!["{}"]
        );
        assert!(matches!(
            deserialize_xml::<Conditions>(
                r#"<saml2:Conditions xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"><ext:OneTimeUse/></saml2:Conditions>"#,
            ),
            Err(ParseError::InvalidValue(_))
        ));
        assert_eq!(
            deserialize_xml::<Conditions>(
                r#"<saml2:Conditions xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ext="urn:ext"><ext:OneTimeUse/></saml2:Conditions>"#,
            )
            .unwrap()
            .0,
            vec!["{}"]
        );
        assert_eq!(
            deserialize_xml::<Conditions>(
                r#"<saml2:Conditions xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"><OneTimeUse/></saml2:Conditions>"#,
            )
            .unwrap()
            .0,
            vec!["{}"]
        );
        assert_eq!(
            deserialize_xml::<Conditions>(
                r#"<Conditions xmlns="urn:oasis:names:tc:SAML:2.0:assertion"><OneTimeUse/></Conditions>"#,
            )
            .unwrap()
            .0,
            vec!["OneTimeUse"]
        );
        assert!(matches!(
            deserialize_xml::<Conditions>(
                "<saml2:Conditions><saml2:OneTimeUse/></saml2:Conditions>"
            ),
            Err(ParseError::InvalidValue(_))
        ));
        assert_eq!(
            deserialize_xml::<Conditions>("<Conditions><OneTimeUse/></Conditions>")
                .unwrap()
                .0,
            vec!["OneTimeUse"]
        );

        // R7-L4: trailing 128-deep tree reports TrailingContent, not MaxDepthExceeded.
        let deep_128 = format!(
            "{}{}",
            "<a>".repeat(DEFAULT_MAX_XML_DEPTH),
            "</a>".repeat(DEFAULT_MAX_XML_DEPTH)
        );
        assert!(matches!(
            deserialize_xml::<Wrapper>(&format!(r#"<Wrapper name="x"/>{deep_128}"#)),
            Err(ParseError::TrailingContent)
        ));

        // R7-L6: `$value` unit-enum fallback rejects child elements.
        #[derive(Debug, Deserialize, PartialEq, Eq)]
        enum Fmt {
            #[serde(rename = "urn:fmt:a")]
            A,
        }
        #[derive(Debug, Deserialize, PartialEq, Eq)]
        struct ValueEnumWrap {
            #[serde(rename = "$value")]
            v: Option<Fmt>,
        }
        assert!(matches!(
            deserialize_xml::<ValueEnumWrap>("<W><Other>urn:fmt:a</Other></W>"),
            Err(ParseError::InvalidValue(_))
        ));
    }

    #[test]
    fn attr_scratch_hysteresis_alternating_and_shrink() {
        let keys: Vec<String> = (0..MAX_XML_ATTRS_PER_ELEMENT)
            .map(|i| format!("k{i:04}"))
            .collect();
        let mut scratch = AttrScratch::new();
        let fill = |s: &mut AttrScratch, n: usize| {
            s.clear();
            for k in &keys[..n] {
                assert!(s.insert(k.as_bytes()));
            }
        };

        fill(&mut scratch, MAX_XML_ATTRS_PER_ELEMENT);
        let peak_cap = scratch.buckets.capacity();
        assert!(peak_cap > 256);

        // Alternating 17 and 2048 keeps bucket capacity pinned without thrashing.
        for _ in 0..16 {
            fill(&mut scratch, 17);
            assert!(scratch.buckets.capacity() >= peak_cap);
            fill(&mut scratch, MAX_XML_ATTRS_PER_ELEMENT);
            assert!(scratch.buckets.capacity() >= peak_cap);
        }

        // 8 consecutive small-hashed clears release the oversized bucket table.
        for i in 1..=8 {
            fill(&mut scratch, 17);
            assert!(
                scratch.buckets.capacity() >= peak_cap,
                "shrunk early at {i}"
            );
        }
        scratch.clear();
        assert_eq!(scratch.buckets.capacity(), 0);

        // Non-hashed (<= 16-entry) clears interleaved between small-hashed clears do not
        // reset the shrink streak.
        fill(&mut scratch, MAX_XML_ATTRS_PER_ELEMENT);
        let peak_cap = scratch.buckets.capacity();
        assert!(peak_cap > 256);
        for i in 1..=8 {
            fill(&mut scratch, 17);
            assert!(
                scratch.buckets.capacity() >= peak_cap,
                "shrunk early at {i}"
            );
            fill(&mut scratch, 4);
        }
        assert_eq!(scratch.buckets.capacity(), 0);
    }

    #[test]
    fn xml_de_regression_r9() {
        use crate::attribute::AttributeValue;
        use crate::ns::{DEFAULT_MAX_XML_NODES, SAML_ASSERTION_NS, XML_XSI_NS};

        #[derive(Debug, Deserialize, PartialEq, Eq)]
        struct Wrapper {
            #[serde(rename = "@name", default)]
            name: String,
        }

        // Perf H2: text_buf capacity is not pinned onto tiny strings after a large $value.
        #[derive(Debug, Deserialize)]
        struct Mixed {
            #[serde(rename = "$value")]
            _big: Option<String>,
            #[serde(rename = "Tag")]
            tag: String,
            #[serde(rename = "Esc")]
            esc: String,
        }
        let big_payload = format!("{}&amp;{}", "x".repeat(4096), "y".repeat(4096));
        let mixed_xml = format!("<Mixed>{big_payload}<Tag>a</Tag><Esc>a&amp;b</Esc></Mixed>");
        let mixed: Mixed = deserialize_xml(&mixed_xml).unwrap();
        assert_eq!(mixed.tag, "a");
        assert!(mixed.tag.capacity() <= 256);
        assert_eq!(mixed.esc, "a&b");
        assert!(mixed.esc.capacity() <= 256);

        // XML L3: adjacent attributes without whitespace are rejected.
        for bad in [
            r#"<Wrapper a="1"b="2"/>"#,
            r#"<Wrapper a='1'b='2'/>"#,
            r#"<Wrapper><Ignored a="1"b="2"/></Wrapper>"#,
        ] {
            assert!(
                matches!(deserialize_xml::<Wrapper>(bad), Err(ParseError::Xml(_))),
                "expected Xml error for {bad}"
            );
        }

        // XML L4: invalid xsi:nil boolean is rejected (including in skipped elements).
        for bad in [
            format!(r#"<Wrapper xmlns:xsi="{XML_XSI_NS}" xsi:nil="invalid"/>"#),
            format!(r#"<Wrapper><Ignored xmlns:xsi="{XML_XSI_NS}" xsi:nil="yes"/></Wrapper>"#),
        ] {
            assert!(
                matches!(
                    deserialize_xml::<Wrapper>(&bad),
                    Err(ParseError::InvalidValue(_))
                ),
                "expected InvalidValue for {bad}"
            );
        }
        assert!(
            deserialize_xml::<Wrapper>(&format!(
                r#"<Wrapper xmlns:xsi="{XML_XSI_NS}" xsi:nil="false">ok</Wrapper>"#
            ))
            .is_ok()
        );
        assert!(
            deserialize_xml::<Wrapper>(&format!(
                r#"<Wrapper xmlns:xsi="{XML_XSI_NS}" xsi:nil="0">ok</Wrapper>"#
            ))
            .is_ok()
        );

        // Sequence deserialization is intentionally unsupported (repeated children use map visitors).
        assert!(matches!(
            deserialize_xml::<Vec<Wrapper>>("<Wrapper/>"),
            Err(ParseError::Xml(_))
        ));

        // M1 + Crypto L1: unprefixed <Conditions> inside prefix-bound <saml:Assertion> is treated
        // as foreign (ignored); prefixed <saml:Conditions> inherits the bound-namespace count and
        // qualifies unprefixed <OneTimeUse/> as "{}"; unbound <ext:Conditions> is rejected.
        #[derive(Debug, Deserialize)]
        struct AssertionWrap {
            #[serde(rename = "Conditions")]
            conditions: Option<Conditions>,
        }

        let unprefixed_cond_xml = format!(
            r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}"><Conditions><OneTimeUse/></Conditions></saml:Assertion>"#
        );
        let unprefixed_assertion: AssertionWrap = deserialize_xml(&unprefixed_cond_xml).unwrap();
        assert!(unprefixed_assertion.conditions.is_none());

        let bound_xml = format!(
            r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}"><saml:Conditions><OneTimeUse/><saml:OneTimeUse/></saml:Conditions></saml:Assertion>"#
        );
        let assertion: AssertionWrap = deserialize_xml(&bound_xml).unwrap();
        assert_eq!(assertion.conditions.unwrap().0, vec!["{}", "OneTimeUse"]);

        let unbound_cond_xml = format!(
            r#"<saml:Assertion xmlns:saml="{SAML_ASSERTION_NS}"><ext:Conditions><OneTimeUse/><saml:OneTimeUse/></ext:Conditions></saml:Assertion>"#
        );
        assert!(matches!(
            deserialize_xml::<AssertionWrap>(&unbound_cond_xml),
            Err(ParseError::InvalidValue(_))
        ));

        // XML L6: <!Dog> returns ParseError::Xml, not DtdNotAllowed; truncated <!DO returns DtdNotAllowed.
        assert!(matches!(
            deserialize_xml::<Wrapper>("<Wrapper><!Dog></Wrapper>"),
            Err(ParseError::Xml(_))
        ));
        assert!(matches!(
            deserialize_xml::<Wrapper>("<Wrapper/><!Dog>"),
            Err(ParseError::Xml(_))
        ));
        assert!(matches!(
            deserialize_xml::<Wrapper>("<Wrapper><!DO"),
            Err(ParseError::DtdNotAllowed)
        ));
        assert!(matches!(
            deserialize_xml::<Wrapper>("<!DO"),
            Err(ParseError::DtdNotAllowed)
        ));

        // XML M1: elem_count > DEFAULT_MAX_XML_NODES returns MaxNodesExceeded.
        let mut at_limit = String::with_capacity((DEFAULT_MAX_XML_NODES as usize) * 4 + 16);
        at_limit.push_str("<W>");
        for _ in 1..DEFAULT_MAX_XML_NODES {
            at_limit.push_str("<a/>");
        }
        at_limit.push_str("</W>");
        assert!(deserialize_xml::<Wrapper>(&at_limit).is_ok());
        let mut over_limit = String::with_capacity((DEFAULT_MAX_XML_NODES as usize) * 4 + 20);
        over_limit.push_str("<W>");
        for _ in 0..DEFAULT_MAX_XML_NODES {
            over_limit.push_str("<a/>");
        }
        over_limit.push_str("</W>");
        assert!(matches!(
            deserialize_xml::<Wrapper>(&over_limit),
            Err(ParseError::MaxNodesExceeded {
                max: DEFAULT_MAX_XML_NODES
            })
        ));

        // API H1: ToXmlDocument::to_writer_document works via opaque XmlWriter.
        struct DocVal(AttributeValue);
        impl ToXml for DocVal {
            fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
                self.0.write_xml(writer)
            }
        }
        impl ToXmlDocument for DocVal {}
        let val = DocVal(AttributeValue {
            attribute_type: Some("xs:string".to_owned()),
            value: Some("hi".to_owned()),
        });
        let mut buf = Vec::new();
        val.to_writer_document(&mut buf).unwrap();
        let doc = String::from_utf8(buf).unwrap();
        assert_eq!(doc, val.to_xml_document().unwrap());
        assert!(doc.starts_with(r#"<?xml version="1.0" encoding="UTF-8"?>"#));

        let mut xw = XmlWriter::new(Vec::new());
        let val_ref = &val;
        ToXmlDocument::write_xml_document(&val_ref, &mut xw).unwrap();
        assert_eq!(String::from_utf8(xw.into_inner()).unwrap(), doc);

        struct NotDebug;
        let writer = XmlWriter::new(NotDebug);
        assert_eq!(format!("{writer:?}"), "XmlWriter { .. }");
    }

    #[test]
    fn deserialize_xml_with_root_validates_local_and_bound_namespace() {
        use crate::ns::{SAML_ASSERTION_NS, XML_DSIG_NS};

        #[derive(Debug, Default, Deserialize, PartialEq, Eq)]
        struct Req {
            #[serde(rename = "@ID")]
            id: Option<String>,
        }

        let locals = &["LogoutRequest"];
        // Matching local with default or prefixed expected namespace.
        for ok in [
            format!(r#"<LogoutRequest xmlns="{SAML_PROTOCOL_NS}" ID="1"/>"#),
            format!(r#"<LogoutRequest xmlns="{SAML_PROTOCOL_NS}" ID="1"></LogoutRequest>"#),
            format!(r#"<saml2p:LogoutRequest xmlns:saml2p="{SAML_PROTOCOL_NS}" ID="1"/>"#),
            format!(
                r#"<saml2p:LogoutRequest xmlns:saml2p="{SAML_PROTOCOL_NS}" xmlns="urn:other" ID="1"/>"#
            ),
            // Prefixed expected namespace with sibling foreign declaration.
            format!(
                r#"<saml2p:LogoutRequest xmlns:saml2p="{SAML_PROTOCOL_NS}" xmlns:other="urn:other" ID="1"/>"#
            ),
            // Leading whitespace, comment, and XML declaration.
            format!(
                "  <!-- prolog -->\n<samlp:LogoutRequest xmlns:samlp=\"{SAML_PROTOCOL_NS}\" ID=\"1\"/>"
            ),
        ] {
            let parsed: Req = deserialize_xml_with_root(&ok, locals, SAML_PROTOCOL_NS)
                .unwrap_or_else(|err| panic!("expected Ok for {ok:?}, got {err}"));
            assert_eq!(parsed.id.as_deref(), Some("1"));
        }

        // Entity-escaped xmlns URI is normalized before comparison.
        let escaped: Req =
            deserialize_xml_with_root(r#"<LogoutRequest xmlns="urn:a&amp;b"/>"#, locals, "urn:a&b")
                .unwrap();
        assert_eq!(escaped, Req::default());

        // Wrong local name.
        for bad_local in [
            "<AuthnRequest/>".to_owned(),
            format!(r#"<saml2p:AuthnRequest xmlns:saml2p="{SAML_PROTOCOL_NS}"/>"#),
            r#"<AuthnRequest xmlns="urn:evil"/>"#.to_owned(),
        ] {
            let err =
                deserialize_xml_with_root::<Req>(&bad_local, locals, SAML_PROTOCOL_NS).unwrap_err();
            assert!(
                matches!(&err, ParseError::InvalidValue(msg) if msg == "unexpected root element `AuthnRequest`"),
                "unexpected error for {bad_local:?}: {err:?}"
            );
        }

        // Unbound default namespace, explicit empty namespace, wrong foreign/SAML namespace.
        for bad_ns in [
            r#"<LogoutRequest ID="1"/>"#.to_owned(),
            r#"<LogoutRequest xmlns:other="urn:other" ID="1"/>"#.to_owned(),
            r#"<LogoutRequest xmlns=""/>"#.to_owned(),
            r#"<LogoutRequest xmlns=""></LogoutRequest>"#.to_owned(),
            r#"<LogoutRequest xmlns="urn:evil"/>"#.to_owned(),
            r#"<LogoutRequest xmlns="urn:evil"></LogoutRequest>"#.to_owned(),
            r#"<p:LogoutRequest xmlns:p="urn:evil"/>"#.to_owned(),
            format!(r#"<LogoutRequest xmlns="{XML_DSIG_NS}"/>"#),
            format!(r#"<ds:LogoutRequest xmlns:ds="{XML_DSIG_NS}"/>"#),
            format!(r#"<saml:LogoutRequest xmlns:saml="{SAML_ASSERTION_NS}"/>"#),
            r#"<xml:LogoutRequest/>"#.to_owned(),
        ] {
            let err =
                deserialize_xml_with_root::<Req>(&bad_ns, locals, SAML_PROTOCOL_NS).unwrap_err();
            assert!(
                matches!(&err, ParseError::InvalidValue(msg) if msg == "unexpected root namespace for `LogoutRequest`"),
                "unexpected error for {bad_ns:?}: {err:?}"
            );
        }

        // Empty root element with a dynamic foreign URI must not match `expected_ns = ""`
        // (guards against resolving `ns_id` after `leave_element()` pops the root frame).
        let err =
            deserialize_xml_with_root::<Req>(r#"<LogoutRequest xmlns="urn:evil"/>"#, locals, "")
                .unwrap_err();
        assert!(matches!(err, ParseError::InvalidValue(_)));
        assert!(
            deserialize_xml_with_root::<Req>(r#"<LogoutRequest xmlns=""/>"#, locals, "").is_ok()
        );

        // Root validation runs before deserializing `T` (so missing required fields don't mask it).
        #[derive(Debug, Deserialize)]
        struct StrictReq {
            #[serde(rename = "@Required")]
            _required: String,
        }
        let err = deserialize_xml_with_root::<StrictReq>("<Other/>", locals, SAML_PROTOCOL_NS)
            .unwrap_err();
        assert!(
            matches!(&err, ParseError::InvalidValue(msg) if msg == "unexpected root element `Other`")
        );
        let err = deserialize_xml_with_root::<StrictReq>(
            r#"<LogoutRequest xmlns="urn:evil"/>"#,
            locals,
            SAML_PROTOCOL_NS,
        )
        .unwrap_err();
        assert!(
            matches!(&err, ParseError::InvalidValue(msg) if msg == "unexpected root namespace for `LogoutRequest`")
        );

        // `expected_locals` with 2 entries.
        let two = &["AuthnRequest", "LogoutRequest"];
        let authn_ok = format!(r#"<AuthnRequest xmlns="{SAML_PROTOCOL_NS}"/>"#);
        let logout_ok = format!(r#"<LogoutRequest xmlns="{SAML_PROTOCOL_NS}"/>"#);
        let resp_bad = format!(r#"<Response xmlns="{SAML_PROTOCOL_NS}"/>"#);
        assert!(deserialize_xml_with_root::<Req>(&authn_ok, two, SAML_PROTOCOL_NS).is_ok());
        assert!(deserialize_xml_with_root::<Req>(&logout_ok, two, SAML_PROTOCOL_NS).is_ok());
        assert!(matches!(
            deserialize_xml_with_root::<Req>(&resp_bad, two, SAML_PROTOCOL_NS),
            Err(ParseError::InvalidValue(_))
        ));

        // `max_bytes` is checked before root/namespace validation.
        let oversized = "<Wrong/>";
        assert!(matches!(
            deserialize_xml_bounded_with_root::<Req>(oversized, 4, locals, SAML_PROTOCOL_NS),
            Err(ParseError::InputTooLarge { actual: 8, max: 4 })
        ));
        assert!(matches!(
            deserialize_xml_bounded_with_root::<Req>(oversized, 8, locals, SAML_PROTOCOL_NS),
            Err(ParseError::InvalidValue(_))
        ));

        // `impl_xml_parse!` 4-arg form (single and multiple locals, with trailing commas).
        #[derive(Debug, Default, Deserialize, PartialEq, Eq)]
        struct OneRoot;
        crate::impl_xml_parse!(OneRoot, "a one-root", ["One"], SAML_PROTOCOL_NS);
        let one_ok = format!(r#"<One xmlns="{SAML_PROTOCOL_NS}"/>"#);
        assert_eq!(one_ok.parse::<OneRoot>().unwrap(), OneRoot);
        assert_eq!(OneRoot::from_xml(&one_ok).unwrap(), OneRoot);
        assert!(matches!(
            OneRoot::from_xml_with_max_bytes("<Two/>", 2),
            Err(ParseError::InputTooLarge { actual: 6, max: 2 })
        ));
        assert!(matches!(
            "<Two/>".parse::<OneRoot>(),
            Err(ParseError::InvalidValue(_))
        ));

        #[derive(Debug, Default, Deserialize, PartialEq, Eq)]
        struct TwoRoot;
        crate::impl_xml_parse!(
            TwoRoot,
            "a two-root",
            ["First", "Second",],
            SAML_PROTOCOL_NS,
        );
        let first_ok = format!(r#"<First xmlns="{SAML_PROTOCOL_NS}"/>"#);
        let second_ok = format!(r#"<Second xmlns="{SAML_PROTOCOL_NS}"/>"#);
        assert_eq!(first_ok.parse::<TwoRoot>().unwrap(), TwoRoot);
        assert_eq!(TwoRoot::from_xml(&first_ok).unwrap(), TwoRoot);
        assert_eq!(
            TwoRoot::from_xml_with_max_bytes(&second_ok, 128).unwrap(),
            TwoRoot
        );
        assert!(matches!(
            r#"<First xmlns="urn:evil"/>"#.parse::<TwoRoot>(),
            Err(ParseError::InvalidValue(_))
        ));

        // XmlWriter rejects XML 1.0 disallowed characters.
        let bad_attr = crate::attribute::AttributeValue {
            attribute_type: None,
            value: Some("bad\x00char".to_owned()),
        };
        assert!(matches!(
            bad_attr.to_xml(),
            Err(XmlWriteError::InvalidChar('\x00'))
        ));
        let bad_attr2 = crate::attribute::AttributeValue {
            attribute_type: Some("xs:string\u{FFFF}".to_owned()),
            value: Some("ok".to_owned()),
        };
        assert!(matches!(
            bad_attr2.to_xml(),
            Err(XmlWriteError::InvalidChar('\u{FFFF}'))
        ));
    }

    #[test]
    fn deserialize_xml_bounded_strict_root_enforces_ns_prefixes_metrics_and_bounds() {
        #[derive(Debug, Default, Deserialize, PartialEq, Eq)]
        struct Req {
            #[serde(rename = "@ID")]
            id: Option<String>,
        }

        let locals = &["Req"];
        let limit = 4096;

        // Explicit default and prefixed namespaces (empty and non-empty roots, bound/xml attrs).
        for ok in [
            format!(r#"<Req xmlns="{SAML_PROTOCOL_NS}" ID="1"/>"#),
            format!(r#"<Req xmlns="{SAML_PROTOCOL_NS}" ID="1"></Req>"#),
            format!(r#"<p:Req xmlns:p="{SAML_PROTOCOL_NS}" ID="1"/>"#),
            format!(r#"<p:Req xmlns:p="{SAML_PROTOCOL_NS}" xmlns="urn:other" ID="1"></p:Req>"#),
            format!(r#"<p:Req xmlns:p="{SAML_PROTOCOL_NS}" xml:lang="en" p:a="1" ID="1"/>"#),
            format!(
                r#"<p:Req xmlns:p="{SAML_PROTOCOL_NS}" xmlns:q="urn:q" p:a="1" q:b="2" ID="1"/>"#
            ),
        ] {
            let (parsed, node_count, max_depth) =
                deserialize_xml_bounded_strict_root::<Req>(&ok, limit, locals, SAML_PROTOCOL_NS)
                    .unwrap_or_else(|err| panic!("expected Ok for {ok:?}, got {err}"));
            assert_eq!(parsed.id.as_deref(), Some("1"));
            assert_eq!((node_count, max_depth), (2, 1));
        }

        // Entity-escaped xmlns URI is normalized before matching `expected_ns`.
        let (escaped, node_count, max_depth) = deserialize_xml_bounded_strict_root::<Req>(
            r#"<Req xmlns="urn:a&amp;b" ID="e"/>"#,
            limit,
            locals,
            "urn:a&b",
        )
        .unwrap();
        assert_eq!(escaped.id.as_deref(), Some("e"));
        assert_eq!((node_count, max_depth), (2, 1));

        // Nested children report accurate `node_count` (`elem_count + 1`) and `max_depth`.
        let nested = format!(
            r#"<p:Req xmlns:p="{SAML_PROTOCOL_NS}" ID="n"><p:A/><p:B><p:C/></p:B><p:D><p:E><p:F/></p:E></p:D></p:Req>"#
        );
        let (parsed, node_count, max_depth) =
            deserialize_xml_bounded_strict_root::<Req>(&nested, limit, locals, SAML_PROTOCOL_NS)
                .unwrap();
        assert_eq!(parsed.id.as_deref(), Some("n"));
        assert_eq!((node_count, max_depth), (8, 4));

        // Empty root vs nested single child and sibling empty elements.
        let flat_children = format!(r#"<Req xmlns="{SAML_PROTOCOL_NS}"><A/><B></B></Req>"#);
        let (_, node_count, max_depth) = deserialize_xml_bounded_strict_root::<Req>(
            &flat_children,
            limit,
            locals,
            SAML_PROTOCOL_NS,
        )
        .unwrap();
        assert_eq!((node_count, max_depth), (4, 2));

        // Text, comments, processing instructions, and CDATA do not count toward `node_count`.
        let with_misc = format!(
            r#"<Req xmlns="{SAML_PROTOCOL_NS}">text<!--comment--><?pi x?><A><![CDATA[...]]></A></Req>"#
        );
        let (_, node_count, max_depth) =
            deserialize_xml_bounded_strict_root::<Req>(&with_misc, limit, locals, SAML_PROTOCOL_NS)
                .unwrap();
        assert_eq!((node_count, max_depth), (3, 2));

        // Reject missing/wrong root namespace (including `xmlns=""` and `xml:`).
        for bad_ns in [
            "<Req/>",
            r#"<Req xmlns:other="urn:other"/>"#,
            r#"<Req xmlns=""/>"#,
            r#"<Req xmlns="urn:evil"/>"#,
            r#"<p:Req xmlns:p="urn:evil"/>"#,
            "<xml:Req/>",
        ] {
            let err =
                deserialize_xml_bounded_strict_root::<Req>(bad_ns, limit, locals, SAML_PROTOCOL_NS)
                    .unwrap_err();
            assert!(
                matches!(&err, ParseError::InvalidValue(msg) if msg == "unexpected root namespace for `Req`"),
                "unexpected error for {bad_ns:?}: {err:?}"
            );
        }

        // When `expected_ns == ""`, `<Req/>` is rejected while `<Req xmlns=""/>` is accepted.
        let err =
            deserialize_xml_bounded_strict_root::<Req>("<Req/>", limit, locals, "").unwrap_err();
        assert!(
            matches!(&err, ParseError::InvalidValue(msg) if msg == "unexpected root namespace for `Req`"),
            "unexpected error for un-namespaced root with empty expected_ns: {err:?}"
        );
        let (empty_ns, node_count, max_depth) =
            deserialize_xml_bounded_strict_root::<Req>(r#"<Req xmlns=""/>"#, limit, locals, "")
                .unwrap();
        assert_eq!(empty_ns, Req::default());
        assert_eq!((node_count, max_depth), (2, 1));

        // Reject wrong root local name even with the expected namespace.
        let wrong_local = format!(r#"<Other xmlns="{SAML_PROTOCOL_NS}"/>"#);
        let err = deserialize_xml_bounded_strict_root::<Req>(
            &wrong_local,
            limit,
            locals,
            SAML_PROTOCOL_NS,
        )
        .unwrap_err();
        assert!(
            matches!(&err, ParseError::InvalidValue(msg) if msg == "unexpected root element `Other`"),
            "unexpected error for wrong local name: {err:?}"
        );

        // Reject unbound element prefixes on root and descendants.
        for bad_elem_prefix in [
            "<p:Req/>".to_owned(),
            format!(r#"<p:Req xmlns:p="{SAML_PROTOCOL_NS}"><bogus:Child/></p:Req>"#),
            format!(
                r#"<p:Req xmlns:p="{SAML_PROTOCOL_NS}"><p:A><bogus:B></bogus:B></p:A></p:Req>"#
            ),
        ] {
            let err = deserialize_xml_bounded_strict_root::<Req>(
                &bad_elem_prefix,
                limit,
                locals,
                SAML_PROTOCOL_NS,
            )
            .unwrap_err();
            assert!(
                matches!(&err, ParseError::InvalidValue(msg) if msg.contains("unbound namespace prefix")),
                "unexpected error for {bad_elem_prefix:?}: {err:?}"
            );
        }

        // Reject unbound attribute prefixes on root (1st and 2nd) and descendants.
        for bad_attr_prefix in [
            format!(r#"<p:Req xmlns:p="{SAML_PROTOCOL_NS}" bogus:a="1"/>"#),
            format!(r#"<p:Req xmlns:p="{SAML_PROTOCOL_NS}" p:a="1" bogus:b="2"/>"#),
            format!(r#"<p:Req xmlns:p="{SAML_PROTOCOL_NS}"><p:Child bogus:a="1"/></p:Req>"#),
        ] {
            let err = deserialize_xml_bounded_strict_root::<Req>(
                &bad_attr_prefix,
                limit,
                locals,
                SAML_PROTOCOL_NS,
            )
            .unwrap_err();
            assert!(
                matches!(&err, ParseError::InvalidValue(msg) if msg.contains("unbound attribute namespace prefix")),
                "unexpected error for {bad_attr_prefix:?}: {err:?}"
            );
        }

        // `max_bytes` is enforced before root/namespace/prefix validation (`len`, `len - 1`, `0`).
        let bad = "<Other/>";
        assert!(matches!(
            deserialize_xml_bounded_strict_root::<Req>(bad, 0, locals, SAML_PROTOCOL_NS),
            Err(ParseError::InputTooLarge { actual: 8, max: 0 })
        ));
        assert!(matches!(
            deserialize_xml_bounded_strict_root::<Req>(
                bad,
                bad.len() - 1,
                locals,
                SAML_PROTOCOL_NS
            ),
            Err(ParseError::InputTooLarge { actual: 8, max: 7 })
        ));
        assert!(matches!(
            deserialize_xml_bounded_strict_root::<Req>(bad, bad.len(), locals, SAML_PROTOCOL_NS),
            Err(ParseError::InvalidValue(msg)) if msg == "unexpected root element `Other`"
        ));
    }

    #[test]
    fn impl_xml_struct_deserialize_evaluates_max_once_and_shrinks() {
        thread_local! {
            static MAX_EVALS: Cell<usize> = const { Cell::new(0) };
        }
        fn max_items() -> usize {
            MAX_EVALS.with(|c| c.set(c.get() + 1));
            9
        }

        #[derive(Debug, Deserialize)]
        struct Item {
            #[serde(default, rename = "@v")]
            _v: u8,
        }

        #[derive(Debug)]
        struct BoundedList {
            items: Vec<Item>,
        }

        crate::impl_xml_struct_deserialize! {
            for BoundedList ("an item", "a BoundedList element") {
                vec {
                    "Item" => items [max = max_items()],
                }
            }
        }

        MAX_EVALS.with(|c| c.set(0));
        let ok_xml = format!("<BoundedList>{}</BoundedList>", "<Item/>".repeat(9));
        let parsed: BoundedList = deserialize_xml(&ok_xml).unwrap();
        assert_eq!(parsed.items.len(), 9);
        assert_eq!(parsed.items.capacity(), 9);
        assert_eq!(MAX_EVALS.with(Cell::get), 9);

        MAX_EVALS.with(|c| c.set(0));
        let over_xml = format!("<BoundedList>{}</BoundedList>", "<Item/>".repeat(10));
        assert!(deserialize_xml::<BoundedList>(&over_xml).is_err());
        assert_eq!(MAX_EVALS.with(Cell::get), 10);
    }

    mod props {
        use std::collections::BTreeSet;

        use hegel::generators as gs;
        use hegel::{TestCase, one_of};

        use super::*;
        use crate::attribute::{Attribute as SamlAttribute, AttributeValue};
        use crate::key_info::KeyInfo;

        struct AttrScratchModel {
            subject: AttrScratch,
            model: BTreeSet<Vec<u8>>,
        }

        #[hegel::state_machine]
        impl AttrScratchModel {
            #[rule]
            fn insert(&mut self, tc: TestCase) {
                let k = tc.draw(one_of!(
                    gs::vecs(gs::integers::<u8>().max_value(3)).max_size(3),
                    gs::binary().max_size(32),
                ));
                assert_eq!(self.subject.insert(&k), self.model.insert(k));
            }

            #[rule]
            fn insert_pair(&mut self, tc: TestCase) {
                let ns_id = tc.draw(one_of!(
                    gs::integers::<u32>().max_value(3),
                    gs::integers::<u32>(),
                ));
                let local = tc.draw(gs::binary().max_size(16));
                let combined = [ns_id.to_ne_bytes().as_slice(), &local].concat();
                assert_eq!(
                    self.subject.insert_pair(ns_id, &local),
                    self.model.insert(combined)
                );
            }

            #[rule(weight = 0.5)]
            fn insert_burst(&mut self, tc: TestCase) {
                let n = if tc.draw(gs::weighted_booleans(0.15)) {
                    tc.draw(gs::integers::<usize>().min_value(260).max_value(300))
                } else {
                    tc.draw(gs::integers::<usize>().min_value(17).max_value(40))
                };
                let salt = tc.draw(gs::integers::<u8>());
                for i in 0..n {
                    let key = format!("{salt}:{i}");
                    assert_eq!(
                        self.subject.insert(key.as_bytes()),
                        self.model.insert(key.into_bytes())
                    );
                }
            }

            #[rule]
            fn clear(&mut self, _: TestCase) {
                self.subject.clear();
                self.model.clear();
            }

            #[invariant(always_run)]
            fn matches_model(&self, _: TestCase) {
                assert_eq!(self.subject.spans.len(), self.model.len());
                if self.model.is_empty() {
                    assert!(!self.subject.hashed);
                    assert!(self.subject.bytes.is_empty());
                    assert!(self.subject.next.is_empty());
                    assert!(self.subject.buckets.is_empty());
                }
                if self.subject.hashed {
                    assert_eq!(self.subject.next.len(), self.subject.spans.len());
                    assert!(self.subject.buckets.len() <= self.subject.spans.len());
                } else {
                    assert!(self.subject.spans.len() <= SMALL_ATTR_SCAN_LIMIT);
                }
            }
        }

        fn draw_xml_tag_like_string(tc: &TestCase) -> String {
            const TOKENS_NO_NUL: &[&str] = &[
                "<", ">", "/", "=", "\"", "'", ":", "&", ";", "!", "?", "-", " ", "\r", "\n", "a",
                "b", "x", "xmlns", "\u{00A0}",
            ];
            let len = tc.draw(gs::integers::<usize>().max_value(128));
            let mut out = String::with_capacity(len);
            for _ in 0..len {
                if tc.draw(gs::weighted_booleans(1.0 / 21.0)) {
                    out.push('\u{0000}');
                } else {
                    out.push_str(tc.draw(gs::sampled_from(TOKENS_NO_NUL)));
                }
            }
            out
        }

        fn draw_xml_attr_string(tc: &TestCase) -> String {
            // XML 1.0 §3.3.3 whitespace characters (`\t`, `\n`, `\r`) are encoded as character references.
            const WEIGHTED: &[char] = &[' ', '\t', '\n', '\r', '<', '>', '&', '"', '\'', ':'];
            let ch = one_of!(
                gs::sampled_from(WEIGHTED),
                gs::characters()
                    .min_codepoint(0x20)
                    .exclude_characters("\u{FFFE}\u{FFFF}")
                    .include_characters("\t\n\r"),
            );
            tc.draw(gs::vecs(ch).max_size(64)).into_iter().collect()
        }

        fn draw_xml_text_string(tc: &TestCase) -> String {
            // Literal `\r` is encoded as `&#xD;` so XML 1.0 §2.11 does not alter round-tripped text;
            // empty and whitespace-only strings round-trip identically.
            const WEIGHTED: &[char] = &[' ', '\t', '\n', '\r', '<', '>', '&', '"', '\'', ']'];
            let ch = one_of!(
                gs::sampled_from(WEIGHTED),
                gs::characters()
                    .min_codepoint(0x20)
                    .exclude_characters("\u{FFFE}\u{FFFF}")
                    .include_characters("\t\n\r"),
            );
            tc.draw(gs::vecs(ch).max_size(64)).into_iter().collect()
        }

        fn draw_opt_xml_attr_string(tc: &TestCase) -> Option<String> {
            tc.draw(gs::booleans()).then(|| draw_xml_attr_string(tc))
        }

        fn draw_xml_ncname(tc: &TestCase) -> String {
            const START: &[char] = &['a', 'z', 'A', 'Z', '_'];
            const CONT: &[char] = &['a', 'z', 'A', 'Z', '0', '9', '_', '-', '.'];
            let head = tc.draw(gs::sampled_from(START));
            let tail = tc.draw(gs::vecs(gs::sampled_from(CONT)).max_size(16));
            let mut out = String::with_capacity(1 + tail.len());
            out.push(head);
            out.extend(tail);
            out
        }

        fn draw_saml_attribute(tc: &TestCase) -> SamlAttribute {
            let friendly_name = draw_opt_xml_attr_string(tc);
            let name = draw_xml_attr_string(tc);
            let name_format = draw_opt_xml_attr_string(tc);
            let count = tc.draw(gs::integers::<usize>().max_value(6));
            let mut values = Vec::with_capacity(count);
            for _ in 0..count {
                let attribute_type = if tc.draw(gs::booleans()) {
                    let kind = tc.draw(gs::integers::<u8>().max_value(4));
                    let local = draw_xml_ncname(tc);
                    Some(match kind {
                        0 => local,
                        1 => format!("xs:{local}"),
                        2 => format!("xsi:{local}"),
                        3 => format!("saml2:{local}"),
                        _ => format!("{{urn:example:custom}}{local}"),
                    })
                } else {
                    None
                };
                let value = tc.draw(gs::booleans()).then(|| draw_xml_text_string(tc));
                values.push(AttributeValue {
                    attribute_type,
                    value,
                });
            }
            SamlAttribute {
                friendly_name,
                name,
                name_format,
                values,
            }
        }

        #[hegel::test]
        fn attr_scratch_matches_hash_set_oracle(tc: TestCase) {
            hegel::stateful::machine(AttrScratchModel {
                subject: AttrScratch::new(),
                model: BTreeSet::new(),
            })
            .steps(50)
            .run(tc);
        }

        #[hegel::test]
        fn attr_scratch_hysteresis_shrinks_after_eight_small_hashed_clears(tc: TestCase) {
            let big_n = tc.draw(gs::integers::<usize>().min_value(260).max_value(320));
            let pre_streak = tc.draw(gs::integers::<usize>().min_value(1).max_value(7));
            let mut scratch = AttrScratch::new();
            for i in 0..big_n {
                assert!(scratch.insert(format!("big:{i}").as_bytes()));
            }
            assert!(scratch.buckets.capacity() > 256);
            scratch.clear();
            assert!(scratch.buckets.capacity() > 256);

            // Interrupting a streak below 8 with a `> 64` cycle resets the hysteresis counter.
            for round in 0..pre_streak {
                let small_n = tc.draw(gs::integers::<usize>().min_value(17).max_value(64));
                for i in 0..small_n {
                    assert!(scratch.insert(format!("pre:{round}:{i}").as_bytes()));
                }
                scratch.clear();
                assert!(scratch.buckets.capacity() > 256);
            }
            for i in 0..65usize {
                assert!(scratch.insert(format!("mid:{i}").as_bytes()));
            }
            scratch.clear();
            assert!(scratch.buckets.capacity() > 256);

            // Eight consecutive small hashed clears shrink `buckets` back to capacity 0;
            // interleaved unhashed (`0..=16`) clears leave `small_hash_streak` untouched.
            for round in 0..8usize {
                let small_n = tc.draw(gs::integers::<usize>().min_value(17).max_value(64));
                for i in 0..small_n {
                    assert!(scratch.insert(format!("s:{round}:{i}").as_bytes()));
                }
                scratch.clear();
                if round < 7 {
                    assert!(scratch.buckets.capacity() > 256);
                    let unhashed_n = tc.draw(gs::integers::<usize>().max_value(16));
                    for i in 0..unhashed_n {
                        assert!(scratch.insert(format!("u:{round}:{i}").as_bytes()));
                    }
                    assert!(!scratch.hashed);
                    scratch.clear();
                    assert!(scratch.buckets.capacity() > 256);
                } else {
                    assert_eq!(scratch.buckets.capacity(), 0);
                }
            }
        }

        #[hegel::test]
        fn deserialize_xml_bounded_never_panics(tc: TestCase) {
            let xml = if tc.draw(gs::booleans()) {
                tc.draw(gs::text())
            } else {
                draw_xml_tag_like_string(&tc)
            };
            let _ = deserialize_xml_bounded::<SamlAttribute>(&xml, 4096);
            let _ = deserialize_xml_bounded::<KeyInfo>(&xml, 4096);
        }

        #[hegel::test]
        fn attribute_xml_round_trip(tc: TestCase) {
            let attr = draw_saml_attribute(&tc);
            let xml = attr.to_xml().unwrap();
            let parsed: SamlAttribute = deserialize_xml(&xml)
                .unwrap_or_else(|err| panic!("deserialize_xml failed for {xml:?}: {err}"));
            assert_eq!(parsed, attr);
        }

        #[hegel::test]
        fn trim_xml_ws_idempotent_and_reference(tc: TestCase) {
            let s = tc.draw(one_of!(
                gs::text(),
                gs::text()
                    .alphabet(" \t\r\n\x0b\x0c\u{0085}\u{00A0}\u{2003}\u{FEFF}a🦀")
                    .max_size(64),
            ));
            let t = trim_xml_ws(&s);
            assert_eq!(trim_xml_ws(t), t);
            let start = input_offset(&s, t);
            let prefix = &s.as_bytes()[..start];
            let suffix = &s.as_bytes()[start + t.len()..];
            assert!(prefix.iter().copied().all(is_xml_ws_byte));
            assert!(suffix.iter().copied().all(is_xml_ws_byte));
            if let Some(&first) = t.as_bytes().first() {
                assert!(!is_xml_ws_byte(first));
                assert!(!is_xml_ws_byte(*t.as_bytes().last().unwrap()));
            }
        }

        #[hegel::test]
        fn trim_xml_ws_preserves_non_xml_unicode_ws(tc: TestCase) {
            const NON_XML_WS: &[char] = &[
                '\x0b', '\x0c', '\u{0085}', '\u{00A0}', '\u{1680}', '\u{2000}', '\u{2003}',
                '\u{2028}', '\u{2029}', '\u{3000}', '\u{FEFF}',
            ];
            let c = tc.draw(gs::sampled_from(NON_XML_WS));
            let mid = tc.draw(gs::text().max_size(32));
            let pre = tc.draw(gs::text().alphabet(" \t\r\n").max_size(8));
            let post = tc.draw(gs::text().alphabet(" \t\r\n").max_size(8));
            let wrapped = format!("{pre}{c}{mid}{c}{post}");
            assert_eq!(trim_xml_ws(&wrapped), format!("{c}{mid}{c}"));
        }

        #[hegel::test]
        fn non_empty_trimmed_matches_trim_xml_ws(tc: TestCase) {
            assert_eq!(non_empty_trimmed(None), None);
            let s = tc.draw(one_of!(
                gs::text(),
                gs::text()
                    .alphabet(" \t\r\n\x0b\x0c\u{00A0}\u{FEFF}a")
                    .max_size(64),
            ));
            let t = trim_xml_ws(&s);
            assert_eq!(non_empty_trimmed(Some(&s)), (!t.is_empty()).then_some(t));
        }

        #[test]
        fn reserve_capped_and_attr_scratch_drop_above_64k() {
            // `cap == 0` starts at `min_cap` (not `2 * min_cap`), `additional == 0` is a no-op,
            // subsequent growth doubles up to `max_cap`, and requests beyond `max_cap` reserve
            // exact `additional`.
            let mut v: Vec<u8> = Vec::new();
            reserve_capped(&mut v, 0, 4, 16);
            assert_eq!(v.capacity(), 0);
            reserve_capped(&mut v, 1, 4, 16);
            assert_eq!(v.capacity(), 4);
            v.extend_from_slice(&[1, 2, 3, 4]);
            reserve_capped(&mut v, 1, 4, 16);
            assert_eq!(v.capacity(), 8);
            v.extend_from_slice(&[5, 6, 7, 8]);
            reserve_capped(&mut v, 1, 4, 16);
            assert_eq!(v.capacity(), 16);
            v.resize(16, 0);
            reserve_capped(&mut v, 5, 4, 16);
            assert!(v.capacity() >= 21);

            let mut s = String::new();
            reserve_str_capped(&mut s, 0, 64, 128);
            assert_eq!(s.capacity(), 0);
            reserve_str_capped(&mut s, 1, 64, 128);
            assert_eq!(s.capacity(), 64);

            // Saturation safety when `len + additional` overflows `usize`.
            assert_eq!(
                capped_reserve_additional(usize::MAX - 2, usize::MAX - 2, 10, 4, 16),
                2
            );

            // `AttrScratch::clear` retains `bytes` at `<= 64 KiB` and drops it above `64 KiB`
            // even while staying in linear mode.
            let mut scratch = AttrScratch::new();
            let at_limit = vec![b'a'; 64 * 1024];
            assert!(scratch.insert(&at_limit));
            assert!(!scratch.hashed);
            let cap_at_limit = scratch.bytes.capacity();
            scratch.clear();
            if cap_at_limit <= 64 * 1024 {
                assert_eq!(scratch.bytes.capacity(), cap_at_limit);
            }
            let over_limit = vec![b'b'; 64 * 1024 + 1];
            assert!(scratch.insert(&over_limit));
            assert!(!scratch.hashed);
            assert!(scratch.bytes.capacity() > 64 * 1024);
            scratch.clear();
            assert_eq!(scratch.bytes.capacity(), 0);
        }

        #[test]
        fn large_attribute_with_predefined_entity_normalizes_above_10mb() {
            let mut raw = String::with_capacity(10_000_004);
            raw.push_str("&lt;");
            raw.extend(std::iter::repeat_n('x', 10_000_000));
            let attr = Attribute {
                key: QName("Name"),
                value: Cow::Borrowed(raw.as_str()),
            };
            let normalized = normalize_xml_attr(&attr).expect("large attribute should normalize");
            assert_eq!(normalized.len(), 10_000_001);
            assert!(normalized.starts_with("<xxx"));
            assert!(normalized.ends_with("xxx"));

            // Verify XML 1.0 EOL + whitespace + built-in entity normalization still matches.
            let mixed = Attribute {
                key: QName("v"),
                value: Cow::Borrowed("a\r\nb\rc\nd\te&amp;&lt;&gt;&quot;&apos;&#x41;"),
            };
            assert_eq!(
                normalize_xml_attr(&mixed).unwrap().as_ref(),
                "a b c d e&<>\"'A"
            );
        }

        #[test]
        fn quick_xml_error_formatting_preserves_underlying_cause() {
            let err = deserialize_xml::<String>("<a></b>").unwrap_err();
            let ParseError::Xml(msg) = err else {
                panic!("expected ParseError::Xml, got {err:?}");
            };
            assert!(
                msg.contains("</b>") || msg.contains("mismatched"),
                "expected underlying quick-xml cause in diagnostic, got: {msg}"
            );
        }
    }
}
