use std::fmt;
use std::io::Write;
use std::str::FromStr;

use quick_xml::events::{BytesEnd, BytesStart, Event};
use samael_core::define_field_enum;
use samael_core::ns::{SAML_ASSERTION_NS, SAML_PROTOCOL_NS};
use samael_core::traits::{
    ParseError, ToXml, XmlWriteError, XmlWriter, push_opt_attr, set_unique_field, trim_xml_ws,
    write_text_elements,
};
use samael_core::url::is_valid_absolute_uri;
use serde::{Deserialize, Deserializer, de};

const NAME: &str = "saml2p:RequestedAuthnContext";
const CLASS_REF_NAME: &str = "saml2:AuthnContextClassRef";
const DECL_REF_NAME: &str = "saml2:AuthnContextDeclRef";
const SCHEMA: &[(&str, &str)] = &[
    ("xmlns:saml2p", SAML_PROTOCOL_NS),
    ("xmlns:saml2", SAML_ASSERTION_NS),
];

/// Mutually exclusive authentication context reference list for [`RequestedAuthnContext`].
///
/// Per SAML 2.0 Core §3.3.2.2.1, a `<saml2p:RequestedAuthnContext>` contains either
/// `<saml2:AuthnContextClassRef>` or `<saml2:AuthnContextDeclRef>` elements, never both.
#[derive(Clone, Debug, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub enum AuthnContextRefs {
    /// One or more `<saml2:AuthnContextClassRef>` URIs identifying authentication context classes.
    ClassRefs(Vec<String>),
    /// One or more `<saml2:AuthnContextDeclRef>` URIs referencing authentication context declarations.
    DeclRefs(Vec<String>),
}

impl AuthnContextRefs {
    fn is_valid(&self) -> bool {
        let refs = self.as_slice();
        !refs.is_empty() && refs.iter().all(|s| is_valid_absolute_uri(trim_xml_ws(s)))
    }

    /// Returns `true` if this list contains no reference URIs.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.as_slice().is_empty()
    }

    /// Returns the number of reference URIs in this list.
    #[must_use]
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }

    /// Returns the contained reference URIs as a slice.
    #[must_use]
    pub fn as_slice(&self) -> &[String] {
        match self {
            Self::ClassRefs(refs) | Self::DeclRefs(refs) => refs.as_slice(),
        }
    }
}

/// SAML 2.0 `<saml2p:RequestedAuthnContext>` element.
///
/// Construction and deserialization require one or more absolute URI references.
#[derive(Clone, Debug, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct RequestedAuthnContext {
    refs: AuthnContextRefs,
    /// Comparison rule evaluating the resulting context against the requested references (`Comparison`).
    pub comparison: Option<AuthnContextComparison>,
}

impl RequestedAuthnContext {
    /// Creates a `RequestedAuthnContext` from one or more absolute URI references.
    /// Returns `None` if `refs` is empty or any reference is not a valid absolute URI
    /// after trimming XML whitespace.
    #[must_use]
    pub fn new(refs: AuthnContextRefs) -> Option<Self> {
        if !refs.is_valid() {
            return None;
        }
        Some(Self {
            refs,
            comparison: None,
        })
    }

    /// Creates a `RequestedAuthnContext` containing a single `<saml2:AuthnContextClassRef>`,
    /// returning `None` if `uri` is not a valid absolute URI after trimming XML whitespace.
    #[must_use]
    pub fn class_ref(uri: impl Into<String>) -> Option<Self> {
        Self::new(AuthnContextRefs::ClassRefs(vec![uri.into()]))
    }

    /// Creates a `RequestedAuthnContext` containing a single `<saml2:AuthnContextDeclRef>`,
    /// returning `None` if `uri` is not a valid absolute URI after trimming XML whitespace.
    #[must_use]
    pub fn decl_ref(uri: impl Into<String>) -> Option<Self> {
        Self::new(AuthnContextRefs::DeclRefs(vec![uri.into()]))
    }

    /// Sets the `Comparison` attribute on this `RequestedAuthnContext`.
    #[must_use]
    pub fn with_comparison(mut self, comparison: AuthnContextComparison) -> Self {
        self.comparison = Some(comparison);
        self
    }

    /// Returns the non-empty authentication context references.
    #[must_use]
    pub fn refs(&self) -> &AuthnContextRefs {
        &self.refs
    }
}

impl<'de> Deserialize<'de> for RequestedAuthnContext {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const FIELDS: &[&str] = &["@Comparison", "AuthnContextClassRef", "AuthnContextDeclRef"];

        #[derive(Deserialize)]
        struct ContextRefValue {
            #[serde(rename = "$value")]
            value: Option<String>,
        }

        define_field_enum! {
            enum Field("a RequestedAuthnContext attribute or AuthnContext reference element") {
                "@Comparison" => Comparison,
                "AuthnContextClassRef" => ClassRef,
                "AuthnContextDeclRef" => DeclRef,
            }
        }

        struct RequestedAuthnContextVisitor;

        impl<'de> de::Visitor<'de> for RequestedAuthnContextVisitor {
            type Value = RequestedAuthnContext;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a SAML2 RequestedAuthnContext element")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: de::MapAccess<'de>,
            {
                let mut comparison: Option<AuthnContextComparison> = None;
                let mut is_class: Option<bool> = None;
                let mut values = Vec::new();

                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::Comparison => {
                            set_unique_field(&mut comparison, &mut map, "@Comparison")?;
                        }
                        Field::ClassRef | Field::DeclRef => {
                            let field_is_class = matches!(field, Field::ClassRef);
                            if *is_class.get_or_insert(field_is_class) != field_is_class {
                                return Err(de::Error::custom(
                                    "RequestedAuthnContext cannot contain both AuthnContextClassRef and AuthnContextDeclRef",
                                ));
                            }
                            let item: ContextRefValue = map.next_value()?;
                            let value = item.value.unwrap_or_default();
                            let uri = trim_xml_ws(&value);
                            if uri.is_empty() {
                                return Err(de::Error::custom(if field_is_class {
                                    "AuthnContextClassRef must not be empty or whitespace-only"
                                } else {
                                    "AuthnContextDeclRef must not be empty or whitespace-only"
                                }));
                            }
                            if !is_valid_absolute_uri(uri) {
                                return Err(de::Error::custom(if field_is_class {
                                    "AuthnContextClassRef must be an absolute URI"
                                } else {
                                    "AuthnContextDeclRef must be an absolute URI"
                                }));
                            }
                            values.push(value);
                        }
                        Field::Ignore => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }

                let Some(is_class) = is_class else {
                    return Err(de::Error::custom(
                        "RequestedAuthnContext must contain at least one AuthnContextClassRef or AuthnContextDeclRef",
                    ));
                };
                let refs = if is_class {
                    AuthnContextRefs::ClassRefs(values)
                } else {
                    AuthnContextRefs::DeclRefs(values)
                };

                Ok(RequestedAuthnContext { refs, comparison })
            }
        }

        deserializer.deserialize_struct(
            "RequestedAuthnContext",
            FIELDS,
            RequestedAuthnContextVisitor,
        )
    }
}

impl ToXml for RequestedAuthnContext {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if !self.refs.is_valid() {
            return Err(XmlWriteError::UnsupportedContent(
                "RequestedAuthnContext requires one or more absolute URI references",
            ));
        }
        let mut root = BytesStart::new(NAME);
        for &attr in SCHEMA {
            root.push_attribute(attr);
        }

        push_opt_attr(
            &mut root,
            "Comparison",
            self.comparison.map(AuthnContextComparison::value),
        );
        writer.write_event(Event::Start(root))?;

        match &self.refs {
            AuthnContextRefs::ClassRefs(refs) => write_text_elements(writer, CLASS_REF_NAME, refs)?,
            AuthnContextRefs::DeclRefs(refs) => write_text_elements(writer, DECL_REF_NAME, refs)?,
        }

        writer.write_event(Event::End(BytesEnd::new(NAME)))
    }
}

/// Comparison method for `<saml2p:RequestedAuthnContext>` per SAML 2.0 Core §3.3.2.2.1.
#[derive(Clone, Copy, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "lowercase")]
pub enum AuthnContextComparison {
    /// Resulting authentication context must exactly match one of the specified references (`exact`).
    Exact,
    /// Resulting authentication context must be at least as strong as one specified reference (`minimum`).
    Minimum,
    /// Resulting authentication context must be as strong as possible without exceeding a reference (`maximum`).
    Maximum,
    /// Resulting authentication context must be stronger than any one specified reference (`better`).
    Better,
}

impl AuthnContextComparison {
    /// Returns the lowercase XML attribute value defined by SAML 2.0 Core.
    #[must_use]
    pub const fn value(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Minimum => "minimum",
            Self::Maximum => "maximum",
            Self::Better => "better",
        }
    }
}

impl AsRef<str> for AuthnContextComparison {
    fn as_ref(&self) -> &str {
        self.value()
    }
}

impl fmt::Display for AuthnContextComparison {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.value())
    }
}

impl FromStr for AuthnContextComparison {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "exact" => Self::Exact,
            "minimum" => Self::Minimum,
            "maximum" => Self::Maximum,
            "better" => Self::Better,
            _ => {
                return Err(ParseError::InvalidValue(
                    "illegal comparison: must be one of `exact`, `minimum`, `maximum`, or `better`"
                        .to_owned(),
                ));
            }
        })
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::test::{INVALID_AUTHN_CONTEXT_URIS, assert_rejected_before_write};
    use samael_core::traits::{assert_strict_namespaces, deserialize_xml};

    #[test]
    fn test_deserialize_serialize_requested_authn_context() {
        let xml_context = r#"<saml2p:RequestedAuthnContext xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" Comparison="exact"><saml2:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml2:AuthnContextClassRef></saml2p:RequestedAuthnContext>"#;

        let expected_context: RequestedAuthnContext =
            deserialize_xml(xml_context).expect("failed to parse RequestedAuthnContext");
        assert_eq!(
            expected_context.comparison,
            Some(AuthnContextComparison::Exact)
        );
        assert_eq!(
            expected_context.refs(),
            &AuthnContextRefs::ClassRefs(vec![
                "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport".to_owned()
            ])
        );
        let serialized_context = expected_context
            .to_xml()
            .expect("failed to convert RequestedAuthnContext to xml");
        assert!(
            serialized_context.contains(r#"xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol""#)
        );
        assert!(
            serialized_context.contains(r#"xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion""#)
        );
        assert_strict_namespaces(&serialized_context);
        let actual_context: RequestedAuthnContext =
            deserialize_xml(&serialized_context).expect("failed to re-parse RequestedAuthnContext");

        assert_eq!(expected_context, actual_context);
    }

    #[test]
    fn test_constructors_and_decl_refs_round_trip() {
        assert!(RequestedAuthnContext::new(AuthnContextRefs::ClassRefs(Vec::new())).is_none());
        assert!(RequestedAuthnContext::new(AuthnContextRefs::DeclRefs(Vec::new())).is_none());
        assert!(
            RequestedAuthnContext::new(AuthnContextRefs::ClassRefs(vec![String::new()])).is_none()
        );
        assert!(
            RequestedAuthnContext::new(AuthnContextRefs::ClassRefs(vec![
                "urn:example:c1".to_owned(),
                "   ".to_owned(),
            ]))
            .is_none()
        );
        assert!(
            RequestedAuthnContext::new(AuthnContextRefs::DeclRefs(vec!["\t\n".to_owned()]))
                .is_none()
        );

        assert!(RequestedAuthnContext::class_ref("").is_none());
        assert!(RequestedAuthnContext::class_ref("   ").is_none());
        assert!(RequestedAuthnContext::decl_ref("").is_none());
        assert!(RequestedAuthnContext::decl_ref("\t\n").is_none());

        let class_ctx = RequestedAuthnContext::class_ref("urn:example:ac:class")
            .expect("non-blank class ref")
            .with_comparison(AuthnContextComparison::Better);
        assert_eq!(
            class_ctx.refs(),
            &AuthnContextRefs::ClassRefs(vec!["urn:example:ac:class".to_owned()])
        );
        assert_eq!(class_ctx.comparison, Some(AuthnContextComparison::Better));

        let decl_ctx = RequestedAuthnContext::decl_ref("urn:example:ac:decl")
            .expect("non-blank decl ref")
            .with_comparison(AuthnContextComparison::Minimum);
        let xml = decl_ctx
            .to_xml()
            .expect("failed to serialize RequestedAuthnContext");
        assert!(xml.contains(
            "<saml2:AuthnContextDeclRef>urn:example:ac:decl</saml2:AuthnContextDeclRef>"
        ));
        assert_strict_namespaces(&xml);

        let reparsed: RequestedAuthnContext =
            deserialize_xml(&xml).expect("failed to re-parse RequestedAuthnContext");
        assert_eq!(reparsed, decl_ctx);

        let multi = RequestedAuthnContext::new(AuthnContextRefs::ClassRefs(vec![
            "urn:example:c1".to_owned(),
            "urn:example:c2".to_owned(),
        ]))
        .expect("non-empty refs should succeed");
        let multi_xml = multi.to_xml().unwrap();
        assert_eq!(
            deserialize_xml::<RequestedAuthnContext>(&multi_xml).unwrap(),
            multi
        );
    }

    #[test]
    fn test_rejects_invalid_requested_authn_context_refs() {
        for uri in INVALID_AUTHN_CONTEXT_URIS {
            assert!(RequestedAuthnContext::class_ref(uri).is_none(), "{uri}");
            assert!(RequestedAuthnContext::decl_ref(uri).is_none(), "{uri}");
            for name in ["AuthnContextClassRef", "AuthnContextDeclRef"] {
                let xml = format!(
                    r#"<saml2p:RequestedAuthnContext xmlns:saml2p="{SAML_PROTOCOL_NS}" xmlns:saml2="{SAML_ASSERTION_NS}">
                        <saml2:{name}>urn:example:valid</saml2:{name}>
                        <saml2:{name}>{uri}</saml2:{name}>
                    </saml2p:RequestedAuthnContext>"#
                );
                assert!(matches!(
                    deserialize_xml::<RequestedAuthnContext>(&xml),
                    Err(ParseError::Xml(msg)) if msg.contains("absolute URI")
                ));
            }
        }
        let context = RequestedAuthnContext::class_ref(" \turn:example:class%20ref#id\n").unwrap();
        let xml = context.to_xml().unwrap();
        assert_eq!(
            deserialize_xml::<RequestedAuthnContext>(&xml).unwrap(),
            context
        );
    }

    #[test]
    fn test_write_rejects_invalid_requested_refs() {
        for uri in ["", " \t\n"].into_iter().chain(INVALID_AUTHN_CONTEXT_URIS) {
            for refs in [AuthnContextRefs::ClassRefs, AuthnContextRefs::DeclRefs] {
                assert_rejected_before_write(&RequestedAuthnContext {
                    refs: refs(vec!["urn:example:valid".to_owned(), uri.to_owned()]),
                    comparison: None,
                });
            }
        }
    }

    #[test]
    fn test_rejects_empty_and_mixed_requested_authn_context() {
        let invalid_cases = [
            (
                r#"<saml2p:RequestedAuthnContext xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"/>"#,
                "at least one AuthnContextClassRef or AuthnContextDeclRef",
            ),
            (
                r#"<saml2p:RequestedAuthnContext xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" Comparison="exact"></saml2p:RequestedAuthnContext>"#,
                "at least one AuthnContextClassRef or AuthnContextDeclRef",
            ),
            (
                r#"<saml2p:RequestedAuthnContext xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"><saml2:AuthnContextClassRef/></saml2p:RequestedAuthnContext>"#,
                "AuthnContextClassRef must not be empty or whitespace-only",
            ),
            (
                r#"<saml2p:RequestedAuthnContext xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"><saml2:AuthnContextClassRef></saml2:AuthnContextClassRef><saml2:AuthnContextClassRef>   </saml2:AuthnContextClassRef></saml2p:RequestedAuthnContext>"#,
                "AuthnContextClassRef must not be empty or whitespace-only",
            ),
            (
                r#"<saml2p:RequestedAuthnContext xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"><saml2:AuthnContextClassRef>urn:a</saml2:AuthnContextClassRef><saml2:AuthnContextClassRef>   </saml2:AuthnContextClassRef></saml2p:RequestedAuthnContext>"#,
                "AuthnContextClassRef must not be empty or whitespace-only",
            ),
            (
                r#"<saml2p:RequestedAuthnContext xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"><saml2:AuthnContextDeclRef/></saml2p:RequestedAuthnContext>"#,
                "AuthnContextDeclRef must not be empty or whitespace-only",
            ),
            (
                r#"<saml2p:RequestedAuthnContext xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"><saml2:AuthnContextDeclRef>urn:a</saml2:AuthnContextDeclRef><saml2:AuthnContextDeclRef/></saml2p:RequestedAuthnContext>"#,
                "AuthnContextDeclRef must not be empty or whitespace-only",
            ),
            (
                r#"<saml2p:RequestedAuthnContext xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"><saml2:AuthnContextClassRef>urn:a</saml2:AuthnContextClassRef><saml2:AuthnContextDeclRef>urn:b</saml2:AuthnContextDeclRef></saml2p:RequestedAuthnContext>"#,
                "cannot contain both AuthnContextClassRef and AuthnContextDeclRef",
            ),
            (
                r#"<saml2p:RequestedAuthnContext xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"><saml2:AuthnContextClassRef>urn:a</saml2:AuthnContextClassRef><saml2:AuthnContextDeclRef/></saml2p:RequestedAuthnContext>"#,
                "cannot contain both AuthnContextClassRef and AuthnContextDeclRef",
            ),
        ];

        for (case, expected) in invalid_cases {
            let res = deserialize_xml::<RequestedAuthnContext>(case);
            assert!(
                matches!(&res, Err(ParseError::Xml(msg)) if msg.contains(expected)),
                "expected ParseError::Xml containing {expected:?} for {case}, got {res:?}"
            );
        }
    }

    #[test]
    fn test_comparison_copy_and_from_str() {
        let exact: AuthnContextComparison = "exact".parse().unwrap();
        let copied = exact;
        assert_eq!(exact, copied);
        assert_eq!(copied.value(), "exact");
        assert_eq!(copied.as_ref(), "exact");
        assert_eq!(AuthnContextComparison::Exact.to_string(), "exact");
        assert_eq!(AuthnContextComparison::Minimum.to_string(), "minimum");
        assert_eq!(AuthnContextComparison::Maximum.to_string(), "maximum");
        assert_eq!(AuthnContextComparison::Better.to_string(), "better");
        assert_eq!(
            "minimum".parse::<AuthnContextComparison>().unwrap(),
            AuthnContextComparison::Minimum
        );
        assert_eq!(
            "maximum".parse::<AuthnContextComparison>().unwrap(),
            AuthnContextComparison::Maximum
        );
        assert_eq!(
            "better".parse::<AuthnContextComparison>().unwrap(),
            AuthnContextComparison::Better
        );
        assert!(matches!(
            "invalid".parse::<AuthnContextComparison>(),
            Err(ParseError::InvalidValue(_))
        ));
    }
}
