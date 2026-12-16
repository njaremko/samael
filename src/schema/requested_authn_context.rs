use crate::crypto::{SAML_ASSERTION_NS, SAML_PROTOCOL_NS};
use crate::schema::{AuthnContextClassRef, AuthnContextDeclRef};
use crate::traits::{ToXml, XmlWriteError};
use quick_xml::events::{BytesEnd, BytesStart, Event};
use quick_xml::Writer;
use serde::Deserialize;
use std::io::Write;
use std::str::FromStr;

const NAME: &str = "saml2p:RequestedAuthnContext";
const SCHEMA: &[(&str, &str)] = &[
    ("xmlns:saml2p", SAML_PROTOCOL_NS),
    ("xmlns:saml2", SAML_ASSERTION_NS),
];

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct RequestedAuthnContext {
    #[serde(rename = "AuthnContextClassRef")]
    pub authn_context_class_refs: Option<Vec<AuthnContextClassRef>>,
    #[serde(rename = "AuthnContextDeclRef")]
    pub authn_context_decl_refs: Option<Vec<AuthnContextDeclRef>>,
    #[serde(rename = "@Comparison")]
    pub comparison: Option<AuthnContextComparison>,
}

impl ToXml for RequestedAuthnContext {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let class_refs = self
            .authn_context_class_refs
            .as_deref()
            .filter(|refs| refs.iter().any(|r| r.value.is_some()));
        let decl_refs = self
            .authn_context_decl_refs
            .as_deref()
            .filter(|refs| refs.iter().any(|r| r.value.is_some()));

        if class_refs.is_none() && decl_refs.is_none() {
            return Ok(());
        }

        let mut root = BytesStart::new(NAME);
        for &attr in SCHEMA {
            root.push_attribute(attr);
        }

        if let Some(comparison) = &self.comparison {
            root.push_attribute(("Comparison", comparison.value()));
        }
        writer.write_event(Event::Start(root))?;

        if let Some(authn_context_class_refs) = class_refs {
            for authn_context_class_ref in authn_context_class_refs {
                authn_context_class_ref.write_xml(writer)?;
            }
        } else if let Some(authn_context_decl_refs) = decl_refs {
            for authn_context_decl_ref in authn_context_decl_refs {
                authn_context_decl_ref.write_xml(writer)?;
            }
        }

        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "lowercase")]
pub enum AuthnContextComparison {
    Exact,
    Minimum,
    Maximum,
    Better,
}

impl AuthnContextComparison {
    pub fn value(&self) -> &'static str {
        match self {
            AuthnContextComparison::Exact => "exact",
            AuthnContextComparison::Minimum => "minimum",
            AuthnContextComparison::Maximum => "maximum",
            AuthnContextComparison::Better => "better",
        }
    }
}

impl FromStr for AuthnContextComparison {
    type Err = quick_xml::DeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "exact" => AuthnContextComparison::Exact,
            "minimum" => AuthnContextComparison::Minimum,
            "maximum" => AuthnContextComparison::Maximum,
            "better" => AuthnContextComparison::Better,
            _ => {
                return Err(quick_xml::DeError::Custom(
                    "Illegal comparison! Must be one of `exact`, `minimum`, `maximum` or `better`"
                        .to_string(),
                ));
            }
        })
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    pub fn test_deserialize_serialize_requested_authn_context() {
        let xml_context = r#"<saml2p:RequestedAuthnContext xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" Comparison="exact"><saml2:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml2:AuthnContextClassRef></saml2p:RequestedAuthnContext>"#;

        let expected_context: RequestedAuthnContext =
            quick_xml::de::from_str(xml_context).expect("failed to parse RequestedAuthnContext");
        assert_eq!(
            expected_context.comparison,
            Some(AuthnContextComparison::Exact)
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
        let actual_context: RequestedAuthnContext = quick_xml::de::from_str(&serialized_context)
            .expect("failed to re-parse RequestedAuthnContext");

        assert_eq!(expected_context, actual_context);
    }

    #[test]
    pub fn test_empty_class_refs_falls_back_to_decl_refs() {
        let ctx = RequestedAuthnContext {
            authn_context_class_refs: Some(Vec::new()),
            authn_context_decl_refs: Some(vec![AuthnContextDeclRef {
                value: Some("urn:example:ac:decl".to_string()),
            }]),
            comparison: Some(AuthnContextComparison::Minimum),
        };

        let xml = ctx
            .to_xml()
            .expect("failed to serialize RequestedAuthnContext");
        assert!(xml.contains(
            "<saml2:AuthnContextDeclRef>urn:example:ac:decl</saml2:AuthnContextDeclRef>"
        ));

        let reparsed: RequestedAuthnContext =
            quick_xml::de::from_str(&xml).expect("failed to re-parse RequestedAuthnContext");
        assert_eq!(reparsed.authn_context_class_refs, None);
        assert_eq!(
            reparsed.authn_context_decl_refs,
            ctx.authn_context_decl_refs
        );
        crate::traits::assert_strict_namespaces(&xml);
    }

    #[test]
    pub fn test_none_only_class_refs_falls_back_and_both_empty_omits_element() {
        let fallback = RequestedAuthnContext {
            authn_context_class_refs: Some(vec![AuthnContextClassRef { value: None }]),
            authn_context_decl_refs: Some(vec![AuthnContextDeclRef {
                value: Some("urn:example:ac:decl".to_string()),
            }]),
            comparison: Some(AuthnContextComparison::Exact),
        };
        let xml = fallback.to_xml().unwrap();
        assert!(xml.contains(
            "<saml2:AuthnContextDeclRef>urn:example:ac:decl</saml2:AuthnContextDeclRef>"
        ));
        crate::traits::assert_strict_namespaces(&xml);

        let empty = RequestedAuthnContext {
            authn_context_class_refs: None,
            authn_context_decl_refs: None,
            comparison: Some(AuthnContextComparison::Exact),
        };
        assert_eq!(empty.to_xml().unwrap(), "");

        let none_only = RequestedAuthnContext {
            authn_context_class_refs: Some(vec![AuthnContextClassRef { value: None }]),
            authn_context_decl_refs: Some(vec![AuthnContextDeclRef { value: None }]),
            comparison: None,
        };
        assert_eq!(none_only.to_xml().unwrap(), "");
    }
}
