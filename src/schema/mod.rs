pub mod authn_request;
mod conditions;
pub(crate) mod encrypted_assertion;
mod issuer;
mod name_id_policy;
mod requested_authn_context;
mod response;
mod subject;

pub use authn_request::AuthnRequest;
pub use conditions::*;
pub use encrypted_assertion::{
    CipherData, CipherValue, EncryptedAssertion, EncryptedData, EncryptedKey, EncryptionMethod, Mgf,
};
pub use issuer::Issuer;
pub use name_id_policy::NameIdPolicy;
pub use requested_authn_context::{AuthnContextComparison, RequestedAuthnContext};
pub use response::Response;
pub use subject::*;

use crate::attribute::Attribute;
use crate::crypto::{SAML_ASSERTION_NS, SAML_PROTOCOL_NS};
use crate::signature::Signature;
use crate::traits::{deserialize_xml, format_timestamp, write_text_element, ToXml, XmlWriteError};
use jiff::Timestamp;
use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use quick_xml::Writer;
use serde::Deserialize;
use std::io::Write;
use std::str::FromStr;
use thiserror::Error;

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct NameID {
    #[serde(rename = "@Format")]
    pub format: Option<String>,

    #[serde(rename = "$value", default)]
    pub value: String,
}

impl NameID {
    fn name() -> &'static str {
        "saml2:NameID"
    }

    fn schema() -> &'static [(&'static str, &'static str)] {
        &[("xmlns:saml2", SAML_ASSERTION_NS)]
    }
}

impl ToXml for NameID {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(NameID::name());

        for &attr in NameID::schema() {
            root.push_attribute(attr);
        }

        if let Some(format) = &self.format {
            root.push_attribute(("Format", format.as_str()));
        }

        writer.write_event(Event::Start(root))?;
        writer.write_event(Event::Text(BytesText::new(&self.value)))?;
        writer.write_event(Event::End(BytesEnd::new(NameID::name())))?;
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct LogoutRequest {
    #[serde(rename = "@ID")]
    pub id: Option<String>,
    #[serde(rename = "@Version")]
    pub version: Option<String>,
    #[serde(rename = "@IssueInstant")]
    pub issue_instant: Option<Timestamp>,
    #[serde(rename = "@Destination")]
    pub destination: Option<String>,
    #[serde(rename = "Issuer")]
    pub issuer: Option<Issuer>,
    #[serde(rename = "Signature")]
    pub signature: Option<Signature>,
    #[serde(rename = "SessionIndex")]
    pub session_index: Option<String>,
    #[serde(rename = "NameID")]
    pub name_id: Option<NameID>,
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LogoutRequestError {
    #[error("Failed to deserialize LogoutRequest: {source:?}")]
    ParseError {
        #[from]
        source: quick_xml::DeError,
    },
}

impl FromStr for LogoutRequest {
    type Err = LogoutRequestError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(deserialize_xml(s)?)
    }
}

const LOGOUT_REQUEST_NAME: &str = "saml2p:LogoutRequest";
const SESSION_INDEX_NAME: &str = "saml2p:SessionIndex";
const PROTOCOL_SCHEMA: (&str, &str) = ("xmlns:saml2p", SAML_PROTOCOL_NS);

impl ToXml for LogoutRequest {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(LOGOUT_REQUEST_NAME);
        root.push_attribute(PROTOCOL_SCHEMA);
        if let Some(id) = &self.id {
            root.push_attribute(("ID", id.as_str()));
        }
        if let Some(version) = &self.version {
            root.push_attribute(("Version", version.as_str()));
        }
        if let Some(issue_instant) = self.issue_instant {
            root.push_attribute(("IssueInstant", format_timestamp(issue_instant).as_str()));
        }
        if let Some(destination) = &self.destination {
            root.push_attribute(("Destination", destination.as_str()));
        }

        writer.write_event(Event::Start(root))?;

        if let Some(issuer) = &self.issuer {
            issuer.write_xml(writer)?;
        }
        if let Some(signature) = &self.signature {
            signature.write_xml(writer)?;
        }
        if let Some(name_id) = &self.name_id {
            name_id.write_xml(writer)?;
        }
        if let Some(session) = &self.session_index {
            write_text_element(writer, SESSION_INDEX_NAME, session)?;
        }

        writer.write_event(Event::End(BytesEnd::new(LOGOUT_REQUEST_NAME)))?;
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Assertion {
    #[serde(rename = "@ID")]
    pub id: String,
    #[serde(rename = "@IssueInstant")]
    pub issue_instant: Timestamp,
    #[serde(rename = "@Version")]
    pub version: String,
    #[serde(rename = "Issuer")]
    pub issuer: Issuer,
    #[serde(rename = "Signature")]
    pub signature: Option<Signature>,
    #[serde(rename = "Subject")]
    pub subject: Option<Subject>,
    #[serde(rename = "Conditions")]
    pub conditions: Option<Conditions>,
    #[serde(rename = "AuthnStatement")]
    pub authn_statements: Option<Vec<AuthnStatement>>,
    #[serde(rename = "AttributeStatement")]
    pub attribute_statements: Option<Vec<AttributeStatement>>,
}

impl Assertion {
    fn name() -> &'static str {
        "saml2:Assertion"
    }

    fn schema() -> &'static [(&'static str, &'static str)] {
        &[
            ("xmlns:saml2", SAML_ASSERTION_NS),
            ("xmlns:xsd", "http://www.w3.org/2001/XMLSchema"),
        ]
    }
}

impl FromStr for Assertion {
    type Err = quick_xml::DeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        deserialize_xml(s)
    }
}

impl ToXml for Assertion {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(Assertion::name());

        for &attr in Assertion::schema() {
            root.push_attribute(attr);
        }

        root.push_attribute(("ID", self.id.as_str()));
        root.push_attribute(("Version", self.version.as_str()));
        root.push_attribute((
            "IssueInstant",
            format_timestamp(self.issue_instant).as_str(),
        ));

        writer.write_event(Event::Start(root))?;
        self.issuer.write_xml(writer)?;

        if let Some(signature) = &self.signature {
            signature.write_xml(writer)?;
        }

        if let Some(subject) = &self.subject {
            subject.write_xml(writer)?;
        }

        if let Some(conditions) = &self.conditions {
            conditions.write_xml(writer)?;
        }

        if let Some(statements) = &self.authn_statements {
            for statement in statements {
                statement.write_xml(writer)?;
            }
        }

        if let Some(statements) = &self.attribute_statements {
            for statement in statements {
                statement.write_xml(writer)?;
            }
        }

        writer.write_event(Event::End(BytesEnd::new(Assertion::name())))?;
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AttributeStatement {
    #[serde(rename = "Attribute", default)]
    pub attributes: Vec<Attribute>,
}

impl AttributeStatement {
    fn name() -> &'static str {
        "saml2:AttributeStatement"
    }

    fn schema() -> &'static [(&'static str, &'static str)] {
        &[("xmlns:saml2", SAML_ASSERTION_NS)]
    }
}

impl ToXml for AttributeStatement {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(AttributeStatement::name());

        for &attr in AttributeStatement::schema() {
            root.push_attribute(attr);
        }

        writer.write_event(Event::Start(root))?;

        for attr in &self.attributes {
            attr.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(AttributeStatement::name())))?;
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AuthnStatement {
    #[serde(rename = "@AuthnInstant")]
    pub authn_instant: Option<Timestamp>,
    #[serde(rename = "@SessionIndex")]
    pub session_index: Option<String>,
    #[serde(rename = "@SessionNotOnOrAfter")]
    pub session_not_on_or_after: Option<Timestamp>,
    #[serde(rename = "SubjectLocality")]
    pub subject_locality: Option<SubjectLocality>,
    #[serde(rename = "AuthnContext")]
    pub authn_context: Option<AuthnContext>,
}

impl AuthnStatement {
    fn name() -> &'static str {
        "saml2:AuthnStatement"
    }
}

impl ToXml for AuthnStatement {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(AuthnStatement::name());

        if let Some(session) = &self.session_index {
            root.push_attribute(("SessionIndex", session.as_str()));
        }

        if let Some(instant) = self.authn_instant {
            root.push_attribute(("AuthnInstant", format_timestamp(instant).as_str()));
        }

        if let Some(not_after) = self.session_not_on_or_after {
            root.push_attribute(("SessionNotOnOrAfter", format_timestamp(not_after).as_str()));
        }

        writer.write_event(Event::Start(root))?;

        if let Some(subject_locality) = &self.subject_locality {
            subject_locality.write_xml(writer)?;
        }

        if let Some(context) = &self.authn_context {
            context.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(AuthnStatement::name())))?;
        Ok(())
    }
}

const SUBJECT_LOCALITY_NAME: &str = "saml2:SubjectLocality";

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct SubjectLocality {
    #[serde(rename = "@Address")]
    pub address: Option<String>,
    #[serde(rename = "@DNSName")]
    pub dns_name: Option<String>,
}

impl ToXml for SubjectLocality {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(SUBJECT_LOCALITY_NAME);
        if let Some(address) = &self.address {
            root.push_attribute(("Address", address.as_str()));
        }
        if let Some(dns_name) = &self.dns_name {
            root.push_attribute(("DNSName", dns_name.as_str()));
        }
        writer.write_event(Event::Empty(root))?;
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AuthnContext {
    #[serde(rename = "AuthnContextClassRef")]
    pub value: Option<AuthnContextClassRef>,
}

impl AuthnContext {
    fn name() -> &'static str {
        "saml2:AuthnContext"
    }
}

impl ToXml for AuthnContext {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        if let Some(value) = &self.value {
            writer.write_event(Event::Start(BytesStart::new(AuthnContext::name())))?;
            value.write_xml(writer)?;
            writer.write_event(Event::End(BytesEnd::new(AuthnContext::name())))?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AuthnContextClassRef {
    #[serde(rename = "$value")]
    pub value: Option<String>,
}

impl AuthnContextClassRef {
    fn name() -> &'static str {
        "saml2:AuthnContextClassRef"
    }
}

impl ToXml for AuthnContextClassRef {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        if let Some(value) = &self.value {
            write_text_element(writer, AuthnContextClassRef::name(), value)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AuthnContextDeclRef {
    #[serde(rename = "$value")]
    pub value: Option<String>,
}

impl AuthnContextDeclRef {
    fn name() -> &'static str {
        "saml2:AuthnContextDeclRef"
    }
}

impl ToXml for AuthnContextDeclRef {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        if let Some(value) = &self.value {
            write_text_element(writer, AuthnContextDeclRef::name(), value)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Status {
    #[serde(rename = "StatusCode")]
    pub status_code: StatusCode,
    #[serde(rename = "StatusMessage")]
    pub status_message: Option<StatusMessage>,
    #[serde(rename = "StatusDetail")]
    pub status_detail: Option<StatusDetail>,
}

impl Status {
    fn name() -> &'static str {
        "saml2p:Status"
    }
}

impl ToXml for Status {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        writer.write_event(Event::Start(BytesStart::new(Status::name())))?;
        self.status_code.write_xml(writer)?;
        if let Some(status_message) = &self.status_message {
            status_message.write_xml(writer)?;
        }
        if let Some(status_detail) = &self.status_detail {
            status_detail.write_xml(writer)?;
        }
        writer.write_event(Event::End(BytesEnd::new(Status::name())))?;
        Ok(())
    }
}

const MAX_STATUS_CODE_DEPTH: usize = 32;

thread_local! {
    static STATUS_CODE_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct StatusCodeDepthGuard;

impl StatusCodeDepthGuard {
    fn enter<E: serde::de::Error>() -> Result<Self, E> {
        STATUS_CODE_DEPTH.with(|depth| {
            let current = depth.get();
            if current >= MAX_STATUS_CODE_DEPTH {
                return Err(E::custom(format!(
                    "StatusCode nesting depth exceeds maximum of {MAX_STATUS_CODE_DEPTH}"
                )));
            }
            depth.set(current + 1);
            Ok(Self)
        })
    }
}

impl Drop for StatusCodeDepthGuard {
    fn drop(&mut self) {
        STATUS_CODE_DEPTH.with(|depth| {
            depth.set(depth.get().saturating_sub(1));
        });
    }
}

#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct StatusCode {
    pub value: Option<String>,
    pub nested: Option<Box<StatusCode>>,
}

impl<'de> Deserialize<'de> for StatusCode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawStatusCode {
            #[serde(rename = "@Value")]
            value: Option<String>,
            #[serde(rename = "StatusCode")]
            nested: Option<Box<StatusCode>>,
        }

        let _guard = StatusCodeDepthGuard::enter::<D::Error>()?;
        let raw = RawStatusCode::deserialize(deserializer)?;
        Ok(StatusCode {
            value: raw.value,
            nested: raw.nested,
        })
    }
}

impl Drop for StatusCode {
    fn drop(&mut self) {
        let mut current = self.nested.take();
        while let Some(mut node) = current {
            current = node.nested.take();
        }
    }
}

impl StatusCode {
    fn name() -> &'static str {
        "saml2p:StatusCode"
    }
}

impl ToXml for StatusCode {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(StatusCode::name());

        if let Some(value) = &self.value {
            root.push_attribute(("Value", value.as_str()));
        }

        if let Some(nested) = &self.nested {
            writer.write_event(Event::Start(root))?;
            nested.write_xml(writer)?;
            writer.write_event(Event::End(BytesEnd::new(StatusCode::name())))?;
        } else {
            writer.write_event(Event::Empty(root))?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct StatusMessage {
    #[serde(rename = "$text")]
    pub value: Option<String>,
}

impl StatusMessage {
    fn name() -> &'static str {
        "saml2p:StatusMessage"
    }
}

impl ToXml for StatusMessage {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        if let Some(content) = &self.value {
            write_text_element(writer, StatusMessage::name(), content)
        } else {
            writer.write_event(Event::Start(BytesStart::new(StatusMessage::name())))?;
            writer.write_event(Event::End(BytesEnd::new(StatusMessage::name())))?;
            Ok(())
        }
    }
}

const STATUS_DETAIL_NAME: &str = "saml2p:StatusDetail";

#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct StatusDetail {
    #[serde(rename = "$text")]
    pub content: Option<String>,
}

impl ToXml for StatusDetail {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        if let Some(content) = &self.content {
            write_text_element(writer, STATUS_DETAIL_NAME, content)
        } else {
            writer.write_event(Event::Empty(BytesStart::new(STATUS_DETAIL_NAME)))?;
            Ok(())
        }
    }
}

#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct LogoutResponse {
    #[serde(rename = "@ID")]
    pub id: Option<String>,
    #[serde(rename = "@InResponseTo")]
    pub in_response_to: Option<String>,
    #[serde(rename = "@Version")]
    pub version: Option<String>,
    #[serde(rename = "@IssueInstant")]
    pub issue_instant: Option<Timestamp>,
    #[serde(rename = "@Destination")]
    pub destination: Option<String>,
    #[serde(rename = "@Consent")]
    pub consent: Option<String>,
    #[serde(rename = "Issuer")]
    pub issuer: Option<Issuer>,
    #[serde(rename = "Signature")]
    pub signature: Option<Signature>,
    #[serde(rename = "Status")]
    pub status: Option<Status>,
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LogoutResponseError {
    #[error("Failed to deserialize LogoutResponse: {source:?}")]
    ParseError {
        #[from]
        source: quick_xml::DeError,
    },
}

impl FromStr for LogoutResponse {
    type Err = LogoutResponseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(deserialize_xml(s)?)
    }
}

const LOGOUT_RESPONSE_NAME: &str = "saml2p:LogoutResponse";

impl ToXml for LogoutResponse {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(LOGOUT_RESPONSE_NAME);
        root.push_attribute(PROTOCOL_SCHEMA);
        if let Some(id) = &self.id {
            root.push_attribute(("ID", id.as_str()));
        }
        if let Some(resp_to) = &self.in_response_to {
            root.push_attribute(("InResponseTo", resp_to.as_str()));
        }
        if let Some(version) = &self.version {
            root.push_attribute(("Version", version.as_str()));
        }
        if let Some(issue_instant) = self.issue_instant {
            root.push_attribute(("IssueInstant", format_timestamp(issue_instant).as_str()));
        }
        if let Some(destination) = &self.destination {
            root.push_attribute(("Destination", destination.as_str()));
        }
        if let Some(consent) = &self.consent {
            root.push_attribute(("Consent", consent.as_str()));
        }

        writer.write_event(Event::Start(root))?;

        if let Some(issuer) = &self.issuer {
            issuer.write_xml(writer)?;
        }
        if let Some(signature) = &self.signature {
            signature.write_xml(writer)?;
        }

        if let Some(status) = &self.status {
            status.write_xml(writer)?;
        }

        writer.write_event(Event::End(BytesEnd::new(LOGOUT_RESPONSE_NAME)))?;
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_deserialize_serialize_logout_request() {
        let request_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/logout_request.xml",
        ));
        let expected_request: LogoutRequest = request_xml
            .parse()
            .expect("failed to parse logout_request.xml");
        assert_eq!(expected_request.id.as_deref(), Some("123"));
        assert_eq!(
            expected_request.session_index.as_deref(),
            Some("session-index-1")
        );
        assert_eq!(
            expected_request
                .name_id
                .as_ref()
                .and_then(|n| n.format.as_deref()),
            Some("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")
        );
        assert_eq!(
            expected_request.name_id.as_ref().map(|n| n.value.as_str()),
            Some("test@example.com")
        );

        let serialized_request = expected_request
            .to_xml()
            .expect("failed to convert request to xml");
        assert!(!serialized_request.starts_with("<?xml"));
        let name_id_pos = serialized_request
            .find("saml2:NameID")
            .expect("missing NameID");
        let session_pos = serialized_request
            .find("saml2p:SessionIndex")
            .expect("missing SessionIndex");
        assert!(
            name_id_pos < session_pos,
            "NameID must precede SessionIndex per SAML2 Core §3.7.1"
        );

        let actual_request: LogoutRequest = serialized_request
            .parse()
            .expect("failed to re-parse request");

        assert_eq!(expected_request, actual_request);
    }

    #[test]
    fn test_deserialize_serialize_logout_response() {
        let response_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_vectors/logout_response.xml",
        ));
        let expected_response: LogoutResponse = response_xml
            .parse()
            .expect("failed to parse logout_response.xml");
        assert_eq!(expected_response.id.as_deref(), Some("123"));
        assert_eq!(
            expected_response.in_response_to.as_deref(),
            Some("id-2282157865")
        );
        assert_eq!(
            expected_response
                .status
                .as_ref()
                .and_then(|s| s.status_code.value.as_deref()),
            Some("urn:oasis:names:tc:SAML:2.0:status:Success")
        );

        let serialized_response = expected_response
            .to_xml()
            .expect("failed to convert Response to xml");
        assert!(!serialized_response.starts_with("<?xml"));
        let actual_response: LogoutResponse = serialized_response
            .parse()
            .expect("failed to re-parse Response");

        assert_eq!(expected_response, actual_response);
    }

    #[test]
    fn test_authn_statement_serializes_subject_locality_before_context() {
        let stmt = AuthnStatement {
            authn_instant: Some("2025-01-01T00:00:00.5Z".parse().unwrap()),
            session_index: Some("sess-1".to_string()),
            session_not_on_or_after: None,
            subject_locality: Some(SubjectLocality {
                address: Some("192.0.2.1".to_string()),
                dns_name: Some("client.example.com".to_string()),
            }),
            authn_context: Some(AuthnContext {
                value: Some(AuthnContextClassRef {
                    value: Some("urn:oasis:names:tc:SAML:2.0:ac:classes:Password".to_string()),
                }),
            }),
        };

        let xml = stmt.to_xml().expect("failed to serialize AuthnStatement");
        let loc_pos = xml
            .find("saml2:SubjectLocality")
            .expect("missing SubjectLocality");
        let ctx_pos = xml
            .find("saml2:AuthnContext")
            .expect("missing AuthnContext");
        assert!(loc_pos < ctx_pos);

        let reparsed: AuthnStatement =
            quick_xml::de::from_str(&xml).expect("failed to re-parse AuthnStatement");
        assert_eq!(reparsed, stmt);
    }

    #[test]
    fn test_status_nested_code_detail_and_escaping() {
        let status = Status {
            status_code: StatusCode {
                value: Some("urn:oasis:names:tc:SAML:2.0:status:Responder".to_string()),
                nested: Some(Box::new(StatusCode {
                    value: Some("urn:oasis:names:tc:SAML:2.0:status:AuthnFailed".to_string()),
                    nested: None,
                })),
            },
            status_message: Some(StatusMessage {
                value: Some(r#"failed <because> & "'x"#.to_string()),
            }),
            status_detail: Some(StatusDetail {
                content: Some("detail <1> & 2".to_string()),
            }),
        };

        let xml = status.to_xml().expect("failed to serialize Status");
        assert!(xml.contains("&lt;because&gt;"));
        assert!(xml.contains("saml2p:StatusDetail"));
        let reparsed: Status = quick_xml::de::from_str(&xml).expect("failed to re-parse Status");
        assert_eq!(reparsed, status);

        let arbitrary_detail_xml = r#"<saml2p:StatusDetail xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"><Cause><Code>42</Code></Cause></saml2p:StatusDetail>"#;
        let parsed_detail: StatusDetail = quick_xml::de::from_str(arbitrary_detail_xml)
            .expect("failed to parse StatusDetail with nested elements");
        assert_eq!(parsed_detail, StatusDetail { content: None });
    }

    #[test]
    fn test_empty_authn_context_nodes_emit_nothing() {
        assert_eq!(AuthnContext { value: None }.to_xml().unwrap(), "");
        assert_eq!(AuthnContextClassRef { value: None }.to_xml().unwrap(), "");
        assert_eq!(AuthnContextDeclRef { value: None }.to_xml().unwrap(), "");
    }

    #[test]
    fn test_name_id_escaping_round_trip() {
        let name_id = NameID {
            format: Some("urn:example:fmt".to_string()),
            value: r#"user+<1>&"'@example.com"#.to_string(),
        };
        let xml = name_id.to_xml().expect("failed to serialize NameID");
        assert!(xml.contains("&lt;1&gt;&amp;"));
        let reparsed: NameID = quick_xml::de::from_str(&xml).expect("failed to re-parse NameID");
        assert_eq!(reparsed, name_id);
        crate::traits::assert_strict_namespaces(&xml);

        let empty: NameID = deserialize_xml(
            r#"<saml2:NameID xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"/>"#,
        )
        .expect("failed to parse empty NameID");
        assert_eq!(empty.value, "");
        assert_eq!(empty.format, None);
    }

    #[test]
    fn test_status_code_nesting_depth_limit() {
        fn nested_status_code_xml(depth: usize) -> String {
            let mut xml = String::new();
            for i in 0..depth {
                xml.push_str(&format!(
                    r#"<saml2p:StatusCode xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" Value="v{i}">"#
                ));
            }
            for _ in 0..depth {
                xml.push_str("</saml2p:StatusCode>");
            }
            xml
        }

        let ok = deserialize_xml::<StatusCode>(&nested_status_code_xml(MAX_STATUS_CODE_DEPTH))
            .expect("depth 32 StatusCode should succeed");
        let mut count = 0usize;
        let mut cur = Some(&ok);
        while let Some(node) = cur {
            count += 1;
            cur = node.nested.as_deref();
        }
        assert_eq!(count, MAX_STATUS_CODE_DEPTH);

        let err = deserialize_xml::<StatusCode>(&nested_status_code_xml(MAX_STATUS_CODE_DEPTH + 1));
        assert!(err.is_err(), "depth 33 StatusCode should be rejected");

        // Confirm the thread-local depth guard reset cleanly after rejection.
        assert!(deserialize_xml::<StatusCode>(&nested_status_code_xml(1)).is_ok());

        // Confirm iterative Drop handles chains far deeper than stack limits.
        let mut deep = StatusCode::default();
        for _ in 0..20_000 {
            deep = StatusCode {
                value: None,
                nested: Some(Box::new(deep)),
            };
        }
        drop(deep);
    }

    #[test]
    fn test_assertion_to_xml_namespaces_and_from_str_rejects_doctype() {
        let assertion = Assertion {
            id: "_a1".to_string(),
            issue_instant: Timestamp::UNIX_EPOCH,
            version: "2.0".to_string(),
            issuer: Issuer {
                value: Some("https://idp.example.com".to_string()),
                ..Default::default()
            },
            signature: None,
            subject: Some(Subject {
                name_id: Some(SubjectNameID {
                    format: None,
                    value: "alice".to_string(),
                }),
                subject_confirmations: None,
            }),
            conditions: Some(Conditions {
                audience_restrictions: Some(vec![AudienceRestriction {
                    audience: vec!["https://sp.example.com".to_string()],
                }]),
                ..Default::default()
            }),
            authn_statements: Some(vec![AuthnStatement {
                authn_instant: Some(Timestamp::UNIX_EPOCH),
                session_index: None,
                session_not_on_or_after: None,
                subject_locality: None,
                authn_context: Some(AuthnContext {
                    value: Some(AuthnContextClassRef {
                        value: Some("urn:oasis:names:tc:SAML:2.0:ac:classes:Password".to_string()),
                    }),
                }),
            }]),
            attribute_statements: Some(vec![AttributeStatement {
                attributes: vec![Attribute {
                    friendly_name: None,
                    name: Some("mail".to_string()),
                    name_format: None,
                    values: vec![crate::attribute::AttributeValue {
                        attribute_type: Some("xs:string".to_string()),
                        value: Some("alice@example.com".to_string()),
                    }],
                }],
            }]),
        };

        let xml = assertion.to_xml().expect("failed to serialize Assertion");
        crate::traits::assert_strict_namespaces(&xml);
        let reparsed: Assertion = xml.parse().expect("failed to re-parse Assertion");
        assert_eq!(reparsed, assertion);

        assert!("<!DOCTYPE x><saml2:Assertion/>"
            .parse::<Assertion>()
            .is_err());
        assert!("<!DOCTYPE x><saml2p:LogoutRequest/>"
            .parse::<LogoutRequest>()
            .is_err());
        assert!("<!DOCTYPE x><saml2p:LogoutResponse/>"
            .parse::<LogoutResponse>()
            .is_err());
    }
}
