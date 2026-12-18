#![forbid(unsafe_code)]

//! SAML 2.0 core and protocol XML schema AST types for `samael`.
//!
//! This crate intentionally has no cryptographic dependencies; signing,
//! verification, and decryption live in extension traits and functions in
//! `samael-crypto` and the root `samael` crate.

mod authn_request;
mod conditions;
mod encrypted_assertion;
mod encrypted_key_info;
mod issuer;
mod name_id_policy;
mod requested_authn_context;
mod response;
mod subject;

pub use authn_request::AuthnRequest;
pub use conditions::{
    AudienceRestriction, Conditions, OneTimeUse, ProxyRestriction, UnknownCondition,
};
pub use encrypted_assertion::{
    CipherData, CipherValue, EncryptedAssertion, EncryptedData, EncryptedKey, EncryptionMethod,
    MAX_ENCRYPTED_KEYS, Mgf,
};
#[doc(hidden)]
pub use encrypted_assertion::{
    inspect_single_assertion_root, inspect_single_assertion_root_with_limits,
};
pub use encrypted_key_info::{EncryptedKeyInfo, RetrievalMethod};
pub use issuer::Issuer;
pub use name_id_policy::NameIdPolicy;
pub use requested_authn_context::{
    AuthnContextComparison, AuthnContextRefs, RequestedAuthnContext,
};
pub use response::Response;
pub use samael_core::Timestamp;
pub use samael_core::ns::DEFAULT_MAX_XML_BYTES;
pub use samael_core::traits::{ParseError, ToXml, XmlWriteError, XmlWriter};
pub use subject::{Subject, SubjectConfirmation, SubjectConfirmationData};

use std::cell::Cell;
use std::fmt;
use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use samael_core::attribute::Attribute;
use samael_core::ns::{SAML_ASSERTION_NS, SAML_PROTOCOL_NS, XML_XS_NS};
use samael_core::signature::Signature;
use samael_core::traits::{
    enter_depth, push_opt_attr, push_opt_timestamp_attr, push_timestamp_attr, write_all, write_opt,
    write_text_element, write_text_elements,
};
use samael_core::{define_field_enum, impl_xml_parse, impl_xml_struct_deserialize};
use serde::{Deserialize, Deserializer, de};

#[derive(Default)]
pub(crate) struct MixedText {
    content: Option<String>,
    saw_child: bool,
}

impl MixedText {
    pub(crate) fn push_text<'de, A>(&mut self, map: &mut A) -> Result<(), A::Error>
    where
        A: de::MapAccess<'de>,
    {
        if self.saw_child {
            let _ = map.next_value::<de::IgnoredAny>()?;
        } else {
            let chunk = map.next_value::<String>()?;
            if !chunk.is_empty() {
                match &mut self.content {
                    Some(existing) => existing.push_str(&chunk),
                    None => self.content = Some(chunk),
                }
            }
        }
        Ok(())
    }

    pub(crate) fn push_child<'de, A>(&mut self, map: &mut A) -> Result<(), A::Error>
    where
        A: de::MapAccess<'de>,
    {
        self.saw_child = true;
        self.content = None;
        let _ = map.next_value::<de::IgnoredAny>()?;
        Ok(())
    }

    pub(crate) fn into_option(self) -> Option<String> {
        self.content
    }
}

const NAME_ID_NAME: &str = "saml2:NameID";

/// SAML 2.0 `<saml2:NameID>` identifier element.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct NameId {
    /// Security or administrative domain that qualifies the identifier (`NameQualifier`).
    #[serde(rename = "@NameQualifier")]
    pub name_qualifier: Option<String>,
    /// Service provider domain that further qualifies the identifier (`SPNameQualifier`).
    #[serde(rename = "@SPNameQualifier")]
    pub sp_name_qualifier: Option<String>,
    /// URI classifying the syntax and semantics of the identifier (`Format`).
    #[serde(rename = "@Format")]
    pub format: Option<String>,
    /// Alternative identifier for the principal established by a service provider (`SPProvidedID`).
    #[serde(rename = "@SPProvidedID")]
    pub sp_provided_id: Option<String>,
    /// Text content of the `<saml2:NameID>` element.
    #[serde(rename = "$value", default)]
    pub value: String,
}

impl NameId {
    /// Creates a `NameId` with the given value and no optional attributes.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            ..Self::default()
        }
    }

    /// Creates a `NameId` with the given value and `Format` attribute URI.
    #[must_use]
    pub fn with_format(value: impl Into<String>, format: impl Into<String>) -> Self {
        Self {
            format: Some(format.into()),
            value: value.into(),
            ..Self::default()
        }
    }
}

impl ToXml for NameId {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let writer = writer.inner_mut();
        let mut root = BytesStart::new(NAME_ID_NAME);
        root.push_attribute(("xmlns:saml2", SAML_ASSERTION_NS));

        push_opt_attr(&mut root, "NameQualifier", self.name_qualifier.as_deref());
        push_opt_attr(
            &mut root,
            "SPNameQualifier",
            self.sp_name_qualifier.as_deref(),
        );
        push_opt_attr(&mut root, "Format", self.format.as_deref());
        push_opt_attr(&mut root, "SPProvidedID", self.sp_provided_id.as_deref());

        writer.write_event(Event::Start(root))?;
        writer.write_event(Event::Text(BytesText::new(&self.value)))?;
        writer.write_event(Event::End(BytesEnd::new(NAME_ID_NAME)))?;
        Ok(())
    }
}

/// SAML 2.0 `<saml2p:LogoutRequest>` protocol message requesting termination of a principal's session.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct LogoutRequest {
    /// Unique XML identifier for this request (`ID`).
    pub id: Option<String>,
    /// SAML protocol version string, typically `"2.0"` (`Version`).
    pub version: Option<String>,
    /// UTC timestamp when the request was issued (`IssueInstant`).
    pub issue_instant: Option<Timestamp>,
    /// URI indicating the intended recipient address of this request (`Destination`).
    pub destination: Option<String>,
    /// URI indicating whether or how user consent was obtained (`Consent`).
    pub consent: Option<String>,
    /// URI indicating the reason for the logout (`Reason`).
    pub reason: Option<String>,
    /// UTC instant at or after which the logout request is no longer valid (`NotOnOrAfter`).
    pub not_on_or_after: Option<Timestamp>,
    /// Entity that generated this request (`<saml2:Issuer>`).
    pub issuer: Option<Issuer>,
    /// Optional enveloped XML signature authenticating the request (`<ds:Signature>`).
    pub signature: Option<Signature>,
    /// `<saml2p:SessionIndex>` values identifying specific sessions to terminate.
    pub session_indexes: Vec<String>,
    /// Principal identifier whose session is being terminated (`<saml2:NameID>`).
    pub name_id: Option<NameId>,
}

impl_xml_struct_deserialize! {
    for LogoutRequest (
        "a LogoutRequest attribute or child element",
        "a SAML2 LogoutRequest element"
    ) {
        opt {
            "@ID" => id,
            "@Version" => version,
            "@IssueInstant" => issue_instant [timestamp],
            "@Destination" => destination,
            "@Consent" => consent,
            "@Reason" => reason,
            "@NotOnOrAfter" => not_on_or_after [timestamp],
            "Issuer" => issuer,
            "Signature" => signature,
            "NameID" => name_id,
        }
        vec {
            "SessionIndex" => session_indexes,
        }
    }
}

impl_xml_parse!(
    LogoutRequest,
    "a `<LogoutRequest>`",
    ["LogoutRequest"],
    SAML_PROTOCOL_NS
);

const LOGOUT_REQUEST_NAME: &str = "saml2p:LogoutRequest";
const SESSION_INDEX_NAME: &str = "saml2p:SessionIndex";
const PROTOCOL_SCHEMA: (&str, &str) = ("xmlns:saml2p", SAML_PROTOCOL_NS);

impl ToXml for LogoutRequest {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(LOGOUT_REQUEST_NAME);
        root.push_attribute(PROTOCOL_SCHEMA);
        push_opt_attr(&mut root, "ID", self.id.as_deref());
        push_opt_attr(&mut root, "Version", self.version.as_deref());
        push_opt_timestamp_attr(&mut root, "IssueInstant", self.issue_instant);
        push_opt_attr(&mut root, "Destination", self.destination.as_deref());
        push_opt_attr(&mut root, "Consent", self.consent.as_deref());
        push_opt_attr(&mut root, "Reason", self.reason.as_deref());
        push_opt_timestamp_attr(&mut root, "NotOnOrAfter", self.not_on_or_after);

        writer.inner_mut().write_event(Event::Start(root))?;

        write_opt(writer, self.issuer.as_ref())?;
        write_opt(writer, self.signature.as_ref())?;
        write_opt(writer, self.name_id.as_ref())?;
        write_text_elements(
            writer.inner_mut(),
            SESSION_INDEX_NAME,
            &self.session_indexes,
        )?;

        writer
            .inner_mut()
            .write_event(Event::End(BytesEnd::new(LOGOUT_REQUEST_NAME)))?;
        Ok(())
    }

    fn xml_size_hint(&self) -> usize {
        if self.signature.is_some() { 4096 } else { 512 }
    }
}

/// SAML 2.0 `<saml2:Assertion>` element packaging statements asserted by an issuer.
#[derive(Clone, Debug, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Assertion {
    /// Unique XML identifier for this assertion (`ID`).
    pub id: String,
    /// UTC timestamp when the assertion was issued (`IssueInstant`).
    pub issue_instant: Timestamp,
    /// SAML assertion version string, typically `"2.0"` (`Version`).
    pub version: String,
    /// Entity that issued this assertion (`<saml2:Issuer>`).
    pub issuer: Issuer,
    /// Optional enveloped XML signature authenticating the assertion (`<ds:Signature>`).
    pub signature: Option<Signature>,
    /// Subject to which all statements in this assertion apply (`<saml2:Subject>`).
    pub subject: Option<Subject>,
    /// Validity constraints governing use of this assertion (`<saml2:Conditions>`).
    pub conditions: Option<Conditions>,
    /// `<saml2:AuthnStatement>` elements describing authentication events.
    pub authn_statements: Vec<AuthnStatement>,
    /// `<saml2:AttributeStatement>` elements asserting attributes about the subject.
    pub attribute_statements: Vec<AttributeStatement>,
}

impl_xml_struct_deserialize! {
    for Assertion ("an Assertion attribute or child element", "a SAML2 Assertion element") {
        req {
            "@ID" => id,
            "@IssueInstant" => issue_instant [timestamp],
            "@Version" => version,
            "Issuer" => issuer,
        }
        opt {
            "Signature" => signature,
            "Subject" => subject,
            "Conditions" => conditions,
        }
        vec {
            "AuthnStatement" => authn_statements,
            "AttributeStatement" => attribute_statements,
        }
    }
}

const ASSERTION_NAME: &str = "saml2:Assertion";
const ASSERTION_SCHEMA: &[(&str, &str)] =
    &[("xmlns:saml2", SAML_ASSERTION_NS), ("xmlns:xsd", XML_XS_NS)];

impl_xml_parse!(
    Assertion,
    "an `<Assertion>`",
    ["Assertion"],
    SAML_ASSERTION_NS
);

impl Assertion {
    /// Returns an iterator over all attributes across every `<saml2:AttributeStatement>`.
    pub fn attributes(&self) -> impl std::iter::FusedIterator<Item = &Attribute> {
        self.attribute_statements
            .iter()
            .flat_map(|stmt| stmt.attributes.iter())
    }

    /// Returns the first present value for an attribute with the given `Name`,
    /// across every `<saml2:AttributeStatement>`.
    #[must_use]
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attribute_values(name).next()
    }

    /// Returns an iterator over all present values for attributes with the given `Name`,
    /// across every `<saml2:AttributeStatement>`.
    pub fn attribute_values<'a>(
        &'a self,
        name: &str,
    ) -> impl std::iter::FusedIterator<Item = &'a str> {
        self.attributes()
            .filter(move |attr| attr.name.as_deref() == Some(name))
            .flat_map(|attr| attr.values.iter())
            .filter_map(|val| val.value.as_deref())
    }
}

impl ToXml for Assertion {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(ASSERTION_NAME);

        for &attr in ASSERTION_SCHEMA {
            root.push_attribute(attr);
        }

        root.push_attribute(("ID", self.id.as_str()));
        root.push_attribute(("Version", self.version.as_str()));
        push_timestamp_attr(&mut root, "IssueInstant", self.issue_instant);

        writer.inner_mut().write_event(Event::Start(root))?;
        self.issuer.write_xml(writer)?;
        write_opt(writer, self.signature.as_ref())?;
        write_opt(writer, self.subject.as_ref())?;
        write_opt(writer, self.conditions.as_ref())?;
        write_all(writer, &self.authn_statements)?;
        write_all(writer, &self.attribute_statements)?;
        writer
            .inner_mut()
            .write_event(Event::End(BytesEnd::new(ASSERTION_NAME)))?;
        Ok(())
    }

    fn xml_size_hint(&self) -> usize {
        if self.signature.is_some() { 4096 } else { 1536 }
    }
}

/// SAML 2.0 `<saml2:AttributeStatement>` element.
///
/// `<EncryptedAttribute>` is unsupported and ignored during deserialization.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AttributeStatement {
    /// `<saml2:Attribute>` entries asserted about the subject.
    pub attributes: Vec<Attribute>,
}

impl_xml_struct_deserialize! {
    for AttributeStatement (
        "an AttributeStatement child element",
        "a SAML2 AttributeStatement element"
    ) {
        vec {
            "Attribute" => attributes,
        }
    }
}

const ATTRIBUTE_STATEMENT_NAME: &str = "saml2:AttributeStatement";

impl ToXml for AttributeStatement {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(ATTRIBUTE_STATEMENT_NAME);
        root.push_attribute(("xmlns:saml2", SAML_ASSERTION_NS));

        writer.inner_mut().write_event(Event::Start(root))?;
        write_all(writer, &self.attributes)?;
        writer
            .inner_mut()
            .write_event(Event::End(BytesEnd::new(ATTRIBUTE_STATEMENT_NAME)))?;
        Ok(())
    }
}

/// SAML 2.0 `<saml2:AuthnStatement>` element describing when and how a subject authenticated.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AuthnStatement {
    /// UTC timestamp at which the authentication took place (`AuthnInstant`).
    #[serde(
        rename = "@AuthnInstant",
        default,
        deserialize_with = "samael_core::timing::deserialize_opt_saml_timestamp"
    )]
    pub authn_instant: Option<Timestamp>,
    /// Identifier of the session established at the identity provider (`SessionIndex`).
    #[serde(rename = "@SessionIndex")]
    pub session_index: Option<String>,
    /// UTC timestamp at which the session should end at the relying party (`SessionNotOnOrAfter`).
    #[serde(
        rename = "@SessionNotOnOrAfter",
        default,
        deserialize_with = "samael_core::timing::deserialize_opt_saml_timestamp"
    )]
    pub session_not_on_or_after: Option<Timestamp>,
    /// Network locality from which the subject authenticated (`<saml2:SubjectLocality>`).
    #[serde(rename = "SubjectLocality")]
    pub subject_locality: Option<SubjectLocality>,
    /// Authentication context used to verify the subject (`<saml2:AuthnContext>`).
    #[serde(rename = "AuthnContext")]
    pub authn_context: Option<AuthnContext>,
}

const AUTHN_STATEMENT_NAME: &str = "saml2:AuthnStatement";

impl ToXml for AuthnStatement {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(AUTHN_STATEMENT_NAME);

        push_opt_attr(&mut root, "SessionIndex", self.session_index.as_deref());
        push_opt_timestamp_attr(&mut root, "AuthnInstant", self.authn_instant);
        push_opt_timestamp_attr(
            &mut root,
            "SessionNotOnOrAfter",
            self.session_not_on_or_after,
        );

        writer.inner_mut().write_event(Event::Start(root))?;
        write_opt(writer, self.subject_locality.as_ref())?;
        write_opt(writer, self.authn_context.as_ref())?;
        writer
            .inner_mut()
            .write_event(Event::End(BytesEnd::new(AUTHN_STATEMENT_NAME)))?;
        Ok(())
    }
}

const SUBJECT_LOCALITY_NAME: &str = "saml2:SubjectLocality";

/// SAML 2.0 `<saml2:SubjectLocality>` element giving the client address and DNS name for authentication.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct SubjectLocality {
    /// Network address of the system from which the subject authenticated (`Address`).
    #[serde(rename = "@Address")]
    pub address: Option<String>,
    /// DNS name of the system from which the subject authenticated (`DNSName`).
    #[serde(rename = "@DNSName")]
    pub dns_name: Option<String>,
}

impl ToXml for SubjectLocality {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(SUBJECT_LOCALITY_NAME);
        push_opt_attr(&mut root, "Address", self.address.as_deref());
        push_opt_attr(&mut root, "DNSName", self.dns_name.as_deref());
        writer.inner_mut().write_event(Event::Empty(root))?;
        Ok(())
    }
}

/// SAML 2.0 `<saml2:AuthnContext>` element.
///
/// Only `<saml2:AuthnContextClassRef>` is retained; `<saml2:AuthnContextDeclRef>` and
/// `<saml2:AuthenticatingAuthority>` are ignored during deserialization.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AuthnContext {
    /// Referenced authentication context class (`<saml2:AuthnContextClassRef>`).
    #[serde(rename = "AuthnContextClassRef")]
    pub value: Option<AuthnContextClassRef>,
}

const AUTHN_CONTEXT_NAME: &str = "saml2:AuthnContext";

impl ToXml for AuthnContext {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if let Some(value @ AuthnContextClassRef { value: Some(_) }) = &self.value {
            writer
                .inner_mut()
                .write_event(Event::Start(BytesStart::new(AUTHN_CONTEXT_NAME)))?;
            value.write_xml(writer)?;
            writer
                .inner_mut()
                .write_event(Event::End(BytesEnd::new(AUTHN_CONTEXT_NAME)))?;
        }
        Ok(())
    }
}

/// SAML 2.0 `<saml2:AuthnContextClassRef>` element naming an authentication context class URI.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AuthnContextClassRef {
    /// Authentication context class URI from the element's text content.
    #[serde(rename = "$value")]
    pub value: Option<String>,
}

const AUTHN_CONTEXT_CLASS_REF_NAME: &str = "saml2:AuthnContextClassRef";

impl ToXml for AuthnContextClassRef {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if let Some(value) = &self.value {
            write_text_element(writer.inner_mut(), AUTHN_CONTEXT_CLASS_REF_NAME, value)?;
        }
        Ok(())
    }
}

/// SAML 2.0 `<saml2p:Status>` element reporting the outcome of processing a protocol request.
#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Status {
    /// Primary status code URI and optional nested sub-status (`<saml2p:StatusCode>`).
    #[serde(rename = "StatusCode")]
    pub status_code: StatusCode,
    /// Optional human-readable status message (`<saml2p:StatusMessage>`).
    #[serde(rename = "StatusMessage")]
    pub status_message: Option<StatusMessage>,
    /// Optional supplementary diagnostic details (`<saml2p:StatusDetail>`).
    #[serde(rename = "StatusDetail")]
    pub status_detail: Option<StatusDetail>,
}

const STATUS_NAME: &str = "saml2p:Status";

impl ToXml for Status {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        writer
            .inner_mut()
            .write_event(Event::Start(BytesStart::new(STATUS_NAME)))?;
        self.status_code.write_xml(writer)?;
        write_opt(writer, self.status_message.as_ref())?;
        write_opt(writer, self.status_detail.as_ref())?;
        writer
            .inner_mut()
            .write_event(Event::End(BytesEnd::new(STATUS_NAME)))?;
        Ok(())
    }
}

const MAX_STATUS_CODE_DEPTH: usize = 32;

thread_local! {
    static STATUS_CODE_DEPTH: Cell<usize> = const { Cell::new(0) };
}

/// SAML 2.0 `<saml2p:StatusCode>` element encoding a status URI and optional nested sub-code.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct StatusCode {
    /// Status code URI, such as `urn:oasis:names:tc:SAML:2.0:status:Success` (`Value`).
    pub value: Option<String>,
    /// Optional subordinate `<saml2p:StatusCode>` providing finer-grained detail.
    pub nested: Option<Box<StatusCode>>,
}

impl<'de> Deserialize<'de> for StatusCode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawStatusCode {
            #[serde(rename = "@Value")]
            value: Option<String>,
            #[serde(rename = "StatusCode")]
            nested: Option<Box<StatusCode>>,
        }

        let _guard = enter_depth(&STATUS_CODE_DEPTH, MAX_STATUS_CODE_DEPTH).map_err(|max| {
            <D::Error as de::Error>::custom(format!(
                "StatusCode nesting depth exceeds maximum of {max}"
            ))
        })?;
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

const STATUS_CODE_NAME: &str = "saml2p:StatusCode";

impl ToXml for StatusCode {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let writer = writer.inner_mut();
        let mut cur = Some(self);
        let mut depth = 0usize;
        while let Some(sc) = cur {
            let mut elem = BytesStart::new(STATUS_CODE_NAME);
            push_opt_attr(&mut elem, "Value", sc.value.as_deref());
            if let Some(nested) = sc.nested.as_deref() {
                writer.write_event(Event::Start(elem))?;
                depth += 1;
                cur = Some(nested);
            } else {
                writer.write_event(Event::Empty(elem))?;
                cur = None;
            }
        }
        for _ in 0..depth {
            writer.write_event(Event::End(BytesEnd::new(STATUS_CODE_NAME)))?;
        }
        Ok(())
    }
}

/// SAML 2.0 `<saml2p:StatusMessage>` element containing a human-readable status message.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct StatusMessage {
    /// Message text from the `<saml2p:StatusMessage>` element.
    #[serde(rename = "$value")]
    pub value: Option<String>,
}

const STATUS_MESSAGE_NAME: &str = "saml2p:StatusMessage";

impl ToXml for StatusMessage {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        write_text_element(
            writer.inner_mut(),
            STATUS_MESSAGE_NAME,
            self.value.as_deref().unwrap_or(""),
        )
    }
}

const STATUS_DETAIL_NAME: &str = "saml2p:StatusDetail";

/// SAML 2.0 `<saml2p:StatusDetail>` element carrying optional diagnostic detail.
///
/// Arbitrary child elements are ignored during deserialization; if any child
/// element appears, [`Self::content`] is cleared to `None` so mixed content does
/// not trigger duplicate-text deserialization errors. Child elements are not
/// retained or emitted by [`ToXml`].
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct StatusDetail {
    /// Plain text content when no child elements appear inside `<saml2p:StatusDetail>`.
    pub content: Option<String>,
}

impl<'de> Deserialize<'de> for StatusDetail {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const FIELDS: &[&str] = &["$text"];

        define_field_enum! {
            enum Field("a StatusDetail attribute, text, or child element") {
                variants { Text, ChildElement, Ignore }
                match {
                    "$text" => Field::Text,
                    other if other.starts_with('@') => Field::Ignore,
                    _ => Field::ChildElement,
                }
            }
        }

        struct StatusDetailVisitor;

        impl<'de> de::Visitor<'de> for StatusDetailVisitor {
            type Value = StatusDetail;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a SAML2 StatusDetail element")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: de::MapAccess<'de>,
            {
                let mut content = MixedText::default();

                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::Text => content.push_text(&mut map)?,
                        Field::ChildElement => content.push_child(&mut map)?,
                        Field::Ignore => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }

                Ok(StatusDetail {
                    content: content.into_option(),
                })
            }
        }

        deserializer.deserialize_struct("StatusDetail", FIELDS, StatusDetailVisitor)
    }
}

impl ToXml for StatusDetail {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let writer = writer.inner_mut();
        if let Some(content) = &self.content {
            write_text_element(writer, STATUS_DETAIL_NAME, content)
        } else {
            writer.write_event(Event::Empty(BytesStart::new(STATUS_DETAIL_NAME)))?;
            Ok(())
        }
    }
}

/// SAML 2.0 `<saml2p:LogoutResponse>` protocol message reporting the result of a logout request.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct LogoutResponse {
    /// Unique XML identifier for this response (`ID`).
    #[serde(rename = "@ID")]
    pub id: Option<String>,
    /// Identifier of the `<saml2p:LogoutRequest>` to which this response corresponds (`InResponseTo`).
    #[serde(rename = "@InResponseTo")]
    pub in_response_to: Option<String>,
    /// SAML protocol version string, typically `"2.0"` (`Version`).
    #[serde(rename = "@Version")]
    pub version: Option<String>,
    /// UTC timestamp when the response was issued (`IssueInstant`).
    #[serde(
        rename = "@IssueInstant",
        default,
        deserialize_with = "samael_core::timing::deserialize_opt_saml_timestamp"
    )]
    pub issue_instant: Option<Timestamp>,
    /// URI indicating the intended recipient address of this response (`Destination`).
    #[serde(rename = "@Destination")]
    pub destination: Option<String>,
    /// URI indicating whether or how user consent was obtained (`Consent`).
    #[serde(rename = "@Consent")]
    pub consent: Option<String>,
    /// Entity that generated this response (`<saml2:Issuer>`).
    #[serde(rename = "Issuer")]
    pub issuer: Option<Issuer>,
    /// Optional enveloped XML signature authenticating the response (`<ds:Signature>`).
    #[serde(rename = "Signature")]
    pub signature: Option<Signature>,
    /// Processing status reported for the corresponding logout request (`<saml2p:Status>`).
    #[serde(rename = "Status")]
    pub status: Option<Status>,
}

impl_xml_parse!(
    LogoutResponse,
    "a `<LogoutResponse>`",
    ["LogoutResponse"],
    SAML_PROTOCOL_NS
);

const LOGOUT_RESPONSE_NAME: &str = "saml2p:LogoutResponse";

impl ToXml for LogoutResponse {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(LOGOUT_RESPONSE_NAME);
        root.push_attribute(PROTOCOL_SCHEMA);
        push_opt_attr(&mut root, "ID", self.id.as_deref());
        push_opt_attr(&mut root, "InResponseTo", self.in_response_to.as_deref());
        push_opt_attr(&mut root, "Version", self.version.as_deref());
        push_opt_timestamp_attr(&mut root, "IssueInstant", self.issue_instant);
        push_opt_attr(&mut root, "Destination", self.destination.as_deref());
        push_opt_attr(&mut root, "Consent", self.consent.as_deref());

        writer.inner_mut().write_event(Event::Start(root))?;
        write_opt(writer, self.issuer.as_ref())?;
        write_opt(writer, self.signature.as_ref())?;
        write_opt(writer, self.status.as_ref())?;
        writer
            .inner_mut()
            .write_event(Event::End(BytesEnd::new(LOGOUT_RESPONSE_NAME)))?;
        Ok(())
    }

    fn xml_size_hint(&self) -> usize {
        if self.signature.is_some() { 4096 } else { 512 }
    }
}

#[cfg(test)]
mod test {
    use samael_core::attribute::AttributeValue;
    use samael_core::traits::{assert_strict_namespaces, deserialize_xml};

    use super::*;

    #[test]
    fn test_deserialize_serialize_logout_request() {
        let request_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test_vectors/logout_request.xml",
        ));
        let expected_request: LogoutRequest = request_xml
            .parse()
            .expect("failed to parse logout_request.xml");
        assert_eq!(expected_request.id.as_deref(), Some("123"));
        assert_eq!(expected_request.session_indexes, vec!["session-index-1"]);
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

        let multi_xml = r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="lr-2"><saml2:NameID>alice@example.com</saml2:NameID><saml2p:SessionIndex>sess-1</saml2p:SessionIndex><saml2p:SessionIndex>sess-2</saml2p:SessionIndex></saml2p:LogoutRequest>"#;
        let multi: LogoutRequest = multi_xml
            .parse()
            .expect("failed to parse multi-SessionIndex LogoutRequest");
        assert_eq!(multi.session_indexes, vec!["sess-1", "sess-2"]);
        let multi_serialized = multi.to_xml().unwrap();
        assert_strict_namespaces(&multi_serialized);
        assert_eq!(multi_serialized.parse::<LogoutRequest>().unwrap(), multi);

        let empty: LogoutRequest = "<saml2p:LogoutRequest/>".parse().unwrap();
        assert!(empty.session_indexes.is_empty());

        let with_attrs_xml = r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="lr-3" Version="2.0" IssueInstant="2025-01-01T00:00:00Z" Destination="https://idp.example.com/slo" Consent="urn:oasis:names:tc:SAML:2.0:consent:user" Reason="urn:oasis:names:tc:SAML:2.0:logout:user" NotOnOrAfter="2025-01-01T00:05:00Z"/>"#;
        let with_attrs: LogoutRequest = with_attrs_xml.parse().unwrap();
        assert_eq!(
            with_attrs.consent.as_deref(),
            Some("urn:oasis:names:tc:SAML:2.0:consent:user")
        );
        assert_eq!(
            with_attrs.reason.as_deref(),
            Some("urn:oasis:names:tc:SAML:2.0:logout:user")
        );
        assert_eq!(
            with_attrs.not_on_or_after,
            Some("2025-01-01T00:05:00Z".parse().unwrap())
        );
        let with_attrs_serialized = with_attrs.to_xml().unwrap();
        let dest_pos = with_attrs_serialized.find("Destination=").unwrap();
        let consent_pos = with_attrs_serialized.find("Consent=").unwrap();
        let reason_pos = with_attrs_serialized.find("Reason=").unwrap();
        let nooa_pos = with_attrs_serialized.find("NotOnOrAfter=").unwrap();
        assert!(dest_pos < consent_pos && consent_pos < reason_pos && reason_pos < nooa_pos);
        assert_eq!(
            with_attrs_serialized.parse::<LogoutRequest>().unwrap(),
            with_attrs
        );

        let interleaved: LogoutRequest = r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"><saml2p:SessionIndex>s1</saml2p:SessionIndex><saml2:NameID>bob</saml2:NameID><saml2p:SessionIndex>s2</saml2p:SessionIndex></saml2p:LogoutRequest>"#
            .parse()
            .unwrap();
        assert_eq!(interleaved.session_indexes, vec!["s1", "s2"]);
        assert_eq!(
            interleaved.name_id.as_ref().map(|n| n.value.as_str()),
            Some("bob")
        );

        let stmt: AttributeStatement = deserialize_xml(
            r#"<saml2:AttributeStatement xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"><saml2:Attribute Name="a"/><saml2:EncryptedAttribute/><saml2:Attribute Name="b"/></saml2:AttributeStatement>"#,
        )
        .unwrap();
        assert_eq!(stmt.attributes.len(), 2);
        assert_eq!(stmt.attributes[0].name.as_deref(), Some("a"));
        assert_eq!(stmt.attributes[1].name.as_deref(), Some("b"));
    }

    #[test]
    fn test_deserialize_serialize_logout_response() {
        let response_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test_vectors/logout_response.xml",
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
            session_index: Some("sess-1".to_owned()),
            session_not_on_or_after: None,
            subject_locality: Some(SubjectLocality {
                address: Some("192.0.2.1".to_owned()),
                dns_name: Some("client.example.com".to_owned()),
            }),
            authn_context: Some(AuthnContext {
                value: Some(AuthnContextClassRef {
                    value: Some("urn:oasis:names:tc:SAML:2.0:ac:classes:Password".to_owned()),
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
            deserialize_xml(&xml).expect("failed to re-parse AuthnStatement");
        assert_eq!(reparsed, stmt);
    }

    #[test]
    fn test_status_nested_code_detail_and_escaping() {
        let status = Status {
            status_code: StatusCode {
                value: Some("urn:oasis:names:tc:SAML:2.0:status:Responder".to_owned()),
                nested: Some(Box::new(StatusCode {
                    value: Some("urn:oasis:names:tc:SAML:2.0:status:AuthnFailed".to_owned()),
                    nested: None,
                })),
            },
            status_message: Some(StatusMessage {
                value: Some(r#"failed <because> & "'x"#.to_owned()),
            }),
            status_detail: Some(StatusDetail {
                content: Some("detail <1> & 2".to_owned()),
            }),
        };

        let xml = status.to_xml().expect("failed to serialize Status");
        assert!(xml.contains("&lt;because&gt;"));
        assert!(xml.contains("saml2p:StatusDetail"));
        let reparsed: Status = deserialize_xml(&xml).expect("failed to re-parse Status");
        assert_eq!(reparsed, status);

        for detail_xml in [
            r#"<saml2p:StatusDetail xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"/>"#,
            r#"<saml2p:StatusDetail xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"><Cause><Code>42</Code></Cause></saml2p:StatusDetail>"#,
            r#"<saml2p:StatusDetail xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol">before<Cause/>after</saml2p:StatusDetail>"#,
            r#"<saml2p:StatusDetail xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"><Cause><Code>1</Code></Cause>trailing</saml2p:StatusDetail>"#,
        ] {
            let parsed_detail: StatusDetail = deserialize_xml(detail_xml)
                .unwrap_or_else(|err| panic!("failed to parse StatusDetail `{detail_xml}`: {err}"));
            assert_eq!(parsed_detail, StatusDetail { content: None });
            assert_eq!(parsed_detail.to_xml().unwrap(), "<saml2p:StatusDetail/>");
        }

        let split_detail: StatusDetail = deserialize_xml(
            r#"<saml2p:StatusDetail xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol">foo<!-- c -->bar</saml2p:StatusDetail>"#,
        )
        .expect("failed to parse comment-split StatusDetail");
        assert_eq!(split_detail.content.as_deref(), Some("foobar"));

        let spaced_split: StatusDetail = deserialize_xml(
            r#"<saml2p:StatusDetail xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol">foo<!-- c -->   <!-- d -->bar</saml2p:StatusDetail>"#,
        )
        .expect("failed to parse spaced comment-split StatusDetail");
        assert_eq!(spaced_split.content.as_deref(), Some("foo   bar"));

        let blank_comment: StatusDetail = deserialize_xml(
            r#"<saml2p:StatusDetail xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol">   <!-- c -->   </saml2p:StatusDetail>"#,
        )
        .expect("failed to parse whitespace-only comment StatusDetail");
        assert_eq!(blank_comment.content, None);
    }

    #[test]
    fn test_empty_authn_context_nodes_emit_nothing() {
        assert_eq!(AuthnContext { value: None }.to_xml().unwrap(), "");
        assert_eq!(
            AuthnContext {
                value: Some(AuthnContextClassRef { value: None }),
            }
            .to_xml()
            .unwrap(),
            ""
        );
        assert_eq!(AuthnContextClassRef { value: None }.to_xml().unwrap(), "");
    }

    #[test]
    fn test_name_id_constructors_attributes_and_escaping_round_trip() {
        let simple = NameId::new("alice");
        assert_eq!(simple.value, "alice");
        assert_eq!(simple.format, None);
        assert_eq!(simple.name_qualifier, None);
        assert_eq!(simple.sp_name_qualifier, None);
        assert_eq!(simple.sp_provided_id, None);

        let with_fmt = NameId::with_format("alice", "urn:example:fmt");
        assert_eq!(with_fmt.value, "alice");
        assert_eq!(with_fmt.format.as_deref(), Some("urn:example:fmt"));

        let name_id = NameId {
            name_qualifier: Some("https://idp.example.com".to_owned()),
            sp_name_qualifier: Some("https://sp.example.com".to_owned()),
            format: Some("urn:example:fmt".to_owned()),
            sp_provided_id: Some("sp-123".to_owned()),
            value: r#"user+<1>&"'@example.com"#.to_owned(),
        };
        let xml = name_id.to_xml().expect("failed to serialize NameId");
        assert!(xml.contains(r#"xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion""#));
        assert!(xml.contains("&lt;1&gt;&amp;"));
        let reparsed: NameId = deserialize_xml(&xml).expect("failed to re-parse NameId");
        assert_eq!(reparsed, name_id);
        assert_strict_namespaces(&xml);

        let empty: NameId = deserialize_xml(
            r#"<saml2:NameID xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"/>"#,
        )
        .expect("failed to parse empty NameId");
        assert_eq!(empty, NameId::default());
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
        assert!(
            matches!(
                err,
                Err(ParseError::MaxDepthExceeded {
                    max: MAX_STATUS_CODE_DEPTH
                })
            ),
            "depth 33 StatusCode should return MaxDepthExceeded, got {err:?}"
        );

        // Confirm the thread-local depth guard reset cleanly after rejection.
        assert!(deserialize_xml::<StatusCode>(&nested_status_code_xml(1)).is_ok());

        // Confirm iterative `ToXml::write_xml` handles deep programmatic chains without stack overflow.
        let mut deep_write = StatusCode {
            value: Some("leaf".to_owned()),
            nested: None,
        };
        for _ in 1..2_000 {
            deep_write = StatusCode {
                value: Some("node".to_owned()),
                nested: Some(Box::new(deep_write)),
            };
        }
        let deep_xml = deep_write
            .to_xml()
            .expect("depth-2000 StatusCode should serialize");
        assert_eq!(
            deep_xml
                .matches(r#"<saml2p:StatusCode Value="node">"#)
                .count(),
            1_999
        );
        assert_eq!(
            deep_xml
                .matches(r#"<saml2p:StatusCode Value="leaf"/>"#)
                .count(),
            1
        );
        assert_eq!(deep_xml.matches("</saml2p:StatusCode>").count(), 1_999);
        drop(deep_write);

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
    fn test_assertion_to_xml_attributes_and_from_str_rejects_doctype() {
        let assertion = Assertion {
            id: "_a1".to_owned(),
            issue_instant: Timestamp::UNIX_EPOCH,
            version: "2.0".to_owned(),
            issuer: Issuer {
                value: Some("https://idp.example.com".to_owned()),
                ..Default::default()
            },
            signature: None,
            subject: Some(Subject {
                name_id: Some(NameId::new("alice")),
                subject_confirmations: Vec::new(),
            }),
            conditions: Some(Conditions {
                audience_restrictions: vec![AudienceRestriction {
                    audience: vec!["https://sp.example.com".to_owned()],
                }],
                ..Default::default()
            }),
            authn_statements: vec![AuthnStatement {
                authn_instant: Some(Timestamp::UNIX_EPOCH),
                session_index: None,
                session_not_on_or_after: None,
                subject_locality: None,
                authn_context: Some(AuthnContext {
                    value: Some(AuthnContextClassRef {
                        value: Some("urn:oasis:names:tc:SAML:2.0:ac:classes:Password".to_owned()),
                    }),
                }),
            }],
            attribute_statements: vec![
                AttributeStatement {
                    attributes: vec![
                        Attribute {
                            friendly_name: None,
                            name: Some("mail".to_owned()),
                            name_format: None,
                            values: vec![
                                AttributeValue {
                                    attribute_type: Some("xs:string".to_owned()),
                                    value: Some("alice@example.com".to_owned()),
                                },
                                AttributeValue {
                                    attribute_type: None,
                                    value: None,
                                },
                            ],
                        },
                        Attribute {
                            friendly_name: None,
                            name: None,
                            name_format: None,
                            values: vec![AttributeValue {
                                attribute_type: None,
                                value: Some("unnamed".to_owned()),
                            }],
                        },
                    ],
                },
                AttributeStatement {
                    attributes: vec![Attribute {
                        friendly_name: None,
                        name: Some("mail".to_owned()),
                        name_format: None,
                        values: vec![AttributeValue {
                            attribute_type: Some("xs:string".to_owned()),
                            value: Some("alice.alt@example.com".to_owned()),
                        }],
                    }],
                },
            ],
        };

        assert_eq!(assertion.attributes().count(), 3);
        assert_eq!(assertion.attribute("mail"), Some("alice@example.com"));
        assert_eq!(assertion.attribute("missing"), None);
        assert_eq!(
            assertion.attribute_values("mail").collect::<Vec<_>>(),
            vec!["alice@example.com", "alice.alt@example.com"]
        );
        let vals_outliving_key: Vec<&str> = {
            let key = format!("{}{}", "ma", "il");
            assertion.attribute_values(&key).collect()
        };
        assert_eq!(
            vals_outliving_key,
            vec!["alice@example.com", "alice.alt@example.com"]
        );
        let mut fused = assertion.attribute_values("mail");
        assert_eq!(fused.next(), Some("alice@example.com"));
        assert_eq!(fused.next(), Some("alice.alt@example.com"));
        assert_eq!(fused.next(), None);
        assert_eq!(fused.next(), None);
        assert_eq!(
            assertion.attribute_values("missing").collect::<Vec<_>>(),
            Vec::<&str>::new()
        );

        let xml = assertion.to_xml().expect("failed to serialize Assertion");
        assert_strict_namespaces(&xml);
        let reparsed: Assertion = xml.parse().expect("failed to re-parse Assertion");
        assert_eq!(reparsed, assertion);

        assert!(matches!(
            "<!DOCTYPE x><saml2:Assertion/>".parse::<Assertion>(),
            Err(ParseError::DtdNotAllowed)
        ));
        assert!(matches!(
            "<!DOCTYPE x><saml2p:LogoutRequest/>".parse::<LogoutRequest>(),
            Err(ParseError::DtdNotAllowed)
        ));
        assert!(matches!(
            "<!DOCTYPE x><saml2p:LogoutResponse/>".parse::<LogoutResponse>(),
            Err(ParseError::DtdNotAllowed)
        ));

        assert!(Assertion::from_xml_with_max_bytes(&xml, xml.len()).is_ok());
        assert!(matches!(
            Assertion::from_xml_with_max_bytes(&xml, xml.len() - 1),
            Err(ParseError::InputTooLarge { .. })
        ));
        let lr = "<saml2p:LogoutRequest/>";
        assert!(LogoutRequest::from_xml_with_max_bytes(lr, lr.len()).is_ok());
        assert!(matches!(
            LogoutRequest::from_xml_with_max_bytes(lr, lr.len() - 1),
            Err(ParseError::InputTooLarge { .. })
        ));
        let lresp = "<saml2p:LogoutResponse/>";
        assert!(LogoutResponse::from_xml_with_max_bytes(lresp, lresp.len()).is_ok());
        assert!(matches!(
            LogoutResponse::from_xml_with_max_bytes(lresp, lresp.len() - 1),
            Err(ParseError::InputTooLarge { .. })
        ));
    }

    #[test]
    fn test_attribute_value_xsi_nil_deserializes_as_none() {
        let xml = r#"
<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                xmlns:xs="http://www.w3.org/2001/XMLSchema"
                ID="_nil1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z">
  <saml:Issuer>https://idp.example.com</saml:Issuer>
  <saml:AttributeStatement>
    <saml:Attribute Name="mail">
      <saml:AttributeValue xsi:nil="true"/>
      <saml:AttributeValue xsi:type="xs:string" xsi:nil="true"></saml:AttributeValue>
      <saml:AttributeValue xsi:type="xs:string">alice@example.com</saml:AttributeValue>
    </saml:Attribute>
  </saml:AttributeStatement>
</saml:Assertion>
"#;
        let assertion: Assertion = xml
            .parse()
            .expect("failed to parse Assertion with xsi:nil AttributeValue");
        assert!(assertion.authn_statements.is_empty());
        let attr = assertion.attributes().next().expect("missing mail attr");
        assert_eq!(attr.values.len(), 3);
        assert_eq!(attr.values[0].value, None);
        assert_eq!(attr.values[0].attribute_type, None);
        assert_eq!(attr.values[1].value, None);
        assert_eq!(attr.values[1].attribute_type.as_deref(), Some("xs:string"));
        assert_eq!(attr.values[2].value.as_deref(), Some("alice@example.com"));
        assert_eq!(
            assertion.attribute_values("mail").collect::<Vec<_>>(),
            vec!["alice@example.com"]
        );
    }

    #[test]
    fn test_assertion_large_attribute_statement_and_validation() {
        let mut xml = String::from(
            r#"<saml2:Assertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="_big" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2:Issuer>https://idp.example.com</saml2:Issuer><saml2:AuthnStatement/><saml2:AttributeStatement>"#,
        );
        for _ in 0..14_000 {
            xml.push_str(
                r#"<saml2:Attribute Name="a"><saml2:AttributeValue>v</saml2:AttributeValue></saml2:Attribute>"#,
            );
        }
        xml.push_str("</saml2:AttributeStatement><saml2:AuthnStatement/></saml2:Assertion>");

        let parsed: Assertion = xml
            .parse()
            .expect("Assertion with >65,536 events between statements should parse");
        assert_eq!(parsed.authn_statements.len(), 2);
        assert_eq!(parsed.attribute_statements.len(), 1);
        assert_eq!(parsed.attribute_statements[0].attributes.len(), 14_000);
        assert_eq!(parsed.attribute("a"), Some("v"));

        // Missing required fields and duplicate singular elements are rejected.
        for (bad, expected) in [
            (
                r#"<saml2:Assertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2:Issuer>x</saml2:Issuer></saml2:Assertion>"#,
                "missing field `@ID`",
            ),
            (
                r#"<saml2:Assertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="_1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"/>"#,
                "missing field `Issuer`",
            ),
            (
                r#"<saml2:Assertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="_1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2:Issuer>x</saml2:Issuer><saml2:Issuer>y</saml2:Issuer></saml2:Assertion>"#,
                "duplicate field `Issuer`",
            ),
            (
                r#"<saml2:Assertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="_1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2:Issuer>x</saml2:Issuer><saml2:Subject/><saml2:Subject/></saml2:Assertion>"#,
                "duplicate field `Subject`",
            ),
        ] {
            let res = bad.parse::<Assertion>();
            assert!(
                matches!(&res, Err(ParseError::Xml(msg)) if msg.contains(expected)),
                "expected ParseError::Xml containing {expected:?} for {bad}, got {res:?}"
            );
        }
    }

    #[test]
    fn test_rejects_mismatched_root_element_and_namespace() {
        for xml in ["<saml2p:LogoutRequest/>", r#"<AuthnRequest xmlns=""/>"#] {
            let res = xml.parse::<AuthnRequest>();
            assert!(
                matches!(res, Err(ParseError::InvalidValue(_))),
                "expected InvalidValue parsing {xml} as AuthnRequest, got {res:?}"
            );
        }

        let resp_res = "<saml2p:LogoutResponse/>".parse::<Response>();
        assert!(
            matches!(resp_res, Err(ParseError::InvalidValue(_))),
            "expected InvalidValue parsing LogoutResponse as Response, got {resp_res:?}"
        );

        let assertion_res =
            r#"<ds:Assertion xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/>"#.parse::<Assertion>();
        assert!(
            matches!(assertion_res, Err(ParseError::InvalidValue(_))),
            "expected InvalidValue parsing ds:Assertion as Assertion, got {assertion_res:?}"
        );

        let lr_res = "<AuthnRequest/>".parse::<LogoutRequest>();
        assert!(
            matches!(lr_res, Err(ParseError::InvalidValue(_))),
            "expected InvalidValue parsing AuthnRequest as LogoutRequest, got {lr_res:?}"
        );

        let lresp_res = "<AuthnRequest/>".parse::<LogoutResponse>();
        assert!(
            matches!(lresp_res, Err(ParseError::InvalidValue(_))),
            "expected InvalidValue parsing AuthnRequest as LogoutResponse, got {lresp_res:?}"
        );
    }

    #[test]
    fn test_xml_size_hints_and_strict_timestamps() {
        use samael_core::algorithms::{DigestAlgorithm, SignatureAlgorithm};

        let sig = Signature::template(
            "_1",
            b"cert",
            SignatureAlgorithm::RsaSha256,
            DigestAlgorithm::Sha256,
        );

        let mut assertion = Assertion {
            id: "_1".to_owned(),
            issue_instant: Timestamp::UNIX_EPOCH,
            version: "2.0".to_owned(),
            issuer: Issuer::default(),
            signature: None,
            subject: None,
            conditions: None,
            authn_statements: Vec::new(),
            attribute_statements: Vec::new(),
        };
        assert_eq!(assertion.xml_size_hint(), 1536);
        assertion.signature = Some(sig.clone());
        assert_eq!(assertion.xml_size_hint(), 4096);

        let mut lr = LogoutRequest::default();
        assert_eq!(lr.xml_size_hint(), 512);
        lr.signature = Some(sig.clone());
        assert_eq!(lr.xml_size_hint(), 4096);

        let mut lresp = LogoutResponse::default();
        assert_eq!(lresp.xml_size_hint(), 512);
        lresp.signature = Some(sig);
        assert_eq!(lresp.xml_size_hint(), 4096);

        assert!(matches!(
            r#"<saml2:Assertion ID="_1" Version="2.0" IssueInstant="2025-01-01T00:00:00+00:00"><saml2:Issuer>x</saml2:Issuer></saml2:Assertion>"#
                .parse::<Assertion>(),
            Err(ParseError::Xml(_))
        ));
        assert!(matches!(
            r#"<saml2p:LogoutRequest IssueInstant="2025-01-01T23:59:60Z"/>"#
                .parse::<LogoutRequest>(),
            Err(ParseError::Xml(_))
        ));
        assert!(matches!(
            r#"<saml2p:LogoutRequest NotOnOrAfter="0000-01-01T00:00:00Z"/>"#
                .parse::<LogoutRequest>(),
            Err(ParseError::Xml(_))
        ));
        assert!(matches!(
            r#"<saml2p:LogoutResponse IssueInstant="2025-01-01 00:00:00Z"/>"#
                .parse::<LogoutResponse>(),
            Err(ParseError::Xml(_))
        ));
        assert!(matches!(
            deserialize_xml::<AuthnStatement>(
                r#"<saml2:AuthnStatement AuthnInstant="2025-01-01T00:00:00z"/>"#
            ),
            Err(ParseError::Xml(_))
        ));
        assert!(matches!(
            deserialize_xml::<AuthnStatement>(
                r#"<saml2:AuthnStatement SessionNotOnOrAfter="2025-01-01T00:00:00+02:00"/>"#
            ),
            Err(ParseError::Xml(_))
        ));
        assert!(deserialize_xml::<AuthnStatement>("<saml2:AuthnStatement/>").is_ok());
    }

    pub(crate) mod proptests {
        use jiff::Timestamp;
        use proptest::prelude::*;
        use samael_core::traits::is_xml_whitespace;

        use crate::{
            Assertion, AudienceRestriction, AuthnContextComparison, AuthnContextRefs, AuthnRequest,
            Conditions, DEFAULT_MAX_XML_BYTES, Issuer, LogoutRequest, LogoutResponse, NameId,
            NameIdPolicy, OneTimeUse, ParseError, ProxyRestriction, RequestedAuthnContext,
            Response, Subject, SubjectConfirmation, SubjectConfirmationData, ToXml,
        };

        pub(crate) const XML_BASE_TOKENS: &[&str] = &[
            "<", ">", "/>", "</", "=", "\"", "'", ":", "&", ";", "?", "!", "-", "[", "]", " ",
            "\t", "\n", "\r", "\u{FEFF}", "xmlns", "DOCTYPE", "CDATA",
        ];

        const SCHEMA_XML_TOKENS: &[&str] = &[
            "saml2p",
            "saml2",
            "AuthnRequest",
            "Response",
            "Assertion",
            "LogoutRequest",
            "LogoutResponse",
            "Issuer",
            "Subject",
            "Status",
            "StatusCode",
            "Conditions",
            "NameID",
            "ID",
            "Version",
            "IssueInstant",
            "xsi:nil",
            "true",
            "2.0",
        ];

        // XML 1.0 §3.3.3 normalizes literal `\t`, `\n`, and `\r` in attribute values to `' '`.
        const XML_ATTR_SPECIAL_CHARS: &[char] = &[
            '<', '>', '&', '"', '\'', ' ', ':', '/', '=', '?', '!', '-', '_', '.', '[', ']', 'é',
            '中', '🦀',
        ];

        // XML 1.0 §2.11 normalizes `\r\n` and standalone `\r` to `\n`.
        const XML_TEXT_SPECIAL_CHARS: &[char] = &[
            '<', '>', '&', '"', '\'', ' ', '\t', '\n', ':', '/', '=', '?', '!', '-', '_', '.', '[',
            ']', 'é', '中', '🦀',
        ];

        pub(crate) fn prop_config(cases: u32) -> ProptestConfig {
            ProptestConfig {
                cases,
                failure_persistence: None,
                ..ProptestConfig::default()
            }
        }

        pub(crate) fn xml_like_string(
            extra: &'static [&'static str],
        ) -> impl Strategy<Value = String> {
            let token = prop_oneof![
                100 => prop::sample::select(XML_BASE_TOKENS),
                100 => prop::sample::select(extra),
                1 => Just("\0"),
            ];
            prop::collection::vec(token, 0..=48).prop_map(|tokens| tokens.concat())
        }

        fn xml_string(special: &'static [char], max_len: usize) -> impl Strategy<Value = String> {
            let ch = prop_oneof![
                4 => prop::sample::select(special),
                3 => prop::char::range(' ', '\u{007E}'),
                1 => prop::char::range('\u{007F}', '\u{D7FF}'),
                1 => prop::char::range('\u{E000}', '\u{FFFD}'),
                1 => prop::char::range('\u{10000}', '\u{10FFFF}'),
            ];
            prop::collection::vec(ch, 0..=max_len).prop_map(|cs| cs.into_iter().collect())
        }

        fn non_xml_ws_text_string(max_len: usize) -> impl Strategy<Value = String> {
            // Struct `$value`/`$text` deserialization skips XML-whitespace-only text tokens.
            xml_string(XML_TEXT_SPECIAL_CHARS, max_len)
                .prop_filter("contains non-XML-whitespace", |s| {
                    !is_xml_whitespace(s.as_bytes())
                })
        }

        fn non_blank_xml_text_string(max_len: usize) -> impl Strategy<Value = String> {
            xml_string(XML_TEXT_SPECIAL_CHARS, max_len)
                .prop_filter("non-blank string", |s| !s.trim().is_empty())
        }

        fn id_string() -> impl Strategy<Value = String> {
            prop::collection::vec(
                prop::char::ranges(std::borrow::Cow::Borrowed(&[
                    '0'..='9',
                    'A'..='Z',
                    'a'..='z',
                    '-'..='-',
                    '_'..='_',
                    '.'..='.',
                ])),
                1..=24,
            )
            .prop_map(|cs| cs.into_iter().collect::<String>())
        }

        fn timestamp_strategy() -> impl Strategy<Value = Timestamp> {
            // 4-digit RFC 3339 years: 0001-01-01T00:00:00Z ..= 9999-12-31T23:59:59Z
            (
                -62_135_596_800i64..=253_402_300_799i64,
                0i32..=999_999_999i32,
            )
                .prop_map(|(secs, nanos)| Timestamp::new(secs, nanos).expect("in-range timestamp"))
        }

        fn issuer_strategy() -> impl Strategy<Value = Issuer> {
            (
                prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 16)),
                prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 16)),
                prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 16)),
                prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 16)),
                prop::option::of(non_xml_ws_text_string(24)),
            )
                .prop_map(
                    |(name_qualifier, sp_name_qualifier, format, sp_provided_id, value)| Issuer {
                        name_qualifier,
                        sp_name_qualifier,
                        format,
                        sp_provided_id,
                        value,
                    },
                )
        }

        fn name_id_strategy() -> impl Strategy<Value = NameId> {
            let value = prop_oneof![Just(String::new()), non_xml_ws_text_string(24)];
            (
                prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 16)),
                prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 16)),
                prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 16)),
                prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 16)),
                value,
            )
                .prop_map(
                    |(name_qualifier, sp_name_qualifier, format, sp_provided_id, value)| NameId {
                        name_qualifier,
                        sp_name_qualifier,
                        format,
                        sp_provided_id,
                        value,
                    },
                )
        }

        fn subject_confirmation_data_strategy() -> impl Strategy<Value = SubjectConfirmationData> {
            (
                prop::option::of(timestamp_strategy()),
                prop::option::of(timestamp_strategy()),
                prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 16)),
                prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 16)),
                prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 16)),
                prop::option::of(non_xml_ws_text_string(24)),
            )
                .prop_map(
                    |(not_before, not_on_or_after, recipient, in_response_to, address, content)| {
                        SubjectConfirmationData {
                            not_before,
                            not_on_or_after,
                            recipient,
                            in_response_to,
                            address,
                            content,
                        }
                    },
                )
        }

        fn subject_strategy() -> impl Strategy<Value = Subject> {
            let confirmation = (
                prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 16)),
                prop::option::of(name_id_strategy()),
                prop::option::of(subject_confirmation_data_strategy()),
            )
                .prop_map(
                    |(method, name_id, subject_confirmation_data)| SubjectConfirmation {
                        method,
                        name_id,
                        subject_confirmation_data,
                    },
                );
            (
                prop::option::of(name_id_strategy()),
                prop::collection::vec(confirmation, 0..=2),
            )
                .prop_map(|(name_id, subject_confirmations)| Subject {
                    name_id,
                    subject_confirmations,
                })
        }

        fn conditions_strategy() -> impl Strategy<Value = Conditions> {
            let audience_restriction =
                prop::collection::vec(xml_string(XML_TEXT_SPECIAL_CHARS, 16), 1..=2)
                    .prop_map(|audience| AudienceRestriction { audience });
            let proxy_restriction = (
                prop::option::of(any::<usize>()),
                prop::collection::vec(xml_string(XML_TEXT_SPECIAL_CHARS, 16), 0..=2),
            )
                .prop_map(|(count, audiences)| ProxyRestriction { count, audiences });
            (
                prop::option::of(timestamp_strategy()),
                prop::option::of(timestamp_strategy()),
                prop::collection::vec(audience_restriction, 0..=2),
                prop::option::of(Just(OneTimeUse {})),
                prop::option::of(proxy_restriction),
            )
                .prop_map(
                    |(
                        not_before,
                        not_on_or_after,
                        audience_restrictions,
                        one_time_use,
                        proxy_restriction,
                    )| Conditions {
                        not_before,
                        not_on_or_after,
                        audience_restrictions,
                        one_time_use,
                        proxy_restriction,
                        unknown_conditions: Vec::new(),
                    },
                )
        }

        fn requested_authn_context_strategy() -> impl Strategy<Value = RequestedAuthnContext> {
            let comparison = prop::option::of(prop_oneof![
                Just(AuthnContextComparison::Exact),
                Just(AuthnContextComparison::Minimum),
                Just(AuthnContextComparison::Maximum),
                Just(AuthnContextComparison::Better),
            ]);
            (
                any::<bool>(),
                prop::collection::vec(non_blank_xml_text_string(20), 1..=3),
                comparison,
            )
                .prop_map(|(is_class, uris, comparison)| {
                    let refs = if is_class {
                        AuthnContextRefs::ClassRefs(uris)
                    } else {
                        AuthnContextRefs::DeclRefs(uris)
                    };
                    let mut ctx =
                        RequestedAuthnContext::new(refs).expect("non-empty non-blank refs");
                    ctx.comparison = comparison;
                    ctx
                })
        }

        fn authn_request_strategy() -> impl Strategy<Value = AuthnRequest> {
            let part_a = (
                id_string(),
                xml_string(XML_ATTR_SPECIAL_CHARS, 12),
                timestamp_strategy(),
                prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 20)),
                prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 20)),
                prop::option::of(issuer_strategy()),
                prop::option::of(subject_strategy()),
                prop::option::of((
                    prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 16)),
                    prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 16)),
                    prop::option::of(any::<bool>()),
                )),
            );
            let part_b = (
                prop::option::of(conditions_strategy()),
                prop::option::of(requested_authn_context_strategy()),
                prop::option::of(any::<bool>()),
                prop::option::of(any::<bool>()),
                prop::option::of(any::<usize>()),
                prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 20)),
                prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 20)),
                prop::option::of(any::<usize>()),
                prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 20)),
            );
            (part_a, part_b).prop_map(
                |(
                    (id, version, issue_instant, destination, consent, issuer, subject, policy),
                    (
                        conditions,
                        requested_authn_context,
                        force_authn,
                        is_passive,
                        assertion_consumer_service_index,
                        assertion_consumer_service_url,
                        protocol_binding,
                        attribute_consuming_service_index,
                        provider_name,
                    ),
                )| AuthnRequest {
                    id,
                    version,
                    issue_instant,
                    destination,
                    consent,
                    issuer,
                    signature: None,
                    subject,
                    name_id_policy: policy.map(|(format, sp_name_qualifier, allow_create)| {
                        NameIdPolicy {
                            format,
                            sp_name_qualifier,
                            allow_create,
                        }
                    }),
                    conditions,
                    requested_authn_context,
                    force_authn,
                    is_passive,
                    assertion_consumer_service_index,
                    assertion_consumer_service_url,
                    protocol_binding,
                    attribute_consuming_service_index,
                    provider_name,
                },
            )
        }

        fn logout_request_strategy() -> impl Strategy<Value = LogoutRequest> {
            (
                (
                    prop::option::of(id_string()),
                    prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 12)),
                    prop::option::of(timestamp_strategy()),
                    prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 20)),
                    prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 20)),
                ),
                (
                    prop::option::of(xml_string(XML_ATTR_SPECIAL_CHARS, 20)),
                    prop::option::of(timestamp_strategy()),
                    prop::option::of(issuer_strategy()),
                    prop::collection::vec(xml_string(XML_TEXT_SPECIAL_CHARS, 20), 0..=3),
                    prop::option::of(name_id_strategy()),
                ),
            )
                .prop_map(
                    |(
                        (id, version, issue_instant, destination, consent),
                        (reason, not_on_or_after, issuer, session_indexes, name_id),
                    )| LogoutRequest {
                        id,
                        version,
                        issue_instant,
                        destination,
                        consent,
                        reason,
                        not_on_or_after,
                        issuer,
                        signature: None,
                        session_indexes,
                        name_id,
                    },
                )
        }

        fn check_all_parsers_no_panic(input: &str, max_bytes: usize) -> Result<(), TestCaseError> {
            fn check<T>(
                name: &str,
                res: Result<T, ParseError>,
                too_large: bool,
            ) -> Result<(), TestCaseError> {
                if too_large {
                    prop_assert!(
                        matches!(res, Err(ParseError::InputTooLarge { .. })),
                        "expected InputTooLarge for {name}"
                    );
                }
                Ok(())
            }
            let too_large = input.len() > max_bytes;
            check(
                "AuthnRequest",
                AuthnRequest::from_xml_with_max_bytes(input, max_bytes),
                too_large,
            )?;
            check(
                "Response",
                Response::from_xml_with_max_bytes(input, max_bytes),
                too_large,
            )?;
            check(
                "Assertion",
                Assertion::from_xml_with_max_bytes(input, max_bytes),
                too_large,
            )?;
            check(
                "LogoutRequest",
                LogoutRequest::from_xml_with_max_bytes(input, max_bytes),
                too_large,
            )?;
            check(
                "LogoutResponse",
                LogoutResponse::from_xml_with_max_bytes(input, max_bytes),
                too_large,
            )?;
            Ok(())
        }

        fn assert_eq_parsed<T: PartialEq + std::fmt::Debug>(
            parsed: Result<T, ParseError>,
            expected: &T,
            xml: &str,
        ) -> Result<(), TestCaseError> {
            match parsed {
                Ok(actual) => {
                    prop_assert_eq!(&actual, expected, "xml: {}", xml);
                    Ok(())
                }
                Err(err) => Err(TestCaseError::fail(format!(
                    "failed to parse round-tripped XML ({err}): {xml}"
                ))),
            }
        }

        proptest! {
            #![proptest_config(prop_config(96))]

            #[test]
            fn bounded_parsers_no_panic_utf8(
                chars in prop::collection::vec(any::<char>(), 0..=128),
                max_bytes in 0usize..=256usize,
            ) {
                let input: String = chars.into_iter().collect();
                check_all_parsers_no_panic(&input, max_bytes)?;
            }

            #[test]
            fn bounded_parsers_no_panic_xml_like(
                input in xml_like_string(SCHEMA_XML_TOKENS),
                max_bytes in 0usize..=256usize,
            ) {
                check_all_parsers_no_panic(&input, max_bytes)?;
            }

            #[test]
            fn authn_request_round_trip(req in authn_request_strategy()) {
                let xml = req.to_xml().unwrap();
                let parsed = AuthnRequest::from_xml_with_max_bytes(&xml, DEFAULT_MAX_XML_BYTES);
                assert_eq_parsed(parsed, &req, &xml)?;
            }

            #[test]
            fn logout_request_round_trip(req in logout_request_strategy()) {
                let xml = req.to_xml().unwrap();
                let parsed = LogoutRequest::from_xml_with_max_bytes(&xml, DEFAULT_MAX_XML_BYTES);
                assert_eq_parsed(parsed, &req, &xml)?;
            }
        }
    }
}
