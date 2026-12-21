#![forbid(unsafe_code)]

//! SAML 2.0 core and protocol XML schema AST types for `samael`.
//!
//! This crate intentionally has no cryptographic dependencies. Low-level
//! cryptographic, XMLDSig, and XML-Enc primitives live in `samael-crypto`
//! (which does not depend on `samael-schema`), while schema extension traits
//! for signing, verification, and decryption live in the root `samael` crate.
//!
//! # Top-level message and assertion types
//!
//! Each top-level AST type implements XML parsing (`from_xml`,
//! `from_xml_with_max_bytes`, [`std::str::FromStr`]) and document serialization
//! ([`ToXml`], [`ToXmlDocument`]):
//!
//! - [`AuthnRequest`] — `<saml2p:AuthnRequest>`
//! - [`Response`] — `<saml2p:Response>`
//! - [`Assertion`] — `<saml2:Assertion>`
//! - [`LogoutRequest`] — `<saml2p:LogoutRequest>`
//! - [`LogoutResponse`] — `<saml2p:LogoutResponse>`
//!
//! # Parsing and trust boundaries
//!
//! [`std::str::FromStr`] (`.parse()`) imposes no input byte-length limit. When
//! parsing untrusted XML, use `from_xml` (which enforces
//! [`DEFAULT_MAX_XML_BYTES`], 4 MiB) or `from_xml_with_max_bytes` instead.
//!
//! Parsing populates the AST and enforces XML well-formedness, namespace, and
//! structural bounds only; it does **not** verify XML signatures or decrypt
//! assertions. Authenticate untrusted SAML messages through the root `samael`
//! crate before trusting their contents.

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
#[doc(hidden)]
pub use encrypted_assertion::inspect_single_assertion_root_with_limits;
pub use encrypted_assertion::{
    CipherData, CipherValue, EncryptedAssertion, EncryptedData, EncryptedKey, EncryptionMethod,
    MAX_ENCRYPTED_KEYS, Mgf, ReferenceList,
};
pub use encrypted_key_info::{EncryptedKeyInfo, RetrievalMethod};
pub use issuer::Issuer;
pub use name_id_policy::NameIdPolicy;
pub use requested_authn_context::{
    AuthnContextComparison, AuthnContextRefs, RequestedAuthnContext,
};
pub use response::Response;
#[doc(no_inline)]
pub use samael_core::Timestamp;
pub use samael_core::algorithms::{AlgorithmUri, DigestAlgorithm, MgfAlgorithm};
pub use samael_core::attribute::{Attribute, AttributeValue};
pub use samael_core::key_info::{KeyInfo, X509Data};
pub use samael_core::ns::DEFAULT_MAX_XML_BYTES;
pub use samael_core::signature::{DigestMethod, Signature};
pub use samael_core::traits::{ParseError, ToXml, ToXmlDocument, XmlWriteError, XmlWriter};
pub use subject::{
    MAX_SUBJECT_CONFIRMATIONS, Subject, SubjectConfirmation, SubjectConfirmationData,
};

use std::cell::Cell;
use std::fmt;
use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, Event};
use samael_core::ns::{
    MAX_ENTITY_ID_CHARS, MAX_NAME_ID_CHARS, NAMEID_FORMAT_ENTITY, NAMEID_FORMAT_PERSISTENT,
    NAMEID_FORMAT_TRANSIENT, SAML_ASSERTION_NS, SAML_PROTOCOL_NS, SAML_STATUS_SUCCESS, XML_XS_NS,
};
use samael_core::timing::set_unique_saml_timestamp;
use samael_core::traits::{
    IgnoredElement, enter_depth, is_valid_ncname, push_opt_attr, push_opt_timestamp_attr,
    push_timestamp_attr, push_xml_attr, set_unique_field, trim_xml_ws, write_all, write_opt,
    write_text_element, write_text_elements, write_xml_text,
};
use samael_core::url::is_valid_absolute_uri;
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
///
/// # Serialization guards
///
/// [`ToXml`] returns [`XmlWriteError::UnsupportedContent`] when format-specific SAML 2.0
/// constraints are violated (matching [`Self::format`] after trimming XML 1.0 whitespace):
///
/// - Persistent (`urn:oasis:names:tc:SAML:2.0:nameid-format:persistent`) and transient
///   (`urn:oasis:names:tc:SAML:2.0:nameid-format:transient`) identifiers whose [`Self::value`]
///   exceeds 256 Unicode scalar values.
/// - Entity (`urn:oasis:names:tc:SAML:2.0:nameid-format:entity`) identifiers that set
///   [`Self::name_qualifier`], [`Self::sp_name_qualifier`], or [`Self::sp_provided_id`], or
///   whose [`Self::value`] is blank (after trimming XML 1.0 whitespace) or exceeds 1024
///   Unicode scalar values.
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
        let fmt = self.format.as_deref().map(trim_xml_ws);
        if matches!(
            fmt,
            Some(NAMEID_FORMAT_PERSISTENT | NAMEID_FORMAT_TRANSIENT)
        ) && self.value.chars().count() > MAX_NAME_ID_CHARS
        {
            return Err(XmlWriteError::UnsupportedContent(
                "persistent or transient NameID exceeds 256 characters",
            ));
        }
        if fmt == Some(NAMEID_FORMAT_ENTITY) {
            if self.name_qualifier.is_some()
                || self.sp_name_qualifier.is_some()
                || self.sp_provided_id.is_some()
            {
                return Err(XmlWriteError::UnsupportedContent(
                    "entity-format NameID must omit NameQualifier, SPNameQualifier, and SPProvidedID",
                ));
            }
            if trim_xml_ws(&self.value).is_empty()
                || self.value.chars().count() > MAX_ENTITY_ID_CHARS
            {
                return Err(XmlWriteError::UnsupportedContent(
                    "entity-format NameID must be non-blank and at most 1024 characters",
                ));
            }
        }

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
        write_xml_text(writer, &self.value)?;
        writer.write_event(Event::End(BytesEnd::new(NAME_ID_NAME)))
    }
}

/// SAML 2.0 `<saml2p:LogoutRequest>` protocol message requesting termination of a principal's session.
///
/// [`ToXml`] requires `id` to be a valid XML NCName and returns
/// [`XmlWriteError::UnsupportedContent`] otherwise.
#[derive(Clone, Debug, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct LogoutRequest {
    /// Unique XML identifier for this request (`ID`).
    pub id: String,
    /// SAML protocol version string, typically `"2.0"` (`Version`).
    pub version: String,
    /// UTC timestamp when the request was issued (`IssueInstant`).
    pub issue_instant: Timestamp,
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
    ///
    /// Only `<saml2:NameID>` is supported; `<saml2:BaseID>` and `<saml2:EncryptedID>`
    /// are rejected during deserialization.
    pub name_id: NameId,
}

impl Default for LogoutRequest {
    fn default() -> Self {
        Self {
            id: String::new(),
            version: "2.0".to_owned(),
            issue_instant: Timestamp::UNIX_EPOCH,
            destination: None,
            consent: None,
            reason: None,
            not_on_or_after: None,
            issuer: None,
            signature: None,
            session_indexes: Vec::new(),
            name_id: NameId::default(),
        }
    }
}

impl<'de> Deserialize<'de> for LogoutRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const FIELDS: &[&str] = &[
            "@ID",
            "@Version",
            "@IssueInstant",
            "@Destination",
            "@Consent",
            "@Reason",
            "@NotOnOrAfter",
            "Issuer",
            "Signature",
            "BaseID",
            "NameID",
            "EncryptedID",
            "SessionIndex",
        ];

        define_field_enum! {
            enum Field("a LogoutRequest attribute or child element") {
                "@ID" => Id,
                "@Version" => Version,
                "@IssueInstant" => IssueInstant,
                "@Destination" => Destination,
                "@Consent" => Consent,
                "@Reason" => Reason,
                "@NotOnOrAfter" => NotOnOrAfter,
                "Issuer" => Issuer,
                "Signature" => Signature,
                "BaseID" => BaseId,
                "NameID" => NameId,
                "EncryptedID" => EncryptedId,
                "SessionIndex" => SessionIndex,
            }
        }

        enum PrincipalId {
            Name(NameId),
            Base,
            Encrypted,
        }

        struct LogoutRequestVisitor;

        impl<'de> de::Visitor<'de> for LogoutRequestVisitor {
            type Value = LogoutRequest;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a SAML2 LogoutRequest element")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: de::MapAccess<'de>,
            {
                let mut id: Option<String> = None;
                let mut version: Option<String> = None;
                let mut issue_instant: Option<Timestamp> = None;
                let mut destination: Option<String> = None;
                let mut consent: Option<String> = None;
                let mut reason: Option<String> = None;
                let mut not_on_or_after: Option<Timestamp> = None;
                let mut issuer: Option<Issuer> = None;
                let mut signature: Option<Signature> = None;
                let mut principal_id: Option<PrincipalId> = None;
                let mut session_indexes = Vec::new();

                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::Id => set_unique_field(&mut id, &mut map, "@ID")?,
                        Field::Version => set_unique_field(&mut version, &mut map, "@Version")?,
                        Field::IssueInstant => {
                            set_unique_saml_timestamp(
                                &mut issue_instant,
                                &mut map,
                                "@IssueInstant",
                            )?;
                        }
                        Field::Destination => {
                            set_unique_field(&mut destination, &mut map, "@Destination")?;
                        }
                        Field::Consent => set_unique_field(&mut consent, &mut map, "@Consent")?,
                        Field::Reason => set_unique_field(&mut reason, &mut map, "@Reason")?,
                        Field::NotOnOrAfter => {
                            set_unique_saml_timestamp(
                                &mut not_on_or_after,
                                &mut map,
                                "@NotOnOrAfter",
                            )?;
                        }
                        Field::Issuer => set_unique_field(&mut issuer, &mut map, "Issuer")?,
                        Field::Signature => {
                            set_unique_field(&mut signature, &mut map, "Signature")?;
                        }
                        Field::NameId => match principal_id {
                            Some(PrincipalId::Name(_)) => {
                                return Err(de::Error::duplicate_field("NameID"));
                            }
                            Some(PrincipalId::Base | PrincipalId::Encrypted) => {
                                return Err(de::Error::custom(
                                    "LogoutRequest must contain only one principal identifier (BaseID, NameID, or EncryptedID)",
                                ));
                            }
                            None => {
                                principal_id = Some(PrincipalId::Name(map.next_value()?));
                            }
                        },
                        Field::BaseId => {
                            if principal_id.is_some() {
                                return Err(de::Error::custom(
                                    "LogoutRequest must contain only one principal identifier (BaseID, NameID, or EncryptedID)",
                                ));
                            }
                            let _ = map.next_value::<IgnoredElement>()?;
                            principal_id = Some(PrincipalId::Base);
                        }
                        Field::EncryptedId => {
                            if principal_id.is_some() {
                                return Err(de::Error::custom(
                                    "LogoutRequest must contain only one principal identifier (BaseID, NameID, or EncryptedID)",
                                ));
                            }
                            let _ = map.next_value::<IgnoredElement>()?;
                            principal_id = Some(PrincipalId::Encrypted);
                        }
                        Field::SessionIndex => session_indexes.push(map.next_value()?),
                        Field::Ignore => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }

                let id = id.ok_or_else(|| de::Error::missing_field("@ID"))?;
                let version = version.ok_or_else(|| de::Error::missing_field("@Version"))?;
                let issue_instant =
                    issue_instant.ok_or_else(|| de::Error::missing_field("@IssueInstant"))?;
                let name_id = match principal_id {
                    Some(PrincipalId::Name(name_id)) => name_id,
                    Some(PrincipalId::Base) => {
                        return Err(de::Error::custom(
                            "LogoutRequest BaseID principal identifier is not supported; expected NameID",
                        ));
                    }
                    Some(PrincipalId::Encrypted) => {
                        return Err(de::Error::custom(
                            "LogoutRequest EncryptedID principal identifier is not supported; expected NameID",
                        ));
                    }
                    None => return Err(de::Error::missing_field("NameID")),
                };

                Ok(LogoutRequest {
                    id,
                    version,
                    issue_instant,
                    destination,
                    consent,
                    reason,
                    not_on_or_after,
                    issuer,
                    signature,
                    session_indexes,
                    name_id,
                })
            }
        }

        deserializer.deserialize_struct("LogoutRequest", FIELDS, LogoutRequestVisitor)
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
        if !is_valid_ncname(&self.id) {
            return Err(XmlWriteError::UnsupportedContent(
                "LogoutRequest ID must be a valid XML NCName",
            ));
        }
        let mut root = BytesStart::new(LOGOUT_REQUEST_NAME);
        root.push_attribute(PROTOCOL_SCHEMA);
        push_xml_attr(&mut root, "ID", &self.id);
        push_xml_attr(&mut root, "Version", &self.version);
        push_timestamp_attr(&mut root, "IssueInstant", self.issue_instant)?;
        push_opt_attr(&mut root, "Destination", self.destination.as_deref());
        push_opt_attr(&mut root, "Consent", self.consent.as_deref());
        push_opt_attr(&mut root, "Reason", self.reason.as_deref());
        push_opt_timestamp_attr(&mut root, "NotOnOrAfter", self.not_on_or_after)?;

        writer.write_event(Event::Start(root))?;

        write_opt(writer, self.issuer.as_ref())?;
        write_opt(writer, self.signature.as_ref())?;
        self.name_id.write_xml(writer)?;
        write_text_elements(writer, SESSION_INDEX_NAME, &self.session_indexes)?;

        writer.write_event(Event::End(BytesEnd::new(LOGOUT_REQUEST_NAME)))
    }

    fn xml_size_hint(&self) -> usize {
        if self.signature.is_some() { 4096 } else { 512 }
    }
}

impl ToXmlDocument for LogoutRequest {}

/// Maximum number of `<saml2:AuthnStatement>` elements accepted per [`Assertion`].
pub const MAX_AUTHN_STATEMENTS: usize = 64;

/// SAML 2.0 `<saml2:Assertion>` element packaging statements asserted by an issuer.
///
/// [`ToXml`] requires `id` to be a valid XML NCName and `subject` to be `Some`, returning
/// [`XmlWriteError::UnsupportedContent`] otherwise.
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
    ///
    /// Kept optional to permit incomplete AST construction and tolerant parsing; [`ToXml`]
    /// requires a subject and returns [`XmlWriteError::UnsupportedContent`] when `None`.
    pub subject: Option<Subject>,
    /// Validity constraints governing use of this assertion (`<saml2:Conditions>`).
    pub conditions: Option<Conditions>,
    /// `<saml2:AuthnStatement>` elements describing authentication events (capped at
    /// [`MAX_AUTHN_STATEMENTS`] during deserialization).
    pub authn_statements: Vec<AuthnStatement>,
    /// `<saml2:AttributeStatement>` elements asserting attributes about the subject.
    pub attribute_statements: Vec<AttributeStatement>,
}

impl Default for Assertion {
    fn default() -> Self {
        Self {
            id: String::new(),
            issue_instant: Timestamp::UNIX_EPOCH,
            version: "2.0".to_owned(),
            issuer: Issuer::default(),
            signature: None,
            subject: None,
            conditions: None,
            authn_statements: Vec::new(),
            attribute_statements: Vec::new(),
        }
    }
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
            "AuthnStatement" => authn_statements [max = MAX_AUTHN_STATEMENTS],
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
    /// across every `<saml2:AttributeStatement>`, preserving empty string values (`Some("")`)
    /// while skipping explicit `xsi:nil="true"` (`None`) values.
    pub fn attribute_values<'a>(
        &'a self,
        name: &str,
    ) -> impl std::iter::FusedIterator<Item = &'a str> {
        self.attributes()
            .filter(move |attr| attr.name == name)
            .flat_map(|attr| attr.values.iter())
            .filter_map(|val| val.value.as_deref())
    }
}

impl ToXml for Assertion {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if !is_valid_ncname(&self.id) {
            return Err(XmlWriteError::UnsupportedContent(
                "Assertion ID must be a valid XML NCName",
            ));
        }
        let Some(subject) = &self.subject else {
            return Err(XmlWriteError::UnsupportedContent(
                "Assertion requires a Subject",
            ));
        };
        let mut root = BytesStart::new(ASSERTION_NAME);

        for &attr in ASSERTION_SCHEMA {
            root.push_attribute(attr);
        }

        push_xml_attr(&mut root, "ID", &self.id);
        push_xml_attr(&mut root, "Version", &self.version);
        push_timestamp_attr(&mut root, "IssueInstant", self.issue_instant)?;

        writer.write_event(Event::Start(root))?;
        self.issuer.write_xml(writer)?;
        write_opt(writer, self.signature.as_ref())?;
        subject.write_xml(writer)?;
        write_opt(writer, self.conditions.as_ref())?;
        write_all(writer, &self.authn_statements)?;
        write_all(writer, &self.attribute_statements)?;
        writer.write_event(Event::End(BytesEnd::new(ASSERTION_NAME)))
    }

    fn xml_size_hint(&self) -> usize {
        if self.signature.is_some() { 4096 } else { 1536 }
    }
}

impl ToXmlDocument for Assertion {}

/// SAML 2.0 `<saml2:AttributeStatement>` element.
///
/// `<EncryptedAttribute>` is unsupported and ignored during deserialization. [`ToXml`] requires
/// at least one entry in `attributes` and returns [`XmlWriteError::UnsupportedContent`] when
/// empty.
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
        if self.attributes.is_empty() {
            return Err(XmlWriteError::UnsupportedContent(
                "AttributeStatement requires at least one Attribute",
            ));
        }
        let mut root = BytesStart::new(ATTRIBUTE_STATEMENT_NAME);
        root.push_attribute(("xmlns:saml2", SAML_ASSERTION_NS));

        writer.write_event(Event::Start(root))?;
        write_all(writer, &self.attributes)?;
        writer.write_event(Event::End(BytesEnd::new(ATTRIBUTE_STATEMENT_NAME)))
    }
}

/// SAML 2.0 `<saml2:AuthnStatement>` element describing when and how a subject authenticated.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AuthnStatement {
    /// UTC timestamp at which the authentication took place (`AuthnInstant`).
    ///
    /// Kept optional for tolerant parsing; SAML 2.0 Core §2.7.2 requires `AuthnInstant` when
    /// serializing, so [`ToXml`] returns [`XmlWriteError::UnsupportedContent`] when `None`.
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
    ///
    /// Kept optional for tolerant parsing; SAML 2.0 Core §2.7.2 requires `<saml2:AuthnContext>`
    /// when serializing, so [`ToXml`] returns [`XmlWriteError::UnsupportedContent`] when `None`.
    #[serde(rename = "AuthnContext")]
    pub authn_context: Option<AuthnContext>,
}

const AUTHN_STATEMENT_NAME: &str = "saml2:AuthnStatement";

impl ToXml for AuthnStatement {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let Some(authn_instant) = self.authn_instant else {
            return Err(XmlWriteError::UnsupportedContent(
                "AuthnStatement requires AuthnInstant",
            ));
        };
        let Some(authn_context) = &self.authn_context else {
            return Err(XmlWriteError::UnsupportedContent(
                "AuthnStatement requires AuthnContext",
            ));
        };

        let mut root = BytesStart::new(AUTHN_STATEMENT_NAME);
        push_timestamp_attr(&mut root, "AuthnInstant", authn_instant)?;
        push_opt_attr(&mut root, "SessionIndex", self.session_index.as_deref());
        push_opt_timestamp_attr(
            &mut root,
            "SessionNotOnOrAfter",
            self.session_not_on_or_after,
        )?;

        writer.write_event(Event::Start(root))?;
        write_opt(writer, self.subject_locality.as_ref())?;
        authn_context.write_xml(writer)?;
        writer.write_event(Event::End(BytesEnd::new(AUTHN_STATEMENT_NAME)))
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
        writer.write_event(Event::Empty(root))
    }
}

/// SAML 2.0 `<saml2:AuthnContext>` element identifying how the subject was authenticated.
///
/// Inline `<saml2:AuthnContextDecl>` elements are skipped during deserialization while recording
/// their presence in [`Self::has_inline_decl`]. [`ToXml`] returns
/// [`XmlWriteError::UnsupportedContent`] when [`Self::has_inline_decl`] is `true` so inline
/// declarations are not silently dropped on serialization. [`ToXml`] also requires at least one
/// of `authn_context_class_ref` or `authn_context_decl_ref`, and requires any present reference to
/// be an absolute URI, returning [`XmlWriteError::UnsupportedContent`] otherwise.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AuthnContext {
    /// Referenced authentication context class URI (`<saml2:AuthnContextClassRef>`).
    pub authn_context_class_ref: Option<String>,
    /// Referenced authentication context declaration URI (`<saml2:AuthnContextDeclRef>`).
    pub authn_context_decl_ref: Option<String>,
    /// Whether an inline `<saml2:AuthnContextDecl>` element was present during deserialization.
    ///
    /// When `true`, [`ToXml`] returns [`XmlWriteError::UnsupportedContent`].
    pub has_inline_decl: bool,
    /// Zero or more `<saml2:AuthenticatingAuthority>` entity IDs identifying upstream authorities.
    pub authenticating_authorities: Vec<String>,
}

impl<'de> Deserialize<'de> for AuthnContext {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        const FIELDS: &[&str] = &[
            "AuthnContextClassRef",
            "AuthnContextDecl",
            "AuthnContextDeclRef",
            "AuthenticatingAuthority",
        ];

        define_field_enum! {
            enum Field("an AuthnContext child element") {
                "AuthnContextClassRef" => AuthnContextClassRef,
                "AuthnContextDecl" => AuthnContextDecl,
                "AuthnContextDeclRef" => AuthnContextDeclRef,
                "AuthenticatingAuthority" => AuthenticatingAuthority,
            }
        }

        struct AuthnContextVisitor;

        impl<'de> de::Visitor<'de> for AuthnContextVisitor {
            type Value = AuthnContext;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a SAML2 AuthnContext element")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: de::MapAccess<'de>,
            {
                let mut authn_context_class_ref: Option<String> = None;
                let mut authn_context_decl_ref: Option<String> = None;
                let mut saw_inline_decl = false;
                let mut authenticating_authorities = Vec::new();

                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::AuthnContextClassRef => {
                            set_unique_field(
                                &mut authn_context_class_ref,
                                &mut map,
                                "AuthnContextClassRef",
                            )?;
                        }
                        Field::AuthnContextDecl => {
                            if saw_inline_decl {
                                return Err(de::Error::duplicate_field("AuthnContextDecl"));
                            }
                            let _ = map.next_value::<IgnoredElement>()?;
                            saw_inline_decl = true;
                        }
                        Field::AuthnContextDeclRef => {
                            set_unique_field(
                                &mut authn_context_decl_ref,
                                &mut map,
                                "AuthnContextDeclRef",
                            )?;
                        }
                        Field::AuthenticatingAuthority => {
                            authenticating_authorities.push(map.next_value()?);
                        }
                        Field::Ignore => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }

                if saw_inline_decl && authn_context_decl_ref.is_some() {
                    return Err(de::Error::custom(
                        "AuthnContext cannot contain both AuthnContextDecl and AuthnContextDeclRef",
                    ));
                }

                if authn_context_class_ref.is_none()
                    && authn_context_decl_ref.is_none()
                    && !saw_inline_decl
                {
                    return Err(de::Error::custom(
                        "AuthnContext must contain at least one of AuthnContextClassRef, AuthnContextDecl, or AuthnContextDeclRef",
                    ));
                }

                Ok(AuthnContext {
                    authn_context_class_ref,
                    authn_context_decl_ref,
                    has_inline_decl: saw_inline_decl,
                    authenticating_authorities,
                })
            }
        }

        deserializer.deserialize_struct("AuthnContext", FIELDS, AuthnContextVisitor)
    }
}

const AUTHN_CONTEXT_NAME: &str = "saml2:AuthnContext";
const AUTHN_CONTEXT_CLASS_REF_NAME: &str = "saml2:AuthnContextClassRef";
const AUTHN_CONTEXT_DECL_REF_NAME: &str = "saml2:AuthnContextDeclRef";
const AUTHENTICATING_AUTHORITY_NAME: &str = "saml2:AuthenticatingAuthority";

impl ToXml for AuthnContext {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if self.has_inline_decl {
            return Err(XmlWriteError::UnsupportedContent(
                "AuthnContext with inline AuthnContextDecl cannot be serialized without loss",
            ));
        }
        if self.authn_context_class_ref.is_none() && self.authn_context_decl_ref.is_none() {
            return Err(XmlWriteError::UnsupportedContent(
                "AuthnContext requires AuthnContextClassRef or AuthnContextDeclRef",
            ));
        }

        if self
            .authn_context_class_ref
            .iter()
            .chain(&self.authn_context_decl_ref)
            .any(|uri| !is_valid_absolute_uri(trim_xml_ws(uri)))
        {
            return Err(XmlWriteError::UnsupportedContent(
                "AuthnContext references must be absolute URIs",
            ));
        }

        writer.write_event(Event::Start(BytesStart::new(AUTHN_CONTEXT_NAME)))?;
        if let Some(class_ref) = &self.authn_context_class_ref {
            write_text_element(writer, AUTHN_CONTEXT_CLASS_REF_NAME, class_ref)?;
        }
        if let Some(decl_ref) = &self.authn_context_decl_ref {
            write_text_element(writer, AUTHN_CONTEXT_DECL_REF_NAME, decl_ref)?;
        }
        write_text_elements(
            writer,
            AUTHENTICATING_AUTHORITY_NAME,
            &self.authenticating_authorities,
        )?;
        writer.write_event(Event::End(BytesEnd::new(AUTHN_CONTEXT_NAME)))
    }
}

/// SAML 2.0 `<saml2p:Status>` element reporting the outcome of processing a protocol request.
///
/// [`ToXml`] requires the top-level `status_code.value` to be one of the four SAML 2.0 top-level
/// status URIs (`Success`, `Requester`, `Responder`, or `VersionMismatch`) and all status code
/// values to be absolute URIs, returning [`XmlWriteError::UnsupportedContent`] otherwise.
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

impl Default for Status {
    fn default() -> Self {
        Self {
            status_code: StatusCode {
                value: SAML_STATUS_SUCCESS.to_owned(),
                nested: None,
            },
            status_message: None,
            status_detail: None,
        }
    }
}

const STATUS_NAME: &str = "saml2p:Status";
const TOP_LEVEL_STATUS_CODES: &[&str] = &[
    SAML_STATUS_SUCCESS,
    "urn:oasis:names:tc:SAML:2.0:status:Requester",
    "urn:oasis:names:tc:SAML:2.0:status:Responder",
    "urn:oasis:names:tc:SAML:2.0:status:VersionMismatch",
];

impl ToXml for Status {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if !TOP_LEVEL_STATUS_CODES.contains(&trim_xml_ws(&self.status_code.value)) {
            return Err(XmlWriteError::UnsupportedContent(
                "Top-level StatusCode must be Success, Requester, Responder, or VersionMismatch",
            ));
        }
        self.status_code.validate_uris()?;
        writer.write_event(Event::Start(BytesStart::new(STATUS_NAME)))?;
        self.status_code.write_validated(writer)?;
        write_opt(writer, self.status_message.as_ref())?;
        write_opt(writer, self.status_detail.as_ref())?;
        writer.write_event(Event::End(BytesEnd::new(STATUS_NAME)))
    }
}

const MAX_STATUS_CODE_DEPTH: usize = 32;

thread_local! {
    static STATUS_CODE_DEPTH: Cell<usize> = const { Cell::new(0) };
}

/// SAML 2.0 `<saml2p:StatusCode>` element encoding a status URI and optional nested sub-code.
///
/// Deserialization accepts at most 32 nested `<saml2p:StatusCode>` levels and fails with
/// [`ParseError::MaxDepthExceeded`] beyond that limit. [`ToXml`] requires `value` (and every
/// nested `value`) to be an absolute URI, returning [`XmlWriteError::UnsupportedContent`]
/// otherwise.
///
/// # Note
///
/// This type implements an iterative [`Drop`] to prevent stack overflow on deeply nested chains.
/// Because of the custom `Drop` implementation, Rust disables `..Default::default()` struct update
/// syntax and partial moves; construct and assign fields on a `mut` binding instead
/// (for example, `let mut s = StatusCode::default();`).
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct StatusCode {
    /// Status code URI, such as `urn:oasis:names:tc:SAML:2.0:status:Success` (`Value`, required by SAML 2.0 Core §3.2.2.2).
    pub value: String,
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
            value: String,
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
        self.validate_uris()?;
        self.write_validated(writer)
    }
}

impl StatusCode {
    fn validate_uris(&self) -> Result<(), XmlWriteError> {
        let mut current = Some(self);
        while let Some(sc) = current {
            if !is_valid_absolute_uri(trim_xml_ws(&sc.value)) {
                return Err(XmlWriteError::UnsupportedContent(
                    "StatusCode Value must be an absolute URI",
                ));
            }
            current = sc.nested.as_deref();
        }
        Ok(())
    }

    fn write_validated<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut cur = Some(self);
        let mut depth = 0usize;
        while let Some(sc) = cur {
            let mut elem = BytesStart::new(STATUS_CODE_NAME);
            push_xml_attr(&mut elem, "Value", &sc.value);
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
            writer,
            STATUS_MESSAGE_NAME,
            self.value.as_deref().unwrap_or(""),
        )
    }
}

const STATUS_DETAIL_NAME: &str = "saml2p:StatusDetail";

/// SAML 2.0 `<saml2p:StatusDetail>` element carrying optional extension elements.
///
/// Per SAML 2.0 Core §3.2.2.4, `<saml2p:StatusDetail>` is an element-only extension
/// container. Arbitrary child elements are skipped iteratively during deserialization
/// while recording their presence in [`Self::has_elements`]. [`ToXml`] emits an empty
/// `<saml2p:StatusDetail/>` when [`Self::has_elements`] is `false` and returns
/// [`XmlWriteError::UnsupportedContent`] when `true`.
#[derive(Clone, Copy, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct StatusDetail {
    /// Whether one or more extension child elements appeared inside `<saml2p:StatusDetail>`.
    pub has_elements: bool,
}

impl<'de> Deserialize<'de> for StatusDetail {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        define_field_enum! {
            enum Field("a StatusDetail attribute or child element") {
                variants { Element, Ignore }
                match {
                    "$text" | "$value" => Field::Ignore,
                    other if other.starts_with('@') => Field::Ignore,
                    _ => Field::Element,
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
                let mut has_elements = false;
                while let Some(field) = map.next_key::<Field>()? {
                    match field {
                        Field::Element => {
                            has_elements = true;
                            let _ = map.next_value::<IgnoredElement>()?;
                        }
                        Field::Ignore => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(StatusDetail { has_elements })
            }
        }

        deserializer.deserialize_struct("StatusDetail", &[], StatusDetailVisitor)
    }
}

impl ToXml for StatusDetail {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if self.has_elements {
            return Err(XmlWriteError::UnsupportedContent(
                "StatusDetail extension elements cannot be re-serialized",
            ));
        }
        writer.write_event(Event::Empty(BytesStart::new(STATUS_DETAIL_NAME)))
    }
}

/// SAML 2.0 `<saml2p:LogoutResponse>` protocol message reporting the result of a logout request.
///
/// [`ToXml`] requires `id` (and `in_response_to`, when `Some`) to be valid XML NCNames, returning
/// [`XmlWriteError::UnsupportedContent`] otherwise.
#[derive(Clone, Debug, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct LogoutResponse {
    /// Unique XML identifier for this response (`ID`).
    pub id: String,
    /// Identifier of the `<saml2p:LogoutRequest>` to which this response corresponds (`InResponseTo`).
    pub in_response_to: Option<String>,
    /// SAML protocol version string, typically `"2.0"` (`Version`).
    pub version: String,
    /// UTC timestamp when the response was issued (`IssueInstant`).
    pub issue_instant: Timestamp,
    /// URI indicating the intended recipient address of this response (`Destination`).
    pub destination: Option<String>,
    /// URI indicating whether or how user consent was obtained (`Consent`).
    pub consent: Option<String>,
    /// Entity that generated this response (`<saml2:Issuer>`).
    pub issuer: Option<Issuer>,
    /// Optional enveloped XML signature authenticating the response (`<ds:Signature>`).
    pub signature: Option<Signature>,
    /// Processing status reported for the corresponding logout request (`<saml2p:Status>`, required by SAML 2.0 Core §3.2.2).
    pub status: Status,
}

impl Default for LogoutResponse {
    fn default() -> Self {
        Self {
            id: String::new(),
            in_response_to: None,
            version: "2.0".to_owned(),
            issue_instant: Timestamp::UNIX_EPOCH,
            destination: None,
            consent: None,
            issuer: None,
            signature: None,
            status: Status::default(),
        }
    }
}

impl_xml_struct_deserialize! {
    for LogoutResponse (
        "a LogoutResponse attribute or child element",
        "a SAML2 LogoutResponse element"
    ) {
        req {
            "@ID" => id,
            "@Version" => version,
            "@IssueInstant" => issue_instant [timestamp],
            "Status" => status,
        }
        opt {
            "@InResponseTo" => in_response_to,
            "@Destination" => destination,
            "@Consent" => consent,
            "Issuer" => issuer,
            "Signature" => signature,
        }
    }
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
        if !is_valid_ncname(&self.id) {
            return Err(XmlWriteError::UnsupportedContent(
                "LogoutResponse ID must be a valid XML NCName",
            ));
        }
        if self
            .in_response_to
            .as_deref()
            .is_some_and(|irt| !is_valid_ncname(irt))
        {
            return Err(XmlWriteError::UnsupportedContent(
                "LogoutResponse InResponseTo must be a valid XML NCName",
            ));
        }
        let mut root = BytesStart::new(LOGOUT_RESPONSE_NAME);
        root.push_attribute(PROTOCOL_SCHEMA);
        push_xml_attr(&mut root, "ID", &self.id);
        push_opt_attr(&mut root, "InResponseTo", self.in_response_to.as_deref());
        push_xml_attr(&mut root, "Version", &self.version);
        push_timestamp_attr(&mut root, "IssueInstant", self.issue_instant)?;
        push_opt_attr(&mut root, "Destination", self.destination.as_deref());
        push_opt_attr(&mut root, "Consent", self.consent.as_deref());

        writer.write_event(Event::Start(root))?;
        write_opt(writer, self.issuer.as_ref())?;
        write_opt(writer, self.signature.as_ref())?;
        self.status.write_xml(writer)?;
        writer.write_event(Event::End(BytesEnd::new(LOGOUT_RESPONSE_NAME)))
    }

    fn xml_size_hint(&self) -> usize {
        if self.signature.is_some() { 4096 } else { 512 }
    }
}

impl ToXmlDocument for LogoutResponse {}

#[cfg(test)]
mod test {
    use samael_core::ns::XMLENC_ELEMENT_TYPE;
    use samael_core::traits::{assert_strict_namespaces, deserialize_xml};

    use super::*;

    #[test]
    fn test_deserialize_serialize_logout_request() {
        let request_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test_vectors/logout_request.xml",
        ));
        let mut expected_request: LogoutRequest = request_xml
            .parse()
            .expect("failed to parse logout_request.xml");
        assert_eq!(expected_request.id, "123");
        assert_eq!(expected_request.version, "2.0");
        assert_eq!(expected_request.session_indexes, vec!["session-index-1"]);
        assert_eq!(
            expected_request.name_id.format.as_deref(),
            Some("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")
        );
        assert_eq!(expected_request.name_id.value, "test@example.com");

        let mut bad_buf = Vec::new();
        assert!(matches!(
            expected_request.write_xml(&mut XmlWriter::new(&mut bad_buf)),
            Err(XmlWriteError::UnsupportedContent(
                "LogoutRequest ID must be a valid XML NCName"
            ))
        ));
        assert!(bad_buf.is_empty());

        for bad_id in ["", "123", "a:b", "a b", "-bad"] {
            let mut invalid = expected_request.clone();
            invalid.id = bad_id.to_owned();
            let mut buf = Vec::new();
            assert!(
                matches!(
                    invalid.write_xml(&mut XmlWriter::new(&mut buf)),
                    Err(XmlWriteError::UnsupportedContent(
                        "LogoutRequest ID must be a valid XML NCName"
                    ))
                ),
                "expected NCName rejection for LogoutRequest ID {bad_id:?}"
            );
            assert!(buf.is_empty());
        }

        expected_request.id = "_123".to_owned();
        let serialized_request = expected_request
            .to_xml()
            .expect("failed to convert request to xml");
        assert!(!serialized_request.starts_with("<?xml"));
        let doc = expected_request
            .to_xml_document()
            .expect("failed to serialize LogoutRequest document");
        assert!(doc.starts_with(r#"<?xml version="1.0" encoding="UTF-8"?>"#));
        assert_eq!(LogoutRequest::from_xml(&doc).unwrap(), expected_request);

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

        let multi_xml = r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="lr-2" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2:NameID>alice@example.com</saml2:NameID><saml2p:SessionIndex>sess-1</saml2p:SessionIndex><saml2p:SessionIndex>sess-2</saml2p:SessionIndex></saml2p:LogoutRequest>"#;
        let multi: LogoutRequest = multi_xml
            .parse()
            .expect("failed to parse multi-SessionIndex LogoutRequest");
        assert_eq!(multi.session_indexes, vec!["sess-1", "sess-2"]);
        let multi_serialized = multi.to_xml().unwrap();
        assert_strict_namespaces(&multi_serialized);
        assert_eq!(multi_serialized.parse::<LogoutRequest>().unwrap(), multi);

        let minimal: LogoutRequest = r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="lr-min" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2:NameID>user</saml2:NameID></saml2p:LogoutRequest>"#
            .parse()
            .unwrap();
        assert!(minimal.session_indexes.is_empty());
        assert_eq!(minimal.name_id.value, "user");

        assert!(matches!(
            LogoutRequest::default().to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "LogoutRequest ID must be a valid XML NCName"
            ))
        ));
        let default_req = LogoutRequest {
            id: "_lr".to_owned(),
            ..Default::default()
        };
        assert_eq!(default_req.name_id, NameId::default());
        let default_xml = default_req
            .to_xml()
            .expect("LogoutRequest with default NameId should serialize");
        assert_strict_namespaces(&default_xml);
        assert_eq!(LogoutRequest::from_xml(&default_xml).unwrap(), default_req);

        for (bad, expected) in [
            (
                r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"/>"#,
                "missing field `@ID`",
            ),
            (
                r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="lr-1" IssueInstant="2025-01-01T00:00:00Z"/>"#,
                "missing field `@Version`",
            ),
            (
                r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="lr-1" Version="2.0"/>"#,
                "missing field `@IssueInstant`",
            ),
            (
                r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="lr-1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"/>"#,
                "missing field `NameID`",
            ),
            (
                r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:ext="urn:evil" ID="lr-1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><ext:NameID>alice</ext:NameID></saml2p:LogoutRequest>"#,
                "missing field `NameID`",
            ),
            (
                r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="lr-1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2:BaseID/></saml2p:LogoutRequest>"#,
                "BaseID principal identifier is not supported",
            ),
            (
                r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" ID="lr-1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2:EncryptedID><xenc:EncryptedData><xenc:CipherData><xenc:CipherValue>AA==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml2:EncryptedID></saml2p:LogoutRequest>"#,
                "EncryptedID principal identifier is not supported",
            ),
            (
                r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="lr-1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2:NameID>a</saml2:NameID><saml2:NameID>b</saml2:NameID></saml2p:LogoutRequest>"#,
                "duplicate field `NameID`",
            ),
            (
                r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="lr-1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2:NameID>a</saml2:NameID><saml2:EncryptedID/></saml2p:LogoutRequest>"#,
                "only one principal identifier",
            ),
            (
                r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="lr-1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2:EncryptedID/><saml2:NameID>a</saml2:NameID></saml2p:LogoutRequest>"#,
                "only one principal identifier",
            ),
            (
                r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="lr-1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2:BaseID/><saml2:NameID>a</saml2:NameID></saml2p:LogoutRequest>"#,
                "only one principal identifier",
            ),
            (
                r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="lr-1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2:BaseID/><saml2:EncryptedID/></saml2p:LogoutRequest>"#,
                "only one principal identifier",
            ),
            (
                r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="lr-1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2:BaseID/><saml2:BaseID/></saml2p:LogoutRequest>"#,
                "only one principal identifier",
            ),
            (
                r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="lr-1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2:EncryptedID/><saml2:EncryptedID/></saml2p:LogoutRequest>"#,
                "only one principal identifier",
            ),
        ] {
            let res = LogoutRequest::from_xml(bad);
            assert!(
                matches!(&res, Err(ParseError::Xml(msg)) if msg.contains(expected)),
                "expected ParseError::Xml containing {expected:?} for {bad}, got {res:?}"
            );
        }

        let with_attrs_xml = r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="lr-3" Version="2.0" IssueInstant="2025-01-01T00:00:00Z" Destination="https://idp.example.com/slo" Consent="urn:oasis:names:tc:SAML:2.0:consent:user" Reason="urn:oasis:names:tc:SAML:2.0:logout:user" NotOnOrAfter="2025-01-01T00:05:00Z"><saml2:NameID>alice@example.com</saml2:NameID></saml2p:LogoutRequest>"#;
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

        let interleaved: LogoutRequest = r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="lr-4" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2p:SessionIndex>s1</saml2p:SessionIndex><saml2:NameID>bob</saml2:NameID><saml2p:SessionIndex>s2</saml2p:SessionIndex></saml2p:LogoutRequest>"#
            .parse()
            .unwrap();
        assert_eq!(interleaved.session_indexes, vec!["s1", "s2"]);
        assert_eq!(interleaved.name_id.value, "bob");

        let stmt: AttributeStatement = deserialize_xml(
            r#"<saml2:AttributeStatement xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"><saml2:Attribute Name="a"/><saml2:EncryptedAttribute/><saml2:Attribute Name="b"/></saml2:AttributeStatement>"#,
        )
        .unwrap();
        assert_eq!(stmt.attributes.len(), 2);
        assert_eq!(stmt.attributes[0].name, "a");
        assert_eq!(stmt.attributes[1].name, "b");
    }

    #[test]
    fn test_deserialize_serialize_logout_response() {
        let response_xml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test_vectors/logout_response.xml",
        ));
        let mut expected_response: LogoutResponse = response_xml
            .parse()
            .expect("failed to parse logout_response.xml");
        assert_eq!(expected_response.id, "123");
        assert_eq!(expected_response.version, "2.0");
        assert_eq!(
            expected_response.in_response_to.as_deref(),
            Some("id-2282157865")
        );
        assert_eq!(
            expected_response.status.status_code.value,
            "urn:oasis:names:tc:SAML:2.0:status:Success"
        );

        for bad_id in ["", "123", "a:b", "a b", "-bad"] {
            let mut invalid = expected_response.clone();
            invalid.id = bad_id.to_owned();
            let mut buf = Vec::new();
            assert!(
                matches!(
                    invalid.write_xml(&mut XmlWriter::new(&mut buf)),
                    Err(XmlWriteError::UnsupportedContent(
                        "LogoutResponse ID must be a valid XML NCName"
                    ))
                ),
                "expected NCName rejection for LogoutResponse ID {bad_id:?}"
            );
            assert!(buf.is_empty());
        }
        assert!(matches!(
            LogoutResponse::default().to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "LogoutResponse ID must be a valid XML NCName"
            ))
        ));
        let default_lresp = LogoutResponse {
            id: "_lresp".to_owned(),
            ..Default::default()
        };
        assert_eq!(default_lresp.status, Status::default());
        assert_eq!(default_lresp.status.status_code.value, SAML_STATUS_SUCCESS);
        let default_lresp_xml = default_lresp
            .to_xml()
            .expect("LogoutResponse with default Status should serialize");
        assert_strict_namespaces(&default_lresp_xml);
        assert_eq!(
            LogoutResponse::from_xml(&default_lresp_xml).unwrap(),
            default_lresp
        );

        expected_response.id = "_123".to_owned();
        let serialized_response = expected_response
            .to_xml()
            .expect("failed to convert Response to xml");
        assert!(!serialized_response.starts_with("<?xml"));
        assert_strict_namespaces(&serialized_response);
        let doc = expected_response
            .to_xml_document()
            .expect("failed to serialize LogoutResponse document");
        assert!(doc.starts_with(r#"<?xml version="1.0" encoding="UTF-8"?>"#));
        assert_eq!(LogoutResponse::from_xml(&doc).unwrap(), expected_response);

        let actual_response: LogoutResponse = serialized_response
            .parse()
            .expect("failed to re-parse Response");

        assert_eq!(expected_response, actual_response);

        for (bad, expected) in [
            (
                r#"<saml2p:LogoutResponse xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2p:Status><saml2p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></saml2p:Status></saml2p:LogoutResponse>"#,
                "missing field `@ID`",
            ),
            (
                r#"<saml2p:LogoutResponse xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="1" IssueInstant="2025-01-01T00:00:00Z"><saml2p:Status><saml2p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></saml2p:Status></saml2p:LogoutResponse>"#,
                "missing field `@Version`",
            ),
            (
                r#"<saml2p:LogoutResponse xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="1" Version="2.0"><saml2p:Status><saml2p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></saml2p:Status></saml2p:LogoutResponse>"#,
                "missing field `@IssueInstant`",
            ),
            (
                r#"<saml2p:LogoutResponse xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"/>"#,
                "missing field `Status`",
            ),
        ] {
            let res = LogoutResponse::from_xml(bad);
            assert!(
                matches!(&res, Err(ParseError::Xml(msg)) if msg.contains(expected)),
                "expected ParseError::Xml containing {expected:?} for {bad}, got {res:?}"
            );
        }
    }

    #[test]
    fn test_authn_statement_serializes_subject_locality_before_context() {
        let with_saml2 =
            |frag: &str| frag.replacen(' ', &format!(r#" xmlns:saml2="{SAML_ASSERTION_NS}" "#), 1);
        let stmt = AuthnStatement {
            authn_instant: Some("2025-01-01T00:00:00.5Z".parse().unwrap()),
            session_index: Some("sess-1".to_owned()),
            session_not_on_or_after: None,
            subject_locality: Some(SubjectLocality {
                address: Some("192.0.2.1".to_owned()),
                dns_name: Some("client.example.com".to_owned()),
            }),
            authn_context: Some(AuthnContext {
                authn_context_class_ref: Some(
                    "urn:oasis:names:tc:SAML:2.0:ac:classes:Password".to_owned(),
                ),
                authn_context_decl_ref: Some("https://idp.example.com/ac/decl".to_owned()),
                has_inline_decl: false,
                authenticating_authorities: vec![
                    "https://upstream1.example.com".to_owned(),
                    "https://upstream2.example.com".to_owned(),
                ],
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

        let class_pos = xml
            .find("saml2:AuthnContextClassRef")
            .expect("missing AuthnContextClassRef");
        let decl_pos = xml
            .find("saml2:AuthnContextDeclRef")
            .expect("missing AuthnContextDeclRef");
        let auth_pos = xml
            .find("saml2:AuthenticatingAuthority")
            .expect("missing AuthenticatingAuthority");
        assert!(class_pos < decl_pos && decl_pos < auth_pos);

        let reparsed: AuthnStatement =
            deserialize_xml(&with_saml2(&xml)).expect("failed to re-parse AuthnStatement");
        assert_eq!(reparsed, stmt);

        // Missing AuthnInstant or AuthnContext fails serialization per SAML 2.0 Core §2.7.2.
        let no_instant = AuthnStatement {
            authn_instant: None,
            ..stmt.clone()
        };
        assert!(matches!(
            no_instant.to_xml(),
            Err(XmlWriteError::UnsupportedContent(_))
        ));

        let no_context = AuthnStatement {
            authn_context: None,
            ..stmt
        };
        assert!(matches!(
            no_context.to_xml(),
            Err(XmlWriteError::UnsupportedContent(_))
        ));
    }

    #[test]
    fn test_status_nested_code_detail_and_escaping() {
        let status = Status {
            status_code: StatusCode {
                value: "urn:oasis:names:tc:SAML:2.0:status:Responder".to_owned(),
                nested: Some(Box::new(StatusCode {
                    value: "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed".to_owned(),
                    nested: None,
                })),
            },
            status_message: Some(StatusMessage {
                value: Some(r#"failed <because> & "'x"#.to_owned()),
            }),
            status_detail: Some(StatusDetail {
                has_elements: false,
            }),
        };

        let xml = status.to_xml().expect("failed to serialize Status");
        assert!(xml.contains("&lt;because&gt;"));
        assert!(xml.contains("<saml2p:StatusDetail/>"));
        let with_saml2p = xml.replacen(
            "<saml2p:Status>",
            &format!(r#"<saml2p:Status xmlns:saml2p="{SAML_PROTOCOL_NS}">"#),
            1,
        );
        let reparsed: Status = deserialize_xml(&with_saml2p).expect("failed to re-parse Status");
        assert_eq!(reparsed, status);

        for empty_detail_xml in [
            r#"<saml2p:StatusDetail xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"/>"#,
            r#"<saml2p:StatusDetail xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol">   <!-- c -->   </saml2p:StatusDetail>"#,
            r#"<saml2p:StatusDetail xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol">ignored text</saml2p:StatusDetail>"#,
            r#"<saml2p:StatusDetail xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" attr="1"/>"#,
        ] {
            let parsed_detail: StatusDetail = deserialize_xml(empty_detail_xml)
                .unwrap_or_else(|err| panic!("failed to parse `{empty_detail_xml}`: {err}"));
            assert_eq!(
                parsed_detail,
                StatusDetail {
                    has_elements: false
                }
            );
            assert_eq!(parsed_detail.to_xml().unwrap(), "<saml2p:StatusDetail/>");
        }

        for populated_detail_xml in [
            r#"<saml2p:StatusDetail xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"><Cause><Code>42</Code></Cause></saml2p:StatusDetail>"#,
            r#"<saml2p:StatusDetail xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol">before<Cause/>after</saml2p:StatusDetail>"#,
            r#"<saml2p:StatusDetail xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"><Cause><Code>1</Code></Cause>trailing</saml2p:StatusDetail>"#,
        ] {
            let parsed_detail: StatusDetail = deserialize_xml(populated_detail_xml)
                .unwrap_or_else(|err| panic!("failed to parse `{populated_detail_xml}`: {err}"));
            assert_eq!(parsed_detail, StatusDetail { has_elements: true });
            assert!(matches!(
                parsed_detail.to_xml(),
                Err(XmlWriteError::UnsupportedContent(
                    "StatusDetail extension elements cannot be re-serialized"
                ))
            ));
        }

        let missing_value = deserialize_xml::<StatusCode>(
            r#"<saml2p:StatusCode xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"/>"#,
        );
        assert!(matches!(
            &missing_value,
            Err(ParseError::Xml(msg)) if msg.contains("missing field `@Value`")
        ));
    }

    #[test]
    fn test_authn_context_serialization_and_validation() {
        let mut empty_buf = Vec::new();
        assert!(matches!(
            AuthnContext::default().write_xml(&mut XmlWriter::new(&mut empty_buf)),
            Err(XmlWriteError::UnsupportedContent(
                "AuthnContext requires AuthnContextClassRef or AuthnContextDeclRef"
            ))
        ));
        assert!(empty_buf.is_empty());
        assert!(matches!(
            AuthnContext {
                authn_context_class_ref: None,
                authn_context_decl_ref: None,
                has_inline_decl: false,
                authenticating_authorities: vec!["https://idp.example.com".to_owned()],
            }
            .to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "AuthnContext requires AuthnContextClassRef or AuthnContextDeclRef"
            ))
        ));

        let decl_only = AuthnContext {
            authn_context_class_ref: None,
            authn_context_decl_ref: Some("https://idp.example.com/ac/decl".to_owned()),
            has_inline_decl: false,
            authenticating_authorities: vec!["https://auth.example.com".to_owned()],
        };
        let xml = decl_only.to_xml().unwrap();
        let with_saml2 = xml.replacen(
            "<saml2:AuthnContext>",
            &format!(r#"<saml2:AuthnContext xmlns:saml2="{SAML_ASSERTION_NS}">"#),
            1,
        );
        assert_strict_namespaces(&with_saml2);
        assert_eq!(
            deserialize_xml::<AuthnContext>(&with_saml2).unwrap(),
            decl_only
        );

        let class_only: AuthnContext = deserialize_xml(&format!(
            r#"<saml2:AuthnContext xmlns:saml2="{SAML_ASSERTION_NS}"><saml2:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml2:AuthnContextClassRef></saml2:AuthnContext>"#
        ))
        .expect("AuthnContextClassRef-only should parse");
        assert_eq!(
            class_only.authn_context_class_ref.as_deref(),
            Some("urn:oasis:names:tc:SAML:2.0:ac:classes:Password")
        );
        assert_eq!(class_only.authn_context_decl_ref, None);
        assert!(!class_only.has_inline_decl);
        assert!(class_only.authenticating_authorities.is_empty());

        let inline_decl_only: AuthnContext = deserialize_xml(&format!(
            r#"<saml2:AuthnContext xmlns:saml2="{SAML_ASSERTION_NS}"><saml2:AuthnContextDecl><Custom><Nested>1</Nested></Custom></saml2:AuthnContextDecl><saml2:AuthenticatingAuthority>https://upstream.example.com</saml2:AuthenticatingAuthority></saml2:AuthnContext>"#
        ))
        .expect("AuthnContextDecl-only should parse");
        assert_eq!(inline_decl_only.authn_context_class_ref, None);
        assert_eq!(inline_decl_only.authn_context_decl_ref, None);
        assert!(inline_decl_only.has_inline_decl);
        assert_eq!(
            inline_decl_only.authenticating_authorities,
            vec!["https://upstream.example.com"]
        );
        assert!(matches!(
            inline_decl_only.to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "AuthnContext with inline AuthnContextDecl cannot be serialized without loss"
            ))
        ));

        let class_and_inline_decl: AuthnContext = deserialize_xml(&format!(
            r#"<saml2:AuthnContext xmlns:saml2="{SAML_ASSERTION_NS}"><saml2:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml2:AuthnContextClassRef><saml2:AuthnContextDecl><Detail/></saml2:AuthnContextDecl></saml2:AuthnContext>"#
        ))
        .expect("AuthnContextClassRef + AuthnContextDecl should parse");
        assert_eq!(
            class_and_inline_decl.authn_context_class_ref.as_deref(),
            Some("urn:oasis:names:tc:SAML:2.0:ac:classes:Password")
        );
        assert!(class_and_inline_decl.has_inline_decl);
        let mut inline_buf = Vec::new();
        assert!(matches!(
            class_and_inline_decl.write_xml(&mut XmlWriter::new(&mut inline_buf)),
            Err(XmlWriteError::UnsupportedContent(
                "AuthnContext with inline AuthnContextDecl cannot be serialized without loss"
            ))
        ));
        assert!(inline_buf.is_empty());
        assert!(matches!(
            class_and_inline_decl.to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "AuthnContext with inline AuthnContextDecl cannot be serialized without loss"
            ))
        ));

        for bad in [
            format!(r#"<saml2:AuthnContext xmlns:saml2="{SAML_ASSERTION_NS}"/>"#),
            format!(
                r#"<saml2:AuthnContext xmlns:saml2="{SAML_ASSERTION_NS}"><saml2:AuthenticatingAuthority>https://idp.example.com</saml2:AuthenticatingAuthority></saml2:AuthnContext>"#
            ),
            format!(
                r#"<saml2:AuthnContext xmlns:saml2="{SAML_ASSERTION_NS}" xmlns:ext="urn:evil"><ext:AuthnContextDecl/></saml2:AuthnContext>"#
            ),
            format!(
                r#"<saml2:AuthnContext xmlns:saml2="{SAML_ASSERTION_NS}"><saml2:AuthnContextDecl/><saml2:AuthnContextDeclRef>https://idp.example.com/ac/decl</saml2:AuthnContextDeclRef></saml2:AuthnContext>"#
            ),
            format!(
                r#"<saml2:AuthnContext xmlns:saml2="{SAML_ASSERTION_NS}"><saml2:AuthnContextDecl/><saml2:AuthnContextDecl/></saml2:AuthnContext>"#
            ),
        ] {
            let res = deserialize_xml::<AuthnContext>(&bad);
            assert!(
                matches!(res, Err(ParseError::Xml(_))),
                "expected ParseError::Xml for invalid AuthnContext `{bad}`, got {res:?}"
            );
        }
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
            value: "urn:example:leaf".to_owned(),
            nested: None,
        };
        for _ in 1..2_000 {
            deep_write = StatusCode {
                value: "urn:example:node".to_owned(),
                nested: Some(Box::new(deep_write)),
            };
        }
        let deep_xml = deep_write
            .to_xml()
            .expect("depth-2000 StatusCode should serialize");
        assert_eq!(
            deep_xml
                .matches(r#"<saml2p:StatusCode Value="urn:example:node">"#)
                .count(),
            1_999
        );
        assert_eq!(
            deep_xml
                .matches(r#"<saml2p:StatusCode Value="urn:example:leaf"/>"#)
                .count(),
            1
        );
        assert_eq!(deep_xml.matches("</saml2p:StatusCode>").count(), 1_999);

        let mut leaf = &mut deep_write;
        while let Some(nested) = leaf.nested.as_deref_mut() {
            leaf = nested;
        }
        leaf.value.clear();
        assert_rejected_before_write(&deep_write);
        drop(deep_write);

        // Confirm iterative Drop handles chains far deeper than stack limits.
        let mut deep = StatusCode::default();
        for _ in 0..20_000 {
            deep = StatusCode {
                value: String::new(),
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
                    audiences: vec!["https://sp.example.com".to_owned()],
                }],
                ..Default::default()
            }),
            authn_statements: vec![AuthnStatement {
                authn_instant: Some(Timestamp::UNIX_EPOCH),
                session_index: None,
                session_not_on_or_after: None,
                subject_locality: None,
                authn_context: Some(AuthnContext {
                    authn_context_class_ref: Some(
                        "urn:oasis:names:tc:SAML:2.0:ac:classes:Password".to_owned(),
                    ),
                    authn_context_decl_ref: None,
                    has_inline_decl: false,
                    authenticating_authorities: Vec::new(),
                }),
            }],
            attribute_statements: vec![
                AttributeStatement {
                    attributes: vec![
                        Attribute {
                            friendly_name: None,
                            name: "mail".to_owned(),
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
                            name: "other".to_owned(),
                            name_format: None,
                            values: vec![AttributeValue {
                                attribute_type: None,
                                value: Some("other-value".to_owned()),
                            }],
                        },
                    ],
                },
                AttributeStatement {
                    attributes: vec![Attribute {
                        friendly_name: None,
                        name: "mail".to_owned(),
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
        let doc = assertion
            .to_xml_document()
            .expect("failed to serialize Assertion document");
        assert!(doc.starts_with(r#"<?xml version="1.0" encoding="UTF-8"?>"#));
        assert_eq!(Assertion::from_xml(&doc).unwrap(), assertion);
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
        let lr = r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2:NameID>u</saml2:NameID></saml2p:LogoutRequest>"#;
        assert!(LogoutRequest::from_xml_with_max_bytes(lr, lr.len()).is_ok());
        assert!(matches!(
            LogoutRequest::from_xml_with_max_bytes(lr, lr.len() - 1),
            Err(ParseError::InputTooLarge { .. })
        ));
        let lresp = r#"<saml2p:LogoutResponse xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2p:Status><saml2p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></saml2p:Status></saml2p:LogoutResponse>"#;
        assert!(LogoutResponse::from_xml_with_max_bytes(lresp, lresp.len()).is_ok());
        assert!(matches!(
            LogoutResponse::from_xml_with_max_bytes(lresp, lresp.len() - 1),
            Err(ParseError::InputTooLarge { .. })
        ));
    }

    #[test]
    fn test_attribute_value_xsi_nil_and_empty_string_distinction() {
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
      <saml:AttributeValue/>
      <saml:AttributeValue xsi:type="xs:string"></saml:AttributeValue>
      <saml:AttributeValue xsi:type="xs:string">alice@example.com</saml:AttributeValue>
    </saml:Attribute>
  </saml:AttributeStatement>
</saml:Assertion>
"#;
        let assertion: Assertion = xml
            .parse()
            .expect("failed to parse Assertion with xsi:nil and empty AttributeValue");
        assert!(assertion.authn_statements.is_empty());
        let attr = assertion.attributes().next().expect("missing mail attr");
        assert_eq!(attr.values.len(), 5);
        assert_eq!(attr.values[0].value, None);
        assert_eq!(attr.values[0].attribute_type, None);
        assert_eq!(attr.values[1].value, None);
        assert_eq!(attr.values[1].attribute_type.as_deref(), Some("xs:string"));
        assert_eq!(attr.values[2].value.as_deref(), Some(""));
        assert_eq!(attr.values[3].value.as_deref(), Some(""));
        assert_eq!(attr.values[4].value.as_deref(), Some("alice@example.com"));
        assert_eq!(
            assertion.attribute_values("mail").collect::<Vec<_>>(),
            vec!["", "", "alice@example.com"]
        );
        assert_eq!(assertion.attribute("mail"), Some(""));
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
        use samael_core::algorithms::SignatureAlgorithm;

        let sig = Signature::template(
            "_1",
            b"cert",
            SignatureAlgorithm::RsaSha256,
            DigestAlgorithm::Sha256,
        );

        let mut assertion = Assertion::default();
        assert_eq!(assertion.version, "2.0");
        assert_eq!(assertion.issue_instant, Timestamp::UNIX_EPOCH);
        assert_eq!(assertion.issuer, Issuer::default());
        assertion.id = "_1".to_owned();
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
            r#"<saml2:Assertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="_1" Version="2.0" IssueInstant="2025-01-01T00:00:00+00:00"><saml2:Issuer>x</saml2:Issuer></saml2:Assertion>"#
                .parse::<Assertion>(),
            Err(ParseError::Xml(_))
        ));
        assert!(matches!(
            r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="1" Version="2.0" IssueInstant="2025-01-01T23:59:60Z"><saml2:NameID>u</saml2:NameID></saml2p:LogoutRequest>"#
                .parse::<LogoutRequest>(),
            Err(ParseError::Xml(_))
        ));
        assert!(matches!(
            r#"<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z" NotOnOrAfter="0000-01-01T00:00:00Z"><saml2:NameID>u</saml2:NameID></saml2p:LogoutRequest>"#
                .parse::<LogoutRequest>(),
            Err(ParseError::Xml(_))
        ));
        assert!(matches!(
            r#"<saml2p:LogoutResponse xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="1" Version="2.0" IssueInstant="2025-01-01 00:00:00Z"><saml2p:Status><saml2p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></saml2p:Status></saml2p:LogoutResponse>"#
                .parse::<LogoutResponse>(),
            Err(ParseError::Xml(_))
        ));
        assert!(matches!(
            deserialize_xml::<AuthnStatement>(
                r#"<saml2:AuthnStatement xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" AuthnInstant="2025-01-01T00:00:00z"/>"#
            ),
            Err(ParseError::Xml(_))
        ));
        assert!(matches!(
            deserialize_xml::<AuthnStatement>(
                r#"<saml2:AuthnStatement xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" SessionNotOnOrAfter="2025-01-01T00:00:00+02:00"/>"#
            ),
            Err(ParseError::Xml(_))
        ));
        assert!(
            deserialize_xml::<AuthnStatement>(
                r#"<saml2:AuthnStatement xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"/>"#
            )
            .is_ok()
        );
    }

    #[test]
    fn test_assertion_authn_statements_limit() {
        let prefix = format!(
            r#"<saml2:Assertion xmlns:saml2="{SAML_ASSERTION_NS}" ID="_lim" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2:Issuer>https://idp.example.com</saml2:Issuer>"#
        );
        let ok_stmts = "<saml2:AuthnStatement/>".repeat(MAX_AUTHN_STATEMENTS);
        let at_limit = format!("{prefix}{ok_stmts}</saml2:Assertion>");
        let parsed: Assertion = at_limit.parse().unwrap();
        assert_eq!(parsed.authn_statements.len(), MAX_AUTHN_STATEMENTS);

        let over_stmts = "<saml2:AuthnStatement/>".repeat(MAX_AUTHN_STATEMENTS + 1);
        let over_limit = format!("{prefix}{over_stmts}</saml2:Assertion>");
        assert!(matches!(
            over_limit.parse::<Assertion>(),
            Err(ParseError::Xml(ref msg)) if msg.contains("AuthnStatement")
        ));
    }

    #[test]
    fn test_status_message_rejects_child_elements_and_enforces_xsi_nil() {
        use samael_core::ns::XML_XSI_NS;

        let nil_msg: StatusMessage = deserialize_xml(&format!(
            r#"<samlp:StatusMessage xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:xsi="{XML_XSI_NS}" xsi:nil="true"/>"#
        ))
        .expect("empty xsi:nil StatusMessage should deserialize");
        assert_eq!(nil_msg.value, None);

        for bad in [
            format!(
                r#"<samlp:StatusMessage xmlns:samlp="{SAML_PROTOCOL_NS}"><child/></samlp:StatusMessage>"#
            ),
            format!(
                r#"<samlp:StatusMessage xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:xsi="{XML_XSI_NS}" xsi:nil="true"> </samlp:StatusMessage>"#
            ),
        ] {
            let res = deserialize_xml::<StatusMessage>(&bad);
            assert!(
                matches!(res, Err(ParseError::InvalidValue(_))),
                "expected InvalidValue for {bad}, got {res:?}"
            );
        }
    }

    #[test]
    fn test_xml_whitespace_escaping_and_whitespace_only_round_trip() {
        let ws = " \t\n\r ";
        let name_id = NameId {
            name_qualifier: Some("nq\t\n\r".to_owned()),
            sp_name_qualifier: Some("spnq\t\n\r".to_owned()),
            format: Some("fmt\t\n\r".to_owned()),
            sp_provided_id: Some("spid\t\n\r".to_owned()),
            value: ws.to_owned(),
        };
        let name_id_xml = name_id.to_xml().unwrap();
        assert_eq!(deserialize_xml::<NameId>(&name_id_xml).unwrap(), name_id);

        let status_msg = StatusMessage {
            value: Some(ws.to_owned()),
        };
        let status_msg_xml = status_msg.to_xml().unwrap().replacen(
            "<saml2p:StatusMessage>",
            &format!(r#"<saml2p:StatusMessage xmlns:saml2p="{SAML_PROTOCOL_NS}">"#),
            1,
        );
        assert_eq!(
            deserialize_xml::<StatusMessage>(&status_msg_xml).unwrap(),
            status_msg
        );

        let issuer = Issuer {
            value: Some(ws.to_owned()),
            ..Issuer::default()
        };
        let issuer_xml = issuer.to_xml().unwrap();
        assert_eq!(deserialize_xml::<Issuer>(&issuer_xml).unwrap(), issuer);

        let resp = Response {
            id: "_resp_id".to_owned(),
            in_response_to: Some("_irt".to_owned()),
            version: "2\t.\n0\r".to_owned(),
            issue_instant: Timestamp::UNIX_EPOCH,
            destination: Some("dest\t\n\r".to_owned()),
            consent: Some("consent\t\n\r".to_owned()),
            issuer: Some(issuer.clone()),
            signature: None,
            status: Status {
                status_code: StatusCode {
                    value: SAML_STATUS_SUCCESS.to_owned(),
                    nested: Some(Box::new(StatusCode {
                        value: "urn:code\t\n\r".to_owned(),
                        nested: None,
                    })),
                },
                status_message: Some(status_msg),
                status_detail: None,
            },
            encrypted_assertion: None,
            assertion: Some(Assertion {
                id: "_assert_id".to_owned(),
                issue_instant: Timestamp::UNIX_EPOCH,
                version: "2\t.\n0\r".to_owned(),
                issuer,
                signature: None,
                subject: Some(Subject {
                    name_id: Some(name_id.clone()),
                    subject_confirmations: vec![SubjectConfirmation {
                        method: "meth\t\n\r".to_owned(),
                        name_id: None,
                        subject_confirmation_data: Some(SubjectConfirmationData {
                            content: Some("a\rb\nc\td".to_owned()),
                            ..SubjectConfirmationData::default()
                        }),
                    }],
                }),
                conditions: None,
                authn_statements: vec![AuthnStatement {
                    authn_instant: Some(Timestamp::UNIX_EPOCH),
                    session_index: Some("sess\t\n\r".to_owned()),
                    session_not_on_or_after: None,
                    subject_locality: None,
                    authn_context: Some(AuthnContext {
                        authn_context_class_ref: Some(
                            "urn:oasis:names:tc:SAML:2.0:ac:classes:Password".to_owned(),
                        ),
                        ..AuthnContext::default()
                    }),
                }],
                attribute_statements: Vec::new(),
            }),
        };
        let resp_xml = resp.to_xml().unwrap();
        assert_eq!(Response::from_xml(&resp_xml).unwrap(), resp);

        let logout_req = LogoutRequest {
            id: "_lr_ws".to_owned(),
            destination: Some("dest\t\n\r".to_owned()),
            consent: Some("consent\t\n\r".to_owned()),
            session_indexes: vec!["sess\t\n\r".to_owned()],
            name_id,
            ..LogoutRequest::default()
        };
        let logout_req_xml = logout_req.to_xml().unwrap();
        assert_eq!(
            LogoutRequest::from_xml(&logout_req_xml).unwrap(),
            logout_req
        );
    }

    #[track_caller]
    pub(super) fn assert_rejected_before_write(value: &impl ToXml) {
        let mut buf = Vec::new();
        let result = value.write_xml(&mut XmlWriter::new(&mut buf));
        assert!(
            matches!(result, Err(XmlWriteError::UnsupportedContent(_))),
            "{result:?}"
        );
        assert!(buf.is_empty());
    }

    #[test]
    fn test_write_rejects_year_zero_timestamps() {
        let year_zero = "0000-12-31T23:59:59.999999999Z".parse().unwrap();
        assert_rejected_before_write(&AuthnRequest {
            id: "_req".to_owned(),
            issue_instant: year_zero,
            ..AuthnRequest::default()
        });
        assert_rejected_before_write(&Conditions {
            not_before: Some(year_zero),
            ..Conditions::default()
        });
    }

    #[test]
    fn test_write_rejects_invalid_in_response_to() {
        let mut response = Response::from_xml(&format!(
            r#"<Response xmlns="{SAML_PROTOCOL_NS}" ID="_r" Version="2.0" IssueInstant="2025-01-01T00:00:00Z">
                <Status><StatusCode Value="{SAML_STATUS_SUCCESS}"/></Status>
            </Response>"#
        )).unwrap();
        for invalid in ["", "123", "a:b", " _req "] {
            response.in_response_to = Some(invalid.to_owned());
            assert_rejected_before_write(&response);
            assert_rejected_before_write(&LogoutResponse {
                id: "_logout".to_owned(),
                in_response_to: Some(invalid.to_owned()),
                status: response.status.clone(),
                ..LogoutResponse::default()
            });
            assert_rejected_before_write(&SubjectConfirmationData {
                in_response_to: Some(invalid.to_owned()),
                ..SubjectConfirmationData::default()
            });
        }
    }

    #[test]
    fn test_write_rejects_non_element_type_only_for_encrypted_assertions() {
        let data = EncryptedData {
            ty: Some("http://www.w3.org/2001/04/xmlenc#Content".to_owned()),
            cipher_data: Some(CipherData {
                cipher_value: Some(CipherValue {
                    value: "YQ==".to_owned(),
                }),
            }),
            ..EncryptedData::default()
        };
        assert!(data.to_xml().is_ok());
        let mut assertion = EncryptedAssertion {
            data: Some(data),
            encrypted_keys: Vec::new(),
        };
        assert_rejected_before_write(&assertion);
        for ty in [None, Some(format!("\t{XMLENC_ELEMENT_TYPE} "))] {
            assertion.data.as_mut().unwrap().ty = ty;
            assert!(assertion.to_xml().is_ok());
        }
    }

    #[test]
    fn test_write_rejects_unknown_status_code_only_at_top_level() {
        let code = StatusCode {
            value: "urn:example:detail".to_owned(),
            nested: None,
        };
        assert!(code.to_xml().is_ok());
        let mut status = Status {
            status_code: code,
            status_message: None,
            status_detail: None,
        };
        assert_rejected_before_write(&status);
        status.status_code.nested = Some(Box::new(status.status_code.clone()));
        for code in ["Success", "Requester", "Responder", "VersionMismatch"] {
            status.status_code.value = format!(" urn:oasis:names:tc:SAML:2.0:status:{code}\n");
            assert!(status.to_xml().unwrap().contains("urn:example:detail"));
        }
    }

    #[test]
    fn test_write_rejects_invalid_status_code_uris_before_write() {
        for invalid in [
            StatusCode::default(),
            StatusCode {
                value: "relative/code".to_owned(),
                nested: None,
            },
            StatusCode {
                value: "urn:example:%GG".to_owned(),
                nested: None,
            },
        ] {
            assert_rejected_before_write(&invalid);
            let status = Status {
                status_code: StatusCode {
                    value: "urn:oasis:names:tc:SAML:2.0:status:Responder".to_owned(),
                    nested: Some(Box::new(invalid)),
                },
                status_message: None,
                status_detail: None,
            };
            assert_rejected_before_write(&status.status_code);
            assert_rejected_before_write(&status);
        }
    }

    #[test]
    fn test_write_persistent_and_transient_name_id_character_limit() {
        for format in [NAMEID_FORMAT_PERSISTENT, NAMEID_FORMAT_TRANSIENT] {
            for fmt in [format.to_owned(), format!("\t{format}\r")] {
                let mut id = NameId::with_format("é".repeat(256), fmt);
                assert!(id.to_xml().is_ok());
                id.value.push('é');
                assert_rejected_before_write(&id);
            }
        }
    }

    #[test]
    fn test_write_entity_name_id_rejects_qualifiers() {
        let entity = NameId::with_format("google.com/a/example.com", NAMEID_FORMAT_ENTITY);
        assert!(entity.to_xml().is_ok());
        assert_rejected_before_write(&NameId {
            name_qualifier: Some(String::new()),
            ..entity.clone()
        });
        assert_rejected_before_write(&NameId {
            sp_name_qualifier: Some(String::new()),
            ..entity.clone()
        });
        assert_rejected_before_write(&NameId {
            sp_provided_id: Some(String::new()),
            ..entity
        });
    }

    #[test]
    fn test_write_entity_name_id_value_limits() {
        let mut entity =
            NameId::with_format("é".repeat(1024), format!(" {NAMEID_FORMAT_ENTITY}\n"));
        assert!(entity.to_xml().is_ok());
        entity.value.push('é');
        assert_rejected_before_write(&entity);
        for blank in ["", " \t\r\n"] {
            entity.value = blank.to_owned();
            assert_rejected_before_write(&entity);
        }
    }

    #[test]
    fn test_write_rejects_allow_create_with_transient_format() {
        let mut policy = NameIdPolicy {
            format: Some(format!("\t{NAMEID_FORMAT_TRANSIENT}\r")),
            ..NameIdPolicy::default()
        };
        assert!(policy.to_xml().is_ok());
        for allow_create in [true, false] {
            policy.allow_create = Some(allow_create);
            assert_rejected_before_write(&policy);
        }
    }

    pub(super) const INVALID_AUTHN_CONTEXT_URIS: [&str; 6] = [
        "relative/path",
        "urn:example:%GG",
        "urn:example:%2",
        "urn:",
        "urn:example:a b",
        "urn:example:a#b#c",
    ];

    #[test]
    fn test_write_rejects_invalid_authn_context_refs() {
        let mut context = AuthnContext {
            authn_context_class_ref: Some(" \turn:example:class\n".to_owned()),
            ..AuthnContext::default()
        };
        assert!(context.to_xml().is_ok());
        for uri in ["", " \t\n"].into_iter().chain(INVALID_AUTHN_CONTEXT_URIS) {
            assert_rejected_before_write(&AuthnContext {
                authn_context_class_ref: Some(uri.to_owned()),
                ..AuthnContext::default()
            });
            context.authn_context_decl_ref = Some(uri.to_owned());
            assert_rejected_before_write(&context);
        }
    }

    #[test]
    fn test_assertion_id_ncname_and_empty_attribute_statement_write_guards() {
        let non_ncname_xml = format!(
            r#"<saml2:Assertion xmlns:saml2="{SAML_ASSERTION_NS}" ID="123" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2:Issuer>https://idp.example.com</saml2:Issuer></saml2:Assertion>"#
        );
        let mut assertion: Assertion = non_ncname_xml
            .parse()
            .expect("non-NCName Assertion ID should parse tolerantly");
        assert_eq!(assertion.id, "123");

        for bad_id in ["", "123", "a:b", "a b", "-bad"] {
            assertion.id = bad_id.to_owned();
            let mut buf = Vec::new();
            assert!(
                matches!(
                    assertion.write_xml(&mut XmlWriter::new(&mut buf)),
                    Err(XmlWriteError::UnsupportedContent(
                        "Assertion ID must be a valid XML NCName"
                    ))
                ),
                "expected NCName rejection for Assertion ID {bad_id:?}"
            );
            assert!(buf.is_empty());
        }

        assertion.id = "_123".to_owned();
        assert!(assertion.subject.is_none());
        assert_rejected_before_write(&assertion);
        assertion.subject = Some(Subject {
            name_id: Some(NameId::new("alice")),
            ..Subject::default()
        });
        let xml = assertion
            .to_xml()
            .expect("valid NCName Assertion should serialize");
        assert_strict_namespaces(&xml);
        assert_eq!(Assertion::from_xml(&xml).unwrap(), assertion);

        for empty_stmt_xml in [
            format!(r#"<saml2:AttributeStatement xmlns:saml2="{SAML_ASSERTION_NS}"/>"#),
            format!(
                r#"<saml2:AttributeStatement xmlns:saml2="{SAML_ASSERTION_NS}"><saml2:EncryptedAttribute/></saml2:AttributeStatement>"#
            ),
        ] {
            let parsed: AttributeStatement = deserialize_xml(&empty_stmt_xml)
                .expect("empty AttributeStatement should parse tolerantly");
            assert!(parsed.attributes.is_empty());
            let mut buf = Vec::new();
            assert!(matches!(
                parsed.write_xml(&mut XmlWriter::new(&mut buf)),
                Err(XmlWriteError::UnsupportedContent(
                    "AttributeStatement requires at least one Attribute"
                ))
            ));
            assert!(buf.is_empty());
        }

        let mut default_buf = Vec::new();
        assert!(matches!(
            AttributeStatement::default().write_xml(&mut XmlWriter::new(&mut default_buf)),
            Err(XmlWriteError::UnsupportedContent(
                "AttributeStatement requires at least one Attribute"
            ))
        ));
        assert!(default_buf.is_empty());

        assertion
            .attribute_statements
            .push(AttributeStatement::default());
        assert!(matches!(
            assertion.to_xml(),
            Err(XmlWriteError::UnsupportedContent(
                "AttributeStatement requires at least one Attribute"
            ))
        ));
    }

    pub(crate) mod props {
        use hegel::TestCase;
        use hegel::generators as gs;
        use jiff::Timestamp;
        use samael_core::ns::{
            NAMEID_FORMAT_ENTITY, NAMEID_FORMAT_PERSISTENT, NAMEID_FORMAT_TRANSIENT,
        };
        use samael_core::traits::{is_valid_ncname, trim_xml_ws};

        use crate::{
            Assertion, AudienceRestriction, AuthnContextComparison, AuthnContextRefs, AuthnRequest,
            Conditions, DEFAULT_MAX_XML_BYTES, Issuer, LogoutRequest, LogoutResponse, NameId,
            NameIdPolicy, OneTimeUse, ParseError, ProxyRestriction, RequestedAuthnContext,
            Response, Status, StatusCode, StatusDetail, StatusMessage, Subject,
            SubjectConfirmation, SubjectConfirmationData, TOP_LEVEL_STATUS_CODES, ToXml,
        };

        // 0001-01-01T00:00:00Z in nanoseconds (smallest 4-digit RFC 3339 year).
        const MIN_YEAR1_NS: i128 = -62_135_596_800_i128 * 1_000_000_000;

        const ID_START_ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_";
        const ID_ALPHABET: &str =
            "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_.";

        const AUTH_COMPARISONS: &[AuthnContextComparison] = &[
            AuthnContextComparison::Exact,
            AuthnContextComparison::Minimum,
            AuthnContextComparison::Maximum,
            AuthnContextComparison::Better,
        ];

        const XML_BASE_TOKENS: &[&str] = &[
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

        // `push_xml_attr` and `write_xml_text` escape XML 1.0 §3.3.3 attribute whitespace
        // (`\t`, `\n`, `\r`) and §2.11 text `\r` as character references for lossless round-trips.
        const XML_SPECIAL_CHARS: &[char] = &[
            '<', '>', '&', '"', '\'', ' ', '\t', '\n', '\r', ':', '/', '=', '?', '!', '-', '_',
            '.', '[', ']', 'é', '中', '🦀',
        ];

        const XML_WS_CHARS: &[char] = &[' ', '\t', '\n', '\r'];

        // Non-XML-whitespace characters used to anchor generated text strings without filtering.
        const XML_NON_WS_SPECIAL_CHARS: &[char] = &[
            '<', '>', '&', '"', '\'', ':', '/', '=', '?', '!', '-', '_', '.', '[', ']', 'é', '中',
            '🦀',
        ];

        pub(crate) fn draw_xml_like_string(tc: &TestCase, extra: &[&str]) -> String {
            let len = tc.draw_silent(gs::integers::<usize>().min_value(0).max_value(48));
            let base_gen = gs::sampled_from(XML_BASE_TOKENS);
            let extra_gen = (!extra.is_empty()).then(|| gs::sampled_from(extra));
            let mut out = String::new();
            for _ in 0..len {
                let token = if tc.draw_silent(gs::weighted_booleans(1.0 / 201.0)) {
                    "\0"
                } else if let Some(eg) = &extra_gen
                    && tc.draw_silent(gs::booleans())
                {
                    tc.draw_silent(eg)
                } else {
                    tc.draw_silent(&base_gen)
                };
                out.push_str(token);
            }
            out
        }

        fn insert_char_at(s: &mut String, char_idx: usize, ch: char) {
            let byte_idx = s.char_indices().nth(char_idx).map_or(s.len(), |(b, _)| b);
            s.insert(byte_idx, ch);
        }

        fn draw_xml_string(tc: &TestCase, min_len: usize, max_len: usize) -> String {
            let text_gen = gs::text()
                .min_size(min_len)
                .max_size(max_len)
                .min_codepoint(0x20)
                .include_characters("\t\n\r")
                .exclude_characters("\u{FFFE}\u{FFFF}");
            let mut s = tc.draw_silent(text_gen);
            let mut char_count = s.chars().count();
            let max_extra = max_len.saturating_sub(char_count).min(3);
            if max_extra > 0 {
                let extra =
                    tc.draw_silent(gs::integers::<usize>().min_value(0).max_value(max_extra));
                let special_gen = gs::sampled_from(XML_SPECIAL_CHARS);
                for _ in 0..extra {
                    let ch = tc.draw_silent(&special_gen);
                    let idx =
                        tc.draw_silent(gs::integers::<usize>().min_value(0).max_value(char_count));
                    insert_char_at(&mut s, idx, ch);
                    char_count += 1;
                }
            }
            s
        }

        fn draw_xml_ws_string(tc: &TestCase, min_len: usize, max_len: usize) -> String {
            let len = tc.draw_silent(
                gs::integers::<usize>()
                    .min_value(min_len)
                    .max_value(max_len),
            );
            let ws_gen = gs::sampled_from(XML_WS_CHARS);
            (0..len).map(|_| tc.draw_silent(&ws_gen)).collect()
        }

        fn draw_xml_attr_string(tc: &TestCase, max_len: usize) -> String {
            draw_xml_string(tc, 0, max_len)
        }

        fn draw_xml_text_string(tc: &TestCase, max_len: usize) -> String {
            draw_xml_string(tc, 0, max_len)
        }

        fn draw_non_empty_xml_text_string(tc: &TestCase, max_len: usize) -> String {
            assert!(max_len >= 1);
            if tc.draw_silent(gs::booleans()) {
                draw_xml_ws_string(tc, 1, max_len.min(8))
            } else {
                draw_xml_string(tc, 1, max_len)
            }
        }

        fn draw_non_xml_ws_text_string(tc: &TestCase, max_len: usize) -> String {
            // Mixed-content `$text` (`SubjectConfirmationData`) skips XML-whitespace-only tokens.
            let mut s = draw_xml_text_string(tc, max_len.saturating_sub(1));
            if trim_xml_ws(&s).is_empty() {
                let anchor = if tc.draw_silent(gs::booleans()) {
                    tc.draw_silent(gs::sampled_from(XML_NON_WS_SPECIAL_CHARS))
                } else {
                    tc.draw_silent(
                        gs::characters()
                            .min_codepoint(0x21)
                            .exclude_characters("\u{FFFE}\u{FFFF}"),
                    )
                };
                let char_count = s.chars().count();
                let idx =
                    tc.draw_silent(gs::integers::<usize>().min_value(0).max_value(char_count));
                insert_char_at(&mut s, idx, anchor);
            }
            assert!(!trim_xml_ws(&s).is_empty());
            s
        }

        fn draw_id_string(tc: &TestCase) -> String {
            let mut id = tc.draw_silent(
                gs::text()
                    .alphabet(ID_START_ALPHABET)
                    .min_size(1)
                    .max_size(1),
            );
            let tail = tc.draw_silent(gs::text().alphabet(ID_ALPHABET).min_size(0).max_size(31));
            id.push_str(&tail);
            assert!(is_valid_ncname(&id));
            id
        }

        fn draw_timestamp(tc: &TestCase) -> Timestamp {
            Timestamp::from_nanosecond(
                tc.draw_silent(
                    gs::integers::<i128>()
                        .min_value(MIN_YEAR1_NS)
                        .max_value(Timestamp::MAX.as_nanosecond()),
                ),
            )
            .unwrap()
        }

        fn draw_opt<T>(tc: &TestCase, draw_inner: impl FnOnce(&TestCase) -> T) -> Option<T> {
            tc.draw_silent(gs::booleans()).then(|| draw_inner(tc))
        }

        fn draw_vec<T>(
            tc: &TestCase,
            min_len: usize,
            max_len: usize,
            mut draw_item: impl FnMut(&TestCase) -> T,
        ) -> Vec<T> {
            let len = tc.draw_silent(
                gs::integers::<usize>()
                    .min_value(min_len)
                    .max_value(max_len),
            );
            (0..len).map(|_| draw_item(tc)).collect()
        }

        fn draw_issuer(tc: &TestCase) -> Issuer {
            Issuer {
                name_qualifier: draw_opt(tc, |tc| draw_xml_attr_string(tc, 16)),
                sp_name_qualifier: draw_opt(tc, |tc| draw_xml_attr_string(tc, 16)),
                format: draw_opt(tc, |tc| draw_xml_attr_string(tc, 16)),
                sp_provided_id: draw_opt(tc, |tc| draw_xml_attr_string(tc, 16)),
                value: draw_opt(tc, |tc| draw_non_empty_xml_text_string(tc, 24)),
            }
        }

        fn draw_name_id(tc: &TestCase) -> NameId {
            let format = match tc.draw_silent(gs::integers::<u8>().min_value(0).max_value(4)) {
                0 => None,
                1 => Some(draw_xml_attr_string(tc, 16)),
                2 => Some(NAMEID_FORMAT_PERSISTENT.to_owned()),
                3 => Some(NAMEID_FORMAT_TRANSIENT.to_owned()),
                _ => {
                    return NameId::with_format(
                        draw_non_xml_ws_text_string(tc, 24),
                        NAMEID_FORMAT_ENTITY,
                    );
                }
            };
            let value = match tc.draw_silent(gs::integers::<u8>().min_value(0).max_value(2)) {
                0 => String::new(),
                1 => draw_xml_ws_string(tc, 1, 8),
                _ => draw_xml_text_string(tc, 24),
            };
            NameId {
                name_qualifier: draw_opt(tc, |tc| draw_xml_attr_string(tc, 16)),
                sp_name_qualifier: draw_opt(tc, |tc| draw_xml_attr_string(tc, 16)),
                format,
                sp_provided_id: draw_opt(tc, |tc| draw_xml_attr_string(tc, 16)),
                value,
            }
        }

        fn draw_subject_confirmation_data(tc: &TestCase) -> SubjectConfirmationData {
            SubjectConfirmationData {
                not_before: draw_opt(tc, draw_timestamp),
                not_on_or_after: draw_opt(tc, draw_timestamp),
                recipient: draw_opt(tc, |tc| draw_xml_attr_string(tc, 16)),
                in_response_to: draw_opt(tc, draw_id_string),
                address: draw_opt(tc, |tc| draw_xml_attr_string(tc, 16)),
                content: draw_opt(tc, |tc| draw_non_xml_ws_text_string(tc, 24)),
            }
        }

        fn draw_subject(tc: &TestCase) -> Subject {
            let name_id = draw_opt(tc, draw_name_id);
            let min_confirmations = usize::from(name_id.is_none());
            let subject_confirmations =
                draw_vec(tc, min_confirmations, 2, |tc| SubjectConfirmation {
                    method: draw_xml_attr_string(tc, 16),
                    name_id: draw_opt(tc, draw_name_id),
                    subject_confirmation_data: draw_opt(tc, draw_subject_confirmation_data),
                });
            assert!(name_id.is_some() || !subject_confirmations.is_empty());
            Subject {
                name_id,
                subject_confirmations,
            }
        }

        fn draw_conditions(tc: &TestCase) -> Conditions {
            Conditions {
                not_before: draw_opt(tc, draw_timestamp),
                not_on_or_after: draw_opt(tc, draw_timestamp),
                audience_restrictions: draw_vec(tc, 0, 2, |tc| AudienceRestriction {
                    audiences: draw_vec(tc, 1, 2, |tc| draw_xml_text_string(tc, 16)),
                }),
                one_time_use: draw_opt(tc, |_| OneTimeUse {}),
                proxy_restriction: draw_opt(tc, |tc| ProxyRestriction {
                    count: draw_opt(tc, |tc| tc.draw_silent(gs::integers::<u64>())),
                    audiences: draw_vec(tc, 0, 2, |tc| draw_xml_text_string(tc, 16)),
                }),
                unknown_conditions: Vec::new(),
            }
        }

        fn draw_absolute_uri(tc: &TestCase) -> String {
            format!("urn:test:{}", draw_id_string(tc))
        }

        fn draw_requested_authn_context(tc: &TestCase) -> RequestedAuthnContext {
            let is_class = tc.draw_silent(gs::booleans());
            let uris = draw_vec(tc, 1, 3, draw_absolute_uri);
            let comparison = draw_opt(tc, |tc| tc.draw_silent(gs::sampled_from(AUTH_COMPARISONS)));
            let refs = if is_class {
                AuthnContextRefs::ClassRefs(uris)
            } else {
                AuthnContextRefs::DeclRefs(uris)
            };
            let mut ctx = RequestedAuthnContext::new(refs).expect("non-empty absolute URI refs");
            ctx.comparison = comparison;
            ctx
        }

        fn draw_authn_request(tc: &TestCase) -> AuthnRequest {
            let use_acs_index = tc.draw_silent(gs::booleans());
            let (
                assertion_consumer_service_index,
                assertion_consumer_service_url,
                protocol_binding,
            ) = if use_acs_index {
                (Some(tc.draw_silent(gs::integers::<u16>())), None, None)
            } else {
                (
                    None,
                    draw_opt(tc, |tc| draw_xml_attr_string(tc, 20)),
                    draw_opt(tc, |tc| draw_xml_attr_string(tc, 20)),
                )
            };
            AuthnRequest {
                id: draw_id_string(tc),
                version: draw_xml_attr_string(tc, 12),
                issue_instant: draw_timestamp(tc),
                destination: draw_opt(tc, |tc| draw_xml_attr_string(tc, 20)),
                consent: draw_opt(tc, |tc| draw_xml_attr_string(tc, 20)),
                issuer: draw_opt(tc, draw_issuer),
                signature: None,
                subject: draw_opt(tc, draw_subject),
                name_id_policy: draw_opt(tc, |tc| {
                    let (format, allow_create) = if tc.draw_silent(gs::booleans()) {
                        (Some(NAMEID_FORMAT_TRANSIENT.to_owned()), None)
                    } else {
                        (
                            draw_opt(tc, |tc| draw_xml_attr_string(tc, 16)),
                            draw_opt(tc, |tc| tc.draw_silent(gs::booleans())),
                        )
                    };
                    NameIdPolicy {
                        format,
                        sp_name_qualifier: draw_opt(tc, |tc| draw_xml_attr_string(tc, 16)),
                        allow_create,
                    }
                }),
                conditions: draw_opt(tc, draw_conditions),
                requested_authn_context: draw_opt(tc, draw_requested_authn_context),
                force_authn: draw_opt(tc, |tc| tc.draw_silent(gs::booleans())),
                is_passive: draw_opt(tc, |tc| tc.draw_silent(gs::booleans())),
                assertion_consumer_service_index,
                assertion_consumer_service_url,
                protocol_binding,
                attribute_consuming_service_index: draw_opt(tc, |tc| {
                    tc.draw_silent(gs::integers::<u16>())
                }),
                provider_name: draw_opt(tc, |tc| draw_xml_attr_string(tc, 20)),
            }
        }

        fn draw_logout_request(tc: &TestCase) -> LogoutRequest {
            LogoutRequest {
                id: draw_id_string(tc),
                version: draw_xml_attr_string(tc, 12),
                issue_instant: draw_timestamp(tc),
                destination: draw_opt(tc, |tc| draw_xml_attr_string(tc, 20)),
                consent: draw_opt(tc, |tc| draw_xml_attr_string(tc, 20)),
                reason: draw_opt(tc, |tc| draw_xml_attr_string(tc, 20)),
                not_on_or_after: draw_opt(tc, draw_timestamp),
                issuer: draw_opt(tc, draw_issuer),
                signature: None,
                session_indexes: draw_vec(tc, 0, 3, |tc| draw_xml_text_string(tc, 20)),
                name_id: draw_name_id(tc),
            }
        }

        fn draw_status(tc: &TestCase) -> Status {
            let nested = draw_opt(tc, |tc| {
                Box::new(StatusCode {
                    value: draw_absolute_uri(tc),
                    nested: None,
                })
            });
            Status {
                status_code: StatusCode {
                    value: tc
                        .draw_silent(gs::sampled_from(TOP_LEVEL_STATUS_CODES))
                        .to_owned(),
                    nested,
                },
                status_message: draw_opt(tc, |tc| StatusMessage {
                    value: draw_opt(tc, |tc| draw_non_empty_xml_text_string(tc, 20)),
                }),
                status_detail: draw_opt(tc, |_| StatusDetail {
                    has_elements: false,
                }),
            }
        }

        fn draw_logout_response(tc: &TestCase) -> LogoutResponse {
            LogoutResponse {
                id: draw_id_string(tc),
                in_response_to: draw_opt(tc, draw_id_string),
                version: draw_xml_attr_string(tc, 12),
                issue_instant: draw_timestamp(tc),
                destination: draw_opt(tc, |tc| draw_xml_attr_string(tc, 20)),
                consent: draw_opt(tc, |tc| draw_xml_attr_string(tc, 20)),
                issuer: draw_opt(tc, draw_issuer),
                signature: None,
                status: draw_status(tc),
            }
        }

        fn check_all_parsers_no_panic(input: &str, max_bytes: usize) {
            fn check<T>(name: &str, res: Result<T, ParseError>, too_large: bool) {
                if too_large {
                    assert!(
                        matches!(res, Err(ParseError::InputTooLarge { .. })),
                        "expected InputTooLarge for {name}"
                    );
                }
            }
            let too_large = input.len() > max_bytes;
            check(
                "AuthnRequest",
                AuthnRequest::from_xml_with_max_bytes(input, max_bytes),
                too_large,
            );
            check(
                "Response",
                Response::from_xml_with_max_bytes(input, max_bytes),
                too_large,
            );
            check(
                "Assertion",
                Assertion::from_xml_with_max_bytes(input, max_bytes),
                too_large,
            );
            check(
                "LogoutRequest",
                LogoutRequest::from_xml_with_max_bytes(input, max_bytes),
                too_large,
            );
            check(
                "LogoutResponse",
                LogoutResponse::from_xml_with_max_bytes(input, max_bytes),
                too_large,
            );
        }

        fn assert_eq_parsed<T: PartialEq + std::fmt::Debug>(
            parsed: Result<T, ParseError>,
            expected: &T,
            xml: &str,
        ) {
            match parsed {
                Ok(actual) => assert_eq!(&actual, expected, "xml: {xml}"),
                Err(err) => panic!("failed to parse round-tripped XML ({err}): {xml}"),
            }
        }

        #[hegel::test]
        fn bounded_parsers_no_panic_utf8(tc: TestCase) {
            let input = tc.draw(gs::text().max_size(128));
            let max_bytes = tc.draw(gs::integers::<usize>().min_value(0).max_value(256));
            check_all_parsers_no_panic(&input, max_bytes);
        }

        #[hegel::test]
        fn bounded_parsers_no_panic_xml_like(tc: TestCase) {
            let input = draw_xml_like_string(&tc, SCHEMA_XML_TOKENS);
            tc.note(&format!("{input:?}"));
            let max_bytes = tc.draw(gs::integers::<usize>().min_value(0).max_value(256));
            check_all_parsers_no_panic(&input, max_bytes);
        }

        #[hegel::test]
        fn authn_request_round_trip(tc: TestCase) {
            let req = draw_authn_request(&tc);
            let xml = req.to_xml().unwrap();
            let parsed = AuthnRequest::from_xml_with_max_bytes(&xml, DEFAULT_MAX_XML_BYTES);
            assert_eq_parsed(parsed, &req, &xml);
        }

        #[hegel::test]
        fn logout_request_round_trip(tc: TestCase) {
            let req = draw_logout_request(&tc);
            let xml = req.to_xml().unwrap();
            let parsed = LogoutRequest::from_xml_with_max_bytes(&xml, DEFAULT_MAX_XML_BYTES);
            assert_eq_parsed(parsed, &req, &xml);
        }

        #[hegel::test]
        fn logout_response_round_trip(tc: TestCase) {
            let resp = draw_logout_response(&tc);
            let xml = resp.to_xml().unwrap();
            let parsed = LogoutResponse::from_xml_with_max_bytes(&xml, DEFAULT_MAX_XML_BYTES);
            assert_eq_parsed(parsed, &resp, &xml);
        }

        #[hegel::test]
        fn name_id_and_status_message_whitespace_only_round_trip(tc: TestCase) {
            use samael_core::ns::SAML_PROTOCOL_NS;
            use samael_core::traits::deserialize_xml;

            let ws = draw_xml_ws_string(&tc, 1, 16);
            let name_id = NameId {
                name_qualifier: draw_opt(&tc, |tc| draw_xml_ws_string(tc, 1, 8)),
                sp_name_qualifier: draw_opt(&tc, |tc| draw_xml_ws_string(tc, 1, 8)),
                format: draw_opt(&tc, |tc| draw_xml_ws_string(tc, 1, 8)),
                sp_provided_id: draw_opt(&tc, |tc| draw_xml_ws_string(tc, 1, 8)),
                value: ws.clone(),
            };
            let name_id_xml = name_id.to_xml().unwrap();
            assert_eq_parsed(deserialize_xml(&name_id_xml), &name_id, &name_id_xml);

            let msg = StatusMessage { value: Some(ws) };
            let msg_xml = msg.to_xml().unwrap();
            let msg_with_ns = msg_xml.replacen(
                "<saml2p:StatusMessage>",
                &format!(r#"<saml2p:StatusMessage xmlns:saml2p="{SAML_PROTOCOL_NS}">"#),
                1,
            );
            assert_eq_parsed(deserialize_xml(&msg_with_ns), &msg, &msg_with_ns);
        }
    }
}
