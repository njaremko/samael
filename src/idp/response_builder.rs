use jiff::{SignedDuration, Timestamp};
use samael_core::attribute::{Attribute, AttributeValue};
use samael_core::ns::{SAML_STATUS_SUCCESS, SUBJECT_CONFIRMATION_METHOD_BEARER};
use samael_core::traits::{is_valid_ncname, trim_xml_ws};
use samael_core::url::validate_http_endpoint_url;
use samael_crypto::{
    EntropySource, SigningCredentials, gen_saml_assertion_id_with_rng,
    gen_saml_response_id_with_rng,
};
use samael_schema::{
    Assertion, AttributeStatement, AudienceRestriction, AuthnContext, AuthnContextClassRef,
    AuthnStatement, Conditions, Issuer, NameId, Response, Status, StatusCode, Subject,
    SubjectConfirmation, SubjectConfirmationData,
};

use crate::ext::build_signature_template;

use super::error::Error;
use super::sp_metadata::RequiredAttribute;
use super::verified_request::ValidatedAuthnRequest;

/// Default SAML 1.1 `unspecified` NameID format URI (SAML 2.0 Core §8.3.1).
pub const DEFAULT_NAME_ID_FORMAT: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";

/// Default SAML 2.0 `unspecified` authentication context class reference URI.
pub const DEFAULT_AUTHN_CONTEXT_CLASS_REF: &str =
    "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified";

/// Default assertion and subject-confirmation validity lifetime (5 minutes).
pub const DEFAULT_RESPONSE_VALIDITY: SignedDuration = SignedDuration::from_secs(300);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum AttributeValues<'a> {
    Single(&'a str),
    Many(&'a [&'a str]),
}

/// An attribute entry included in a SAML 2.0 `AttributeStatement`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ResponseAttribute<'a> {
    name: &'a str,
    format: Option<&'a str>,
    friendly_name: Option<&'a str>,
    values: AttributeValues<'a>,
}

impl<'a> ResponseAttribute<'a> {
    /// Creates a single-valued attribute with the given `Name` and `xs:string` value.
    #[must_use]
    pub const fn new(name: &'a str, value: &'a str) -> Self {
        Self {
            name,
            format: None,
            friendly_name: None,
            values: AttributeValues::Single(value),
        }
    }

    /// Creates a multi-valued attribute with the given `Name` and `xs:string` values.
    #[must_use]
    pub const fn many(name: &'a str, values: &'a [&'a str]) -> Self {
        Self {
            name,
            format: None,
            friendly_name: None,
            values: AttributeValues::Many(values),
        }
    }

    /// Creates a single-valued attribute copying `name` and optional `format` from a
    /// [`RequiredAttribute`] declared in SP metadata.
    #[must_use]
    pub fn from_required(attr: &'a RequiredAttribute, value: &'a str) -> Self {
        Self {
            name: attr.name.as_str(),
            format: attr.format.as_deref(),
            friendly_name: None,
            values: AttributeValues::Single(value),
        }
    }

    /// Sets the `NameFormat` attribute URI.
    #[must_use]
    pub const fn with_format(mut self, format: &'a str) -> Self {
        self.format = Some(format);
        self
    }

    /// Sets the optional human-readable `FriendlyName` attribute.
    #[must_use]
    pub const fn with_friendly_name(mut self, friendly_name: &'a str) -> Self {
        self.friendly_name = Some(friendly_name);
        self
    }

    /// Returns the attribute `Name`.
    #[must_use]
    pub const fn name(&self) -> &'a str {
        self.name
    }

    /// Returns the optional `NameFormat` URI.
    #[must_use]
    pub const fn format(&self) -> Option<&'a str> {
        self.format
    }

    /// Returns the optional `FriendlyName`.
    #[must_use]
    pub const fn friendly_name(&self) -> Option<&'a str> {
        self.friendly_name
    }

    /// Returns the attribute's values as a slice.
    #[must_use]
    pub const fn values(&self) -> &[&'a str] {
        match self.values {
            AttributeValues::Single(ref value) => std::slice::from_ref(value),
            AttributeValues::Many(values) => values,
        }
    }
}

/// Parameters for constructing a SAML 2.0 `AuthnResponse`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct AuthnResponseParams<'a> {
    /// IdP entity ID written to the `Response` and `Assertion` `Issuer` elements (must be non-empty).
    pub issuer: &'a str,
    /// Target SP entity ID written to `Conditions` `AudienceRestriction` (must be non-empty).
    pub audience: &'a str,
    /// SP Assertion Consumer Service URL written to `Response/@Destination` and
    /// `SubjectConfirmationData/@Recipient` (must be a valid HTTP or HTTPS endpoint URL).
    pub acs_url: &'a str,
    /// Authenticated principal's `NameID` value (must be non-empty).
    pub subject_name_id: &'a str,
    /// Subject `NameID` `Format` URI; defaults to [`DEFAULT_NAME_ID_FORMAT`] (must be non-empty).
    pub name_id_format: &'a str,
    /// `AuthnContextClassRef` URI written inside `AuthnStatement`; defaults to
    /// [`DEFAULT_AUTHN_CONTEXT_CLASS_REF`] (must be non-empty).
    pub authn_context_class_ref: &'a str,
    /// Optional request identifier written to `InResponseTo` on `Response` and
    /// `SubjectConfirmationData` (must be a valid XML NCName when `Some`; omit for
    /// IdP-initiated SSO).
    pub in_response_to: Option<&'a str>,
    /// Attributes included in the assertion's `AttributeStatement` (omitted when empty).
    pub attributes: &'a [ResponseAttribute<'a>],
    /// Validity lifetime added to the issue instant for `NotOnOrAfter` on `Conditions` and
    /// `SubjectConfirmationData`; defaults to [`DEFAULT_RESPONSE_VALIDITY`] (must be strictly positive).
    pub validity: SignedDuration,
    /// Optional `SessionIndex` written to `AuthnStatement` (must be non-empty when `Some`).
    pub session_index: Option<&'a str>,
    /// Optional `SessionNotOnOrAfter` timestamp written to `AuthnStatement` (must be strictly
    /// after the issue instant when `Some`).
    pub session_not_on_or_after: Option<Timestamp>,
}

impl<'a> AuthnResponseParams<'a> {
    /// Creates parameters initialized with [`DEFAULT_NAME_ID_FORMAT`],
    /// [`DEFAULT_AUTHN_CONTEXT_CLASS_REF`], [`DEFAULT_RESPONSE_VALIDITY`], no attributes,
    /// and `in_response_to: None`.
    #[must_use]
    pub const fn new(
        issuer: &'a str,
        audience: &'a str,
        acs_url: &'a str,
        subject_name_id: &'a str,
    ) -> Self {
        Self {
            issuer,
            audience,
            acs_url,
            subject_name_id,
            name_id_format: DEFAULT_NAME_ID_FORMAT,
            authn_context_class_ref: DEFAULT_AUTHN_CONTEXT_CLASS_REF,
            in_response_to: None,
            attributes: &[],
            validity: DEFAULT_RESPONSE_VALIDITY,
            session_index: None,
            session_not_on_or_after: None,
        }
    }

    /// Creates parameters pre-populated from a [`ValidatedAuthnRequest`], binding
    /// `audience` to `validated.sp_entity_id()`, `acs_url` to `validated.acs_url()`, and
    /// `in_response_to` to `validated.request().id`.
    ///
    /// Callers should verify that `validated.acs_binding()` matches the SAML binding they
    /// actually use to deliver the response (for example, `Binding::HttpPost.uri()`).
    #[must_use]
    pub fn for_request(
        issuer: &'a str,
        validated: &'a ValidatedAuthnRequest,
        subject_name_id: &'a str,
    ) -> Self {
        Self::new(
            issuer,
            validated.sp_entity_id(),
            validated.acs_url(),
            subject_name_id,
        )
        .in_response_to(validated.request().id.as_str())
    }

    /// Sets the subject `NameID` format URI.
    #[must_use]
    pub const fn name_id_format(mut self, name_id_format: &'a str) -> Self {
        self.name_id_format = name_id_format;
        self
    }

    /// Sets the `AuthnContextClassRef` URI inside `AuthnStatement`.
    #[must_use]
    pub const fn authn_context_class_ref(mut self, authn_context_class_ref: &'a str) -> Self {
        self.authn_context_class_ref = authn_context_class_ref;
        self
    }

    /// Sets the `InResponseTo` request identifier on both `Response` and
    /// `SubjectConfirmationData`.
    #[must_use]
    pub const fn in_response_to(mut self, request_id: &'a str) -> Self {
        self.in_response_to = Some(request_id);
        self
    }

    /// Sets the attributes included in the assertion's `AttributeStatement`.
    #[must_use]
    pub const fn attributes(mut self, attributes: &'a [ResponseAttribute<'a>]) -> Self {
        self.attributes = attributes;
        self
    }

    /// Sets the assertion and subject-confirmation validity duration (must be strictly
    /// positive when building the response).
    #[must_use]
    pub const fn validity(mut self, validity: SignedDuration) -> Self {
        self.validity = validity;
        self
    }

    /// Sets the optional `SessionIndex` on `AuthnStatement`.
    #[must_use]
    pub const fn session_index(mut self, session_index: &'a str) -> Self {
        self.session_index = Some(session_index);
        self
    }

    /// Sets the optional `SessionNotOnOrAfter` timestamp on `AuthnStatement`.
    #[must_use]
    pub const fn session_not_on_or_after(mut self, session_not_on_or_after: Timestamp) -> Self {
        self.session_not_on_or_after = Some(session_not_on_or_after);
        self
    }
}

fn build_conditions(audience: &str, now: Timestamp, not_on_or_after: Timestamp) -> Conditions {
    Conditions {
        not_before: Some(now),
        not_on_or_after: Some(not_on_or_after),
        audience_restrictions: vec![AudienceRestriction {
            audience: vec![audience.to_owned()],
        }],
        one_time_use: None,
        proxy_restriction: None,
        unknown_conditions: Vec::new(),
    }
}

fn build_authn_statement(
    class: &str,
    now: Timestamp,
    session_index: Option<&str>,
    session_not_on_or_after: Option<Timestamp>,
) -> AuthnStatement {
    AuthnStatement {
        authn_instant: Some(now),
        session_index: session_index.map(str::to_owned),
        session_not_on_or_after,
        subject_locality: None,
        authn_context: Some(AuthnContext {
            value: Some(AuthnContextClassRef {
                value: Some(class.to_owned()),
            }),
        }),
    }
}

fn build_attributes(attributes: &[ResponseAttribute<'_>]) -> Vec<Attribute> {
    attributes
        .iter()
        .map(|attr| Attribute {
            friendly_name: attr.friendly_name.map(str::to_owned),
            name: Some(attr.name.to_owned()),
            name_format: attr.format.map(str::to_owned),
            values: attr
                .values()
                .iter()
                .map(|&value| AttributeValue {
                    attribute_type: Some("xs:string".to_owned()),
                    value: Some(value.to_owned()),
                })
                .collect(),
        })
        .collect()
}

fn build_assertion(
    params: &AuthnResponseParams<'_>,
    issuer: Issuer,
    now: Timestamp,
    not_on_or_after: Timestamp,
    rng: &mut dyn EntropySource,
) -> Result<Assertion, Error> {
    let assertion_id = gen_saml_assertion_id_with_rng(rng)?;

    // SAML 2.0 Core XSD §2.7.3 requires at least one Attribute inside AttributeStatement.
    let attribute_statements = if params.attributes.is_empty() {
        Vec::new()
    } else {
        vec![AttributeStatement {
            attributes: build_attributes(params.attributes),
        }]
    };

    Ok(Assertion {
        id: assertion_id,
        issue_instant: now,
        version: "2.0".to_owned(),
        issuer,
        signature: None,
        subject: Some(Subject {
            name_id: Some(NameId::with_format(
                params.subject_name_id,
                params.name_id_format,
            )),
            subject_confirmations: vec![SubjectConfirmation {
                method: Some(SUBJECT_CONFIRMATION_METHOD_BEARER.to_owned()),
                name_id: None,
                subject_confirmation_data: Some(SubjectConfirmationData {
                    not_before: None,
                    not_on_or_after: Some(not_on_or_after),
                    recipient: Some(params.acs_url.to_owned()),
                    in_response_to: params.in_response_to.map(str::to_owned),
                    address: None,
                    content: None,
                }),
            }],
        }),
        conditions: Some(build_conditions(params.audience, now, not_on_or_after)),
        authn_statements: vec![build_authn_statement(
            params.authn_context_class_ref,
            now,
            params.session_index,
            params.session_not_on_or_after,
        )],
        attribute_statements,
    })
}

/// Builds an unsigned SAML 2.0 `Response` containing an enveloped `<ds:Signature>` template
/// populated from `credentials` (reusing the cached MIME base64 leaf certificate and
/// including any attached intermediate certificates).
///
/// Uses a single `now` instant for `Response/@IssueInstant`, `Assertion/@IssueInstant`,
/// `AuthnStatement/@AuthnInstant`, and `Conditions/@NotBefore`.
pub(crate) fn build_response_template(
    params: &AuthnResponseParams<'_>,
    credentials: &SigningCredentials,
    now: Timestamp,
    rng: &mut dyn EntropySource,
) -> Result<Response, Error> {
    validate_http_endpoint_url(params.acs_url)
        .map_err(|err| Error::InvalidConfiguration(format!("invalid response ACS URL: {err}")))?;
    for (field, value) in [
        ("issuer", Some(params.issuer)),
        ("audience", Some(params.audience)),
        ("subject_name_id", Some(params.subject_name_id)),
        ("name_id_format", Some(params.name_id_format)),
        (
            "authn_context_class_ref",
            Some(params.authn_context_class_ref),
        ),
        ("in_response_to", params.in_response_to),
        ("session_index", params.session_index),
    ] {
        if value.is_some_and(|s| trim_xml_ws(s).is_empty()) {
            return Err(Error::InvalidConfiguration(format!(
                "response {field} must not be empty"
            )));
        }
    }
    if params
        .in_response_to
        .is_some_and(|irt| !is_valid_ncname(irt))
    {
        return Err(Error::InvalidConfiguration(
            "response in_response_to must be a valid XML NCName".to_owned(),
        ));
    }
    for attr in params.attributes {
        for (field, value) in [
            ("name", Some(attr.name())),
            ("format", attr.format()),
            ("friendly_name", attr.friendly_name()),
        ] {
            if value.is_some_and(|s| trim_xml_ws(s).is_empty()) {
                return Err(Error::InvalidConfiguration(format!(
                    "response attribute {field} must not be empty"
                )));
            }
        }
    }
    if params.session_not_on_or_after.is_some_and(|t| t <= now) {
        return Err(Error::InvalidConfiguration(
            "response session_not_on_or_after must be strictly after issue instant".to_owned(),
        ));
    }
    if params.validity <= SignedDuration::ZERO {
        return Err(Error::InvalidConfiguration(
            "response validity duration must be strictly positive".to_owned(),
        ));
    }

    let not_on_or_after = now.checked_add(params.validity).map_err(|err| {
        Error::InvalidConfiguration(format!("response validity overflows timestamp: {err}"))
    })?;

    let issuer = Issuer {
        value: Some(params.issuer.to_owned()),
        ..Issuer::default()
    };

    let response_id = gen_saml_response_id_with_rng(rng)?;
    let assertion = build_assertion(params, issuer.clone(), now, not_on_or_after, rng)?;
    let signature = build_signature_template(&response_id, credentials);

    Ok(Response {
        id: response_id,
        in_response_to: params.in_response_to.map(str::to_owned),
        version: "2.0".to_owned(),
        issue_instant: now,
        destination: Some(params.acs_url.to_owned()),
        consent: None,
        issuer: Some(issuer),
        signature: Some(signature),
        status: Some(Status {
            status_code: StatusCode {
                value: Some(SAML_STATUS_SUCCESS.to_owned()),
                nested: None,
            },
            status_message: None,
            status_detail: None,
        }),
        encrypted_assertion: None,
        assertion: Some(assertion),
    })
}
