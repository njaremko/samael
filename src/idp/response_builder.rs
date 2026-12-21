use jiff::{SignedDuration, Timestamp};
use samael_core::attribute::{Attribute, AttributeValue};
use samael_core::ns::{
    ATTRNAME_FORMAT_BASIC, MAX_NAME_ID_CHARS, NAMEID_FORMAT_ENCRYPTED, NAMEID_FORMAT_ENTITY,
    NAMEID_FORMAT_PERSISTENT, NAMEID_FORMAT_TRANSIENT, SAML_STATUS_SUCCESS,
    SUBJECT_CONFIRMATION_METHOD_BEARER,
};
use samael_core::timing::truncate_millis;
use samael_core::traits::{is_valid_ncname, is_valid_xml_name, trim_xml_ws};
use samael_core::url::{is_valid_absolute_uri, validate_http_endpoint_url};
use samael_crypto::{
    EntropySource, SigningCredentials, gen_saml_assertion_id_with_rng,
    gen_saml_response_id_with_rng,
};
use samael_metadata::NameIdFormat;
use samael_schema::{
    Assertion, AttributeStatement, AudienceRestriction, AuthnContext, AuthnContextComparison,
    AuthnContextRefs, AuthnStatement, Conditions, Issuer, NameId, NameIdPolicy, Response, Status,
    StatusCode, Subject, SubjectConfirmation, SubjectConfirmationData,
};

use crate::ext::build_signature_template;

use super::error::Error;
use super::sp_metadata::{RequiredAttribute, SpMetadata};
use super::verified_request::ValidatedAuthnRequest;

/// Default SAML 1.1 `unspecified` NameID format URI (SAML 2.0 Core §8.3.1).
pub const DEFAULT_NAME_ID_FORMAT: &str = NameIdFormat::Unspecified.uri();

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

    /// Creates a single-valued attribute copying the name, format and friendly name from a
    /// [`RequiredAttribute`] declared in SP metadata.
    #[must_use]
    pub fn from_required(attr: &'a RequiredAttribute, value: &'a str) -> Self {
        Self {
            name: attr.name.as_str(),
            format: attr.format.as_deref(),
            friendly_name: attr.friendly_name.as_deref(),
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

/// Elements to sign in a successful SAML response.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ResponseSigning {
    /// Sign the outer `Response` only (the default without SP metadata).
    #[default]
    Response,
    /// Sign only the `Assertion`, leaving the outer `Response` unsigned.
    Assertion,
    /// Sign the `Assertion` first, then sign the `Response` containing it.
    /// This satisfies `WantAssertionsSigned="true"` while preserving outer response
    /// signing for Web Browser SSO (Profiles §4.1.4.2).
    ResponseAndAssertion,
}

impl ResponseSigning {
    fn for_sp(wants_assertions_signed: bool) -> Self {
        if wants_assertions_signed {
            Self::ResponseAndAssertion
        } else {
            Self::Response
        }
    }
}

/// Parameters for constructing a SAML 2.0 `AuthnResponse`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct AuthnResponseParams<'a> {
    /// IdP entity ID written to both `Issuer` elements (1 to 1,024 characters after trimming).
    pub issuer: &'a str,
    /// SP entity ID written to `AudienceRestriction` (1 to 1,024 characters after trimming).
    pub audience: &'a str,
    /// SP Assertion Consumer Service URL written to `Response/@Destination` and
    /// `SubjectConfirmationData/@Recipient` (must be a valid HTTP or HTTPS endpoint URL).
    pub acs_url: &'a str,
    /// Non-empty `NameID` value (preserved verbatim as `xs:string`). Persistent and transient IDs
    /// allow up to 256 characters; entity-format IDs allow up to 1,024 characters.
    pub subject_name_id: &'a str,
    /// Subject `NameID` `Format` URI; defaults to [`DEFAULT_NAME_ID_FORMAT`] (must be a non-empty
    /// absolute URI with a scheme, trimmed of XML whitespace).
    pub name_id_format: &'a str,
    /// `AuthnContextClassRef` URI written inside `AuthnStatement`; defaults to
    /// [`DEFAULT_AUTHN_CONTEXT_CLASS_REF`] (must be a non-empty absolute URI with a scheme,
    /// trimmed of XML whitespace).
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
    /// Time of authentication, defaulting to the issue instant. Must not be in the future.
    /// System-clock builders cap it at the millisecond-truncated issue instant; explicit-time
    /// builders preserve it exactly and reject values later than the supplied issue instant.
    pub authn_instant: Option<Timestamp>,
    /// Elements to sign. See [`Self::signing()`] for metadata defaults.
    pub signing: ResponseSigning,
    requested_name_id_policy: Option<&'a NameIdPolicy>,
    requested_subject: Option<&'a Subject>,
    exact_authn_context_refs: Option<&'a AuthnContextRefs>,
}

impl<'a> AuthnResponseParams<'a> {
    /// Creates parameters initialized with [`DEFAULT_NAME_ID_FORMAT`],
    /// [`DEFAULT_AUTHN_CONTEXT_CLASS_REF`], [`DEFAULT_RESPONSE_VALIDITY`], no attributes,
    /// `in_response_to: None`, and `signing: ResponseSigning::Response`.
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
            authn_instant: None,
            signing: ResponseSigning::Response,
            requested_name_id_policy: None,
            requested_subject: None,
            exact_authn_context_refs: None,
        }
    }

    /// Creates parameters pre-populated from a [`ValidatedAuthnRequest`], binding
    /// `audience` to `validated.sp_entity_id()`, `acs_url` to `validated.acs_url()`, and
    /// `in_response_to` to `validated.request_id()`. Signing defaults to both elements if
    /// `WantAssertionsSigned` was true at validation time, otherwise the response alone.
    ///
    /// Directly mutating `audience`, `acs_url`, or `in_response_to` (or calling
    /// [`Self::in_response_to`]) overrides the values bound from `validated`.
    ///
    /// The builder enforces a requested non-`unspecified` NameID format. It cannot issue
    /// an `EncryptedID` or honor an `SPNameQualifier`.
    ///
    /// If the request specifies a `Subject`, the returned `NameID` must strongly match the
    /// requested `NameID` (Core §§3.3.4, 3.4.1.4) unless `NameIDPolicy` requests a different
    /// specific format. In that cross-format case, the caller is still responsible for
    /// establishing that `subject_name_id` identifies the same principal as the requested
    /// `Subject/NameID` (SAML Core §3.4.1.4, Errata E75). In all cases (including cross-format
    /// requests), requests whose `Subject` lacks a plaintext `NameID` or specifies
    /// `NameQualifier`, `SPNameQualifier`, or `SPProvidedID` are rejected with
    /// [`Error::SubjectMismatch`].
    ///
    /// An exact comparison (including omitted `Comparison`) requires a matching class
    /// reference. The builder cannot satisfy exact declaration references (Core §3.3.2.2.1).
    /// The caller must enforce other comparisons according to local policy.
    ///
    /// Callers should verify that `validated.acs_binding()` matches the SAML binding they
    /// actually use to deliver the response (for example, `Binding::HttpPost.uri()`).
    #[must_use]
    pub fn for_request(
        issuer: &'a str,
        validated: &'a ValidatedAuthnRequest,
        subject_name_id: &'a str,
    ) -> Self {
        let mut params = Self::new(
            issuer,
            validated.sp_entity_id(),
            validated.acs_url(),
            subject_name_id,
        )
        .in_response_to(validated.request_id())
        .signing(ResponseSigning::for_sp(validated.wants_assertions_signed));
        params.requested_name_id_policy = validated.name_id_policy();
        params.requested_subject = validated.request().subject.as_ref();
        if let Some(context) = validated.requested_authn_context()
            && matches!(
                context.comparison,
                None | Some(AuthnContextComparison::Exact)
            )
        {
            params.exact_authn_context_refs = Some(context.refs());
        }
        params
    }

    /// Initializes IdP-initiated SSO from current SP metadata.
    pub fn for_sp(
        issuer: &'a str,
        sp: &'a SpMetadata,
        subject_name_id: &'a str,
    ) -> Result<Self, Error> {
        Self::for_sp_at(issuer, sp, subject_name_id, Timestamp::now())
    }

    /// Selects the SP audience, default HTTP-POST ACS and signing mode at `now` for
    /// IdP-initiated SSO. Leaves `InResponseTo` unset.
    pub fn for_sp_at(
        issuer: &'a str,
        sp: &'a SpMetadata,
        subject_name_id: &'a str,
        now: Timestamp,
    ) -> Result<Self, Error> {
        let acs = sp.acs_at(now)?;
        let signing = ResponseSigning::for_sp(sp.wants_assertions_signed_at(now)?);
        Ok(Self::new(
            issuer,
            sp.entity_id(),
            trim_xml_ws(&acs.location),
            subject_name_id,
        )
        .signing(signing))
    }

    /// Overrides the signing mode, including the metadata default of signing both
    /// elements for `WantAssertionsSigned="true"` and the response alone otherwise.
    #[must_use]
    pub const fn signing(mut self, signing: ResponseSigning) -> Self {
        self.signing = signing;
        self
    }

    /// Sets the original authentication time, for example when reusing an IdP session.
    #[must_use]
    pub const fn authn_instant(mut self, instant: Timestamp) -> Self {
        self.authn_instant = Some(instant);
        self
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

    pub(super) fn at_system_time(mut self, raw_now: Timestamp) -> Result<(Self, Timestamp), Error> {
        // Check the full clock sample before rounding down the issue instant.
        if self.authn_instant.is_some_and(|instant| instant > raw_now) {
            return Err(Error::AuthnInstantInFuture);
        }
        let issue_instant = truncate_millis(raw_now);
        self.authn_instant = self.authn_instant.map(|instant| instant.min(issue_instant));
        Ok((self, issue_instant))
    }

    fn validate_name_id(&self) -> Result<(), Error> {
        let format = self.name_id_format;
        assert!(format == trim_xml_ws(format) && is_valid_absolute_uri(format));
        let policy_format = if let Some(policy) = self.requested_name_id_policy {
            let requested = policy.format.as_deref().map(trim_xml_ws);
            // We emit only plaintext NameID and cannot authorize affiliations (Core §3.4.1.1, E15).
            if requested == Some(NAMEID_FORMAT_ENCRYPTED) || policy.sp_name_qualifier.is_some() {
                return Err(Error::NameIdPolicyMismatch);
            }
            let specific = requested.filter(|&f| f != DEFAULT_NAME_ID_FORMAT);
            if specific.is_some_and(|f| f != format) {
                return Err(Error::NameIdFormatMismatch);
            }
            specific
        } else {
            None
        };
        if let Some(subject) = self.requested_subject {
            let Some(req_nid) = subject.name_id.as_ref() else {
                return Err(Error::SubjectMismatch);
            };
            if req_nid.name_qualifier.is_some()
                || req_nid.sp_name_qualifier.is_some()
                || req_nid.sp_provided_id.is_some()
            {
                return Err(Error::SubjectMismatch);
            }
            let req_format = req_nid
                .format
                .as_deref()
                .map(trim_xml_ws)
                .unwrap_or(DEFAULT_NAME_ID_FORMAT);
            // Core §3.4.1.4 + Errata E75: a NameIDPolicy requesting a different specific format
            // permits a format/value change (verified above); otherwise enforce strong matching
            // (Core §3.3.4) against our unqualified NameID output.
            if !policy_format.is_some_and(|pf| pf != req_format)
                && (self.subject_name_id != req_nid.value || format != req_format)
            {
                return Err(Error::SubjectMismatch);
            }
        }
        if format == NAMEID_FORMAT_ENCRYPTED {
            return Err(Error::InvalidConfiguration(
                "encrypted NameID format requires EncryptedID, not a plaintext NameID".to_owned(),
            ));
        }
        if matches!(format, NAMEID_FORMAT_PERSISTENT | NAMEID_FORMAT_TRANSIENT)
            && self.subject_name_id.chars().count() > MAX_NAME_ID_CHARS
        {
            return Err(Error::InvalidConfiguration(format!(
                "persistent or transient NameID exceeds {MAX_NAME_ID_CHARS} characters"
            )));
        }
        if format == NAMEID_FORMAT_ENTITY {
            super::check_entity_id_length(self.subject_name_id)?;
        }
        Ok(())
    }
}

fn build_conditions(audience: &str, now: Timestamp, not_on_or_after: Timestamp) -> Conditions {
    Conditions {
        not_before: Some(now),
        not_on_or_after: Some(not_on_or_after),
        audience_restrictions: vec![AudienceRestriction {
            audiences: vec![audience.to_owned()],
        }],
        one_time_use: None,
        proxy_restriction: None,
        unknown_conditions: Vec::new(),
    }
}

fn build_authn_statement(
    class: &str,
    authn_instant: Timestamp,
    session_index: Option<&str>,
    session_not_on_or_after: Option<Timestamp>,
) -> AuthnStatement {
    AuthnStatement {
        authn_instant: Some(authn_instant),
        session_index: session_index.map(str::to_owned),
        session_not_on_or_after,
        subject_locality: None,
        authn_context: Some(AuthnContext {
            authn_context_class_ref: Some(class.to_owned()),
            ..AuthnContext::default()
        }),
    }
}

fn build_attributes(attributes: &[ResponseAttribute<'_>]) -> Vec<Attribute> {
    attributes
        .iter()
        .map(|attr| Attribute {
            friendly_name: attr.friendly_name.map(str::to_owned),
            name: attr.name.to_owned(),
            name_format: attr.format.map(|f| trim_xml_ws(f).to_owned()),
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
                method: SUBJECT_CONFIRMATION_METHOD_BEARER.to_owned(),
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
            params.authn_instant.unwrap_or(now),
            params.session_index,
            params.session_not_on_or_after,
        )],
        attribute_statements,
    })
}

/// Builds the response and all selected signature templates before serialization.
pub(crate) fn build_response_template(
    params: &AuthnResponseParams<'_>,
    credentials: &SigningCredentials,
    now: Timestamp,
    rng: &mut dyn EntropySource,
) -> Result<Response, Error> {
    validate_http_endpoint_url(params.acs_url)
        .map_err(|err| Error::InvalidConfiguration(format!("invalid response ACS URL: {err}")))?;
    let params = AuthnResponseParams {
        issuer: trim_xml_ws(params.issuer),
        audience: trim_xml_ws(params.audience),
        name_id_format: trim_xml_ws(params.name_id_format),
        authn_context_class_ref: trim_xml_ws(params.authn_context_class_ref),
        ..*params
    };
    for (field, value) in [
        ("issuer", Some(params.issuer)),
        ("audience", Some(params.audience)),
        ("subject_name_id", Some(trim_xml_ws(params.subject_name_id))),
        ("name_id_format", Some(params.name_id_format)),
        (
            "authn_context_class_ref",
            Some(params.authn_context_class_ref),
        ),
        ("in_response_to", params.in_response_to.map(trim_xml_ws)),
        ("session_index", params.session_index.map(trim_xml_ws)),
    ] {
        if value.is_some_and(str::is_empty) {
            return Err(Error::InvalidConfiguration(format!(
                "response {field} must not be empty"
            )));
        }
    }
    if !is_valid_absolute_uri(params.name_id_format) {
        return Err(Error::InvalidConfiguration(format!(
            "response name_id_format must be an absolute URI: {}",
            params.name_id_format
        )));
    }
    if !is_valid_absolute_uri(params.authn_context_class_ref) {
        return Err(Error::InvalidConfiguration(format!(
            "response authn_context_class_ref must be an absolute URI: {}",
            params.authn_context_class_ref
        )));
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
        if trim_xml_ws(attr.name()).is_empty() {
            return Err(Error::InvalidConfiguration(
                "response attribute name must not be empty".to_owned(),
            ));
        }
        if let Some(raw_format) = attr.format() {
            let format = trim_xml_ws(raw_format);
            if format.is_empty() {
                return Err(Error::InvalidConfiguration(
                    "response attribute format must not be empty".to_owned(),
                ));
            }
            if !is_valid_absolute_uri(format) {
                return Err(Error::InvalidConfiguration(format!(
                    "response attribute format must be an absolute URI: {format}"
                )));
            }
            if format == ATTRNAME_FORMAT_BASIC && !is_valid_xml_name(attr.name()) {
                return Err(Error::InvalidConfiguration(format!(
                    "basic-format response attribute name must be a valid XML Name: {}",
                    attr.name()
                )));
            }
        }
        if attr
            .friendly_name()
            .is_some_and(|s| trim_xml_ws(s).is_empty())
        {
            return Err(Error::InvalidConfiguration(
                "response attribute friendly_name must not be empty".to_owned(),
            ));
        }
    }
    if params.authn_instant.is_some_and(|instant| instant > now) {
        return Err(Error::AuthnInstantInFuture);
    }
    super::check_entity_id_length(params.issuer)?;
    super::check_entity_id_length(params.audience)?;
    params.validate_name_id()?;
    if let Some(refs) = params.exact_authn_context_refs {
        let AuthnContextRefs::ClassRefs(classes) = refs else {
            return Err(Error::AuthnContextMismatch);
        };
        if !classes
            .iter()
            .any(|requested| trim_xml_ws(requested) == params.authn_context_class_ref)
        {
            return Err(Error::AuthnContextMismatch);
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
    let mut assertion = build_assertion(&params, issuer.clone(), now, not_on_or_after, rng)?;
    if matches!(
        params.signing,
        ResponseSigning::Assertion | ResponseSigning::ResponseAndAssertion
    ) {
        assertion.signature = Some(build_signature_template(&assertion.id, credentials));
    }
    let signature = matches!(
        params.signing,
        ResponseSigning::Response | ResponseSigning::ResponseAndAssertion
    )
    .then(|| build_signature_template(&response_id, credentials));

    Ok(Response {
        id: response_id,
        in_response_to: params.in_response_to.map(str::to_owned),
        version: "2.0".to_owned(),
        issue_instant: now,
        destination: Some(params.acs_url.to_owned()),
        consent: None,
        issuer: Some(issuer),
        signature,
        status: Status {
            status_code: StatusCode {
                value: SAML_STATUS_SUCCESS.to_owned(),
                nested: None,
            },
            status_message: None,
            status_detail: None,
        },
        encrypted_assertion: None,
        assertion: Some(assertion),
    })
}
