use jiff::{SignedDuration, Timestamp};

use crate::attribute::{Attribute, AttributeValue};
use crate::crypto::{self, CertificateDer};
use crate::schema::{
    Assertion, AttributeStatement, AudienceRestriction, AuthnContext, AuthnContextClassRef,
    AuthnStatement, Conditions, Issuer, Response, Status, StatusCode, Subject, SubjectConfirmation,
    SubjectConfirmationData, SubjectNameID,
};
use crate::signature::{DigestAlgorithm, Signature, SignatureAlgorithm};

use super::error::Error;
use super::sp_extractor::RequiredAttribute;

/// Default SAML 1.1 `unspecified` NameID format URI (SAML 2.0 Core §8.3.1).
pub const DEFAULT_NAME_ID_FORMAT: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";

/// Default assertion and subject-confirmation validity lifetime (5 minutes).
pub const DEFAULT_RESPONSE_VALIDITY: SignedDuration = SignedDuration::from_secs(300);

const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const SUBJECT_CONFIRMATION_BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
const AUTHN_CONTEXT_UNSPECIFIED: &str = "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified";

/// Parameters for constructing a SAML 2.0 `AuthnResponse`.
#[derive(Clone, Copy, Debug)]
pub struct AuthnResponseParams<'a> {
    pub idp_x509_cert_der: &'a CertificateDer,
    pub subject_name_id: &'a str,
    pub subject_name_id_format: &'a str,
    pub audience: &'a str,
    pub acs_url: &'a str,
    pub issuer: &'a str,
    pub in_response_to_id: Option<&'a str>,
    pub attributes: &'a [ResponseAttribute<'a>],
    pub validity: SignedDuration,
    pub session_index: Option<&'a str>,
    pub session_not_on_or_after: Option<Timestamp>,
}

/// An attribute entry included in a SAML 2.0 `AttributeStatement`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseAttribute<'a> {
    pub required_attribute: RequiredAttribute,
    pub value: &'a str,
}

fn build_conditions(audience: &str, now: Timestamp, not_on_or_after: Timestamp) -> Conditions {
    Conditions {
        not_before: Some(now),
        not_on_or_after: Some(not_on_or_after),
        audience_restrictions: Some(vec![AudienceRestriction {
            audience: vec![audience.to_owned()],
        }]),
        one_time_use: None,
        proxy_restriction: None,
        ..Conditions::default()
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

fn build_attributes(formats_names_values: &[ResponseAttribute<'_>]) -> Vec<Attribute> {
    formats_names_values
        .iter()
        .map(|attr| Attribute {
            friendly_name: None,
            name: Some(attr.required_attribute.name.clone()),
            name_format: attr.required_attribute.format.clone(),
            values: vec![AttributeValue {
                attribute_type: Some("xs:string".to_string()),
                value: Some(attr.value.to_owned()),
            }],
        })
        .collect()
}

fn build_assertion(
    params: &AuthnResponseParams<'_>,
    issuer: Issuer,
    now: Timestamp,
    not_on_or_after: Timestamp,
) -> Result<Assertion, Error> {
    let assertion_id = crypto::gen_saml_assertion_id()?;

    // SAML 2.0 Core XSD §2.7.3 requires at least one Attribute inside AttributeStatement.
    let attribute_statements = if params.attributes.is_empty() {
        None
    } else {
        Some(vec![AttributeStatement {
            attributes: build_attributes(params.attributes),
        }])
    };

    Ok(Assertion {
        id: assertion_id,
        issue_instant: now,
        version: "2.0".to_string(),
        issuer,
        signature: None,
        subject: Some(Subject {
            name_id: Some(SubjectNameID {
                format: Some(params.subject_name_id_format.to_owned()),
                value: params.subject_name_id.to_owned(),
            }),
            subject_confirmations: Some(vec![SubjectConfirmation {
                method: Some(SUBJECT_CONFIRMATION_BEARER.to_string()),
                name_id: None,
                subject_confirmation_data: Some(SubjectConfirmationData {
                    not_before: None,
                    not_on_or_after: Some(not_on_or_after),
                    recipient: Some(params.acs_url.to_owned()),
                    in_response_to: params.in_response_to_id.map(str::to_owned),
                    address: None,
                    content: None,
                }),
            }]),
        }),
        conditions: Some(build_conditions(params.audience, now, not_on_or_after)),
        authn_statements: Some(vec![build_authn_statement(
            AUTHN_CONTEXT_UNSPECIFIED,
            now,
            params.session_index,
            params.session_not_on_or_after,
        )]),
        attribute_statements,
    })
}

/// Builds an unsigned SAML 2.0 `Response` containing an enveloped `<ds:Signature>` template.
///
/// Uses a single `now` instant for `Response/@IssueInstant`, `Assertion/@IssueInstant`,
/// `AuthnStatement/@AuthnInstant`, and `Conditions/@NotBefore`.
pub fn build_response_template(
    params: &AuthnResponseParams<'_>,
    now: Timestamp,
    signature_algorithm: SignatureAlgorithm,
    digest_algorithm: DigestAlgorithm,
) -> Result<Response, Error> {
    if params.validity <= SignedDuration::ZERO {
        return Err(Error::InvalidConfiguration(
            "response validity duration must be strictly positive".to_string(),
        ));
    }

    let not_on_or_after = now.checked_add(params.validity).map_err(|err| {
        Error::InvalidConfiguration(format!("response validity overflows timestamp: {err}"))
    })?;

    let issuer = Issuer {
        value: Some(params.issuer.to_owned()),
        ..Default::default()
    };

    let response_id = crypto::gen_saml_response_id()?;
    let assertion = build_assertion(params, issuer.clone(), now, not_on_or_after)?;

    Ok(Response {
        id: response_id.clone(),
        in_response_to: params.in_response_to_id.map(str::to_owned),
        version: "2.0".to_string(),
        issue_instant: now,
        destination: Some(params.acs_url.to_owned()),
        consent: None,
        issuer: Some(issuer),
        signature: Some(Signature::template_with_algorithms(
            &response_id,
            params.idp_x509_cert_der,
            signature_algorithm,
            digest_algorithm,
        )),
        status: Some(Status {
            status_code: {
                let mut code = StatusCode::default();
                code.value = Some(STATUS_SUCCESS.to_string());
                code
            },
            status_message: None,
            status_detail: None,
        }),
        encrypted_assertion: None,
        assertion: Some(assertion),
    })
}
