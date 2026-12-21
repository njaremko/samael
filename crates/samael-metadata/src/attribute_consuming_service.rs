use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, Event};
use samael_core::attribute::AttributeValue;
use samael_core::impl_xml_struct_deserialize;
use samael_core::ns::ATTRNAME_FORMAT_BASIC;
use samael_core::traits::{
    ToXml, XmlWriteError, XmlWriter, is_valid_xml_name, push_opt_attr, push_opt_bool_attr,
    push_xml_attr, trim_xml_ws, write_all,
};

use crate::LocalizedName;
use crate::localized::write_localized_names;

const NAME: &str = "md:AttributeConsumingService";

/// SAML 2.0 `<md:AttributeConsumingService>` element describing a service and its requested attributes.
///
/// [`ToXml`] requires at least one service name and one requested attribute. Each service
/// name and description must have a nonblank `xml:lang`. Basic-format requested attributes
/// must have a valid XML `Name`.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AttributeConsumingService {
    /// Unique non-negative index identifying this service (`index`).
    pub index: u16,
    /// Optional flag indicating whether this service is the default (`isDefault`).
    pub is_default: Option<bool>,
    /// Localized names for the service (`<md:ServiceName>`).
    pub service_names: Vec<LocalizedName>,
    /// Localized descriptions of the service (`<md:ServiceDescription>`).
    pub service_descriptions: Vec<LocalizedName>,
    /// Attributes requested by this service (`<md:RequestedAttribute>`).
    pub requested_attributes: Vec<RequestedAttribute>,
}

impl_xml_struct_deserialize! {
    for AttributeConsumingService (
        "an AttributeConsumingService attribute or child element",
        "a SAML2 AttributeConsumingService element"
    ) {
        req {
            "@index" => index,
        }
        opt {
            "@isDefault" => is_default,
        }
        vec {
            "ServiceName" => service_names,
            "ServiceDescription" => service_descriptions,
            "RequestedAttribute" => requested_attributes,
        }
    }
}

impl ToXml for AttributeConsumingService {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if self.service_names.is_empty() || self.requested_attributes.is_empty() {
            return Err(XmlWriteError::UnsupportedContent(
                "md:AttributeConsumingService requires ServiceName and RequestedAttribute",
            ));
        }
        let mut root = BytesStart::new(NAME);
        push_xml_attr(&mut root, "index", &self.index.to_string());
        push_opt_bool_attr(&mut root, "isDefault", self.is_default);
        writer.write_event(Event::Start(root))?;

        write_localized_names(writer, "md:ServiceName", &self.service_names)?;
        write_localized_names(writer, "md:ServiceDescription", &self.service_descriptions)?;
        write_all(writer, &self.requested_attributes)?;

        writer.write_event(Event::End(BytesEnd::new(NAME)))?;
        Ok(())
    }
}

const REQUESTED_ATTRIBUTE_NAME: &str = "md:RequestedAttribute";

/// SAML 2.0 `<md:RequestedAttribute>` element identifying an attribute requested by a service.
///
/// [`ToXml`] returns [`XmlWriteError::UnsupportedContent`] when `name_format` is the SAML 2.0
/// basic format (`urn:oasis:names:tc:SAML:2.0:attrname-format:basic`) and `name` is not a valid
/// XML `Name`.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct RequestedAttribute {
    /// Optional human-readable attribute name (`FriendlyName`).
    pub friendly_name: Option<String>,
    /// Attribute identifier (`Name`).
    pub name: String,
    /// Optional URI classifying the format of `Name` (`NameFormat`).
    pub name_format: Option<String>,
    /// Optional requested or constrained attribute values (`<saml2:AttributeValue>`).
    pub values: Vec<AttributeValue>,
    /// Optional flag indicating whether the attribute is required by the service (`isRequired`).
    pub is_required: Option<bool>,
}

impl_xml_struct_deserialize! {
    for RequestedAttribute (
        "a RequestedAttribute attribute or child element",
        "a SAML2 RequestedAttribute element"
    ) {
        req {
            "@Name" => name,
        }
        opt {
            "@FriendlyName" => friendly_name,
            "@NameFormat" => name_format,
            "@isRequired" => is_required,
        }
        vec {
            "AttributeValue" => values,
        }
    }
}

impl ToXml for RequestedAttribute {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if self.name_format.as_deref().map(trim_xml_ws) == Some(ATTRNAME_FORMAT_BASIC)
            && !is_valid_xml_name(&self.name)
        {
            return Err(XmlWriteError::UnsupportedContent(
                "basic-format RequestedAttribute Name must be a valid XML Name",
            ));
        }
        let mut root = BytesStart::new(REQUESTED_ATTRIBUTE_NAME);
        push_xml_attr(&mut root, "Name", &self.name);
        push_opt_attr(&mut root, "NameFormat", self.name_format.as_deref());
        push_opt_attr(&mut root, "FriendlyName", self.friendly_name.as_deref());
        push_opt_bool_attr(&mut root, "isRequired", self.is_required);
        writer.write_event(Event::Start(root))?;

        write_all(writer, &self.values)?;

        writer.write_event(Event::End(BytesEnd::new(REQUESTED_ATTRIBUTE_NAME)))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use samael_core::ns::{ATTRNAME_FORMAT_BASIC, SAML_METADATA_NS};
    use samael_core::traits::{ToXml, XmlWriteError, assert_strict_namespaces, deserialize_xml};

    use super::{AttributeConsumingService, RequestedAttribute};
    use crate::{assert_unsupported, assert_unsupported_before_write};

    fn service() -> AttributeConsumingService {
        deserialize_xml(
            r#"<AttributeConsumingService index="0">
            <ServiceName xml:lang="en">Example</ServiceName>
            <ServiceName xml:lang="en">Example Service</ServiceName>
            <ServiceDescription xml:lang="en">One</ServiceDescription>
            <ServiceDescription xml:lang="en">Two</ServiceDescription>
            <RequestedAttribute Name="mail"/>
        </AttributeConsumingService>"#,
        )
        .unwrap()
    }

    #[test]
    fn service_requires_names_and_attributes_before_start_tag() {
        let service = service();
        assert_unsupported_before_write(&AttributeConsumingService {
            service_names: vec![],
            ..service.clone()
        });
        assert_unsupported_before_write(&AttributeConsumingService {
            requested_attributes: vec![],
            ..service
        });
    }

    #[test]
    fn service_languages_are_required_but_may_repeat() {
        let mut service = service();
        let xml = service.to_xml().unwrap();
        assert_eq!(xml.matches(r#"<md:ServiceName xml:lang="en">"#).count(), 2);
        assert_eq!(
            xml.matches(r#"<md:ServiceDescription xml:lang="en">"#)
                .count(),
            2
        );
        service.service_names[1].lang = None;
        assert_unsupported(&service);
        service.service_names.pop();
        service.service_descriptions[1].lang = Some("".to_owned());
        assert_unsupported(&service);
    }

    #[test]
    fn basic_requested_attribute_requires_xml_name_before_writing() {
        let padded = format!(" \t{ATTRNAME_FORMAT_BASIC}\r\n");
        for format in [ATTRNAME_FORMAT_BASIC, &padded] {
            for name in ["1bad", "attr<1>"] {
                let attr = RequestedAttribute {
                    friendly_name: None,
                    name: name.to_owned(),
                    name_format: Some(format.to_owned()),
                    values: vec![],
                    is_required: None,
                };
                let mut bytes = Vec::new();
                assert!(matches!(
                    attr.to_writer(&mut bytes),
                    Err(XmlWriteError::UnsupportedContent(
                        "basic-format RequestedAttribute Name must be a valid XML Name"
                    ))
                ));
                assert!(bytes.is_empty());
            }
        }
        for (name, format) in [
            ("mail", Some(ATTRNAME_FORMAT_BASIC)),
            ("a:b", Some(ATTRNAME_FORMAT_BASIC)),
            ("1bad", None),
            (
                "1bad",
                Some("urn:oasis:names:tc:SAML:2.0:attrname-format:uri"),
            ),
        ] {
            let attr = RequestedAttribute {
                friendly_name: None,
                name: name.to_owned(),
                name_format: format.map(str::to_owned),
                values: vec![],
                is_required: None,
            };
            let xml = attr.to_xml().unwrap();
            let with_md = xml.replacen(' ', &format!(r#" xmlns:md="{SAML_METADATA_NS}" "#), 1);
            assert_strict_namespaces(&with_md);
            assert_eq!(
                deserialize_xml::<RequestedAttribute>(&with_md).unwrap(),
                attr
            );
        }
    }
}
