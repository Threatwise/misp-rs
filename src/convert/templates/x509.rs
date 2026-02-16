use crate::models::object::Object;
use crate::models::attribute::Attribute;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;
use stix_rs::observables::x509_certificate::X509Certificate;

pub struct X509Template;

impl ObjectTemplate for X509Template {
    fn name(&self) -> &'static str { "x509" }

    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = X509Certificate::builder();
        for attr in &obj.attributes {
            match attr.r#type.as_str() {
                "issuer" => { builder = builder.issuer(attr.value.clone()); },
                "subject" => { builder = builder.subject(attr.value.clone()); },
                _ => {}
            }
        }
        Some(StixObjectEnum::X509Certificate(builder.build()))
    }

    fn from_stix(&self, stix: &StixObjectEnum) -> Option<Object> {
        if let StixObjectEnum::X509Certificate(cert) = stix {
            let mut obj = Object {
                name: "x509".to_string(),
                meta_category: "network".to_string(),
                ..Default::default()
            };
            if let Some(issuer) = &cert.issuer {
                obj.attributes.push(Attribute { r#type: "issuer".to_string(), value: issuer.clone(), ..Default::default() });
            }
            if let Some(subject) = &cert.subject {
                obj.attributes.push(Attribute { r#type: "subject".to_string(), value: subject.clone(), ..Default::default() });
            }
            return Some(obj);
        }
        None
    }
}
