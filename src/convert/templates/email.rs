use crate::models::object::Object;
use crate::models::attribute::Attribute;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;
use stix_rs::observables::email_message::EmailMessage;

pub struct EmailTemplate;

impl ObjectTemplate for EmailTemplate {
    fn name(&self) -> &'static str { "email" }

    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = EmailMessage::builder();
        for attr in &obj.attributes {
            match attr.r#type.as_str() {
                "email-src" | "from" => { builder = builder.from(attr.value.clone()); },
                "email-subject" | "subject" => { builder = builder.subject(attr.value.clone()); },
                "email-body" | "body" => { builder = builder.body(attr.value.clone()); },
                _ => {}
            }
        }
        Some(StixObjectEnum::EmailMessage(builder.build()))
    }

    fn from_stix(&self, stix: &StixObjectEnum) -> Option<Object> {
        if let StixObjectEnum::EmailMessage(em) = stix {
            let mut obj = Object {
                name: "email".to_string(),
                meta_category: "network".to_string(),
                ..Default::default()
            };

            if let Some(from) = &em.from {
                obj.attributes.push(Attribute {
                    r#type: "email-src".to_string(),
                    value: from.clone(),
                    ..Default::default()
                });
            }

            if let Some(subject) = &em.subject {
                obj.attributes.push(Attribute {
                    r#type: "email-subject".to_string(),
                    value: subject.clone(),
                    ..Default::default()
                });
            }

            if let Some(body) = &em.body {
                obj.attributes.push(Attribute {
                    r#type: "email-body".to_string(),
                    value: body.clone(),
                    ..Default::default()
                });
            }
            return Some(obj);
        }
        None
    }
}
