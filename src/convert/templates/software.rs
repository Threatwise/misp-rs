use crate::models::object::Object;
use crate::models::attribute::Attribute;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;
use stix_rs::observables::software::Software;

pub struct SoftwareTemplate;

impl ObjectTemplate for SoftwareTemplate {
    fn name(&self) -> &'static str { "software" }

    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = Software::builder();
        for attr in &obj.attributes {
            match attr.r#type.as_str() {
                "name" => { builder = builder.name(attr.value.clone()); },
                _ => {}
            }
        }
        Some(StixObjectEnum::Software(builder.build()))
    }

    fn from_stix(&self, stix: &StixObjectEnum) -> Option<Object> {
        if let StixObjectEnum::Software(s) = stix {
            if let Some(name) = &s.name {
                let mut obj = Object {
                    name: "software".to_string(),
                    meta_category: "artifact".to_string(),
                    ..Default::default()
                };
                obj.attributes.push(Attribute {
                    r#type: "name".to_string(),
                    value: name.clone(),
                    ..Default::default()
                });
                return Some(obj);
            }
        }
        None
    }
}
