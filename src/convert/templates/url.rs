use crate::models::object::Object;
use crate::models::attribute::Attribute;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;
use stix_rs::observables::url::Url;

pub struct UrlTemplate;

impl ObjectTemplate for UrlTemplate {
    fn name(&self) -> &'static str { "url" }

    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = Url::builder();
        for attr in &obj.attributes {
            if attr.r#type == "url" {
                builder = builder.value(attr.value.clone());
            }
        }
        Some(StixObjectEnum::Url(builder.build()))
    }

    fn from_stix(&self, stix: &StixObjectEnum) -> Option<Object> {
        if let StixObjectEnum::Url(u) = stix {
            let mut obj = Object {
                name: "url".to_string(),
                meta_category: "network".to_string(),
                ..Default::default()
            };
            obj.attributes.push(Attribute {
                r#type: "url".to_string(),
                value: u.value.clone(),
                ..Default::default()
            });
            return Some(obj);
        }
        None
    }
}
