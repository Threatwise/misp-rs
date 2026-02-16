use crate::models::object::Object;
use crate::models::attribute::Attribute;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;

pub struct WhoisTemplate;

impl ObjectTemplate for WhoisTemplate {
    fn name(&self) -> &'static str { "whois" }

    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> {
        None
    }

    fn from_stix(&self, stix: &StixObjectEnum) -> Option<Object> {
        if let StixObjectEnum::DomainName(d) = stix {
            let mut obj = Object {
                name: "whois".to_string(),
                meta_category: "network".to_string(),
                ..Default::default()
            };
            obj.attributes.push(Attribute {
                r#type: "domain".to_string(),
                value: d.value.clone(),
                ..Default::default()
            });
            return Some(obj);
        }
        None
    }
}
