use crate::models::object::Object;
use crate::models::attribute::Attribute;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;

pub struct MutexTemplate;

impl ObjectTemplate for MutexTemplate {
    fn name(&self) -> &'static str { "mutex" }

    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> {
        None
    }

    fn from_stix(&self, stix: &StixObjectEnum) -> Option<Object> {
        if let StixObjectEnum::Mutex(m) = stix {
            if let Some(name) = &m.name {
                let mut obj = Object {
                    name: "mutex".to_string(),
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
