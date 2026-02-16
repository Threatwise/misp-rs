use crate::models::object::Object;
use crate::models::attribute::Attribute;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;
use stix_rs::observables::windows_registry_key::WindowsRegistryKey;

pub struct RegistryKeyTemplate;

impl ObjectTemplate for RegistryKeyTemplate {
    fn name(&self) -> &'static str { "registry-key" }

    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = WindowsRegistryKey::builder();
        for attr in &obj.attributes {
            if attr.r#type == "regkey" || attr.r#type == "key" {
                builder = builder.key(attr.value.clone());
            }
        }
        Some(StixObjectEnum::WindowsRegistryKey(builder.build()))
    }

    fn from_stix(&self, stix: &StixObjectEnum) -> Option<Object> {
        if let StixObjectEnum::WindowsRegistryKey(reg) = stix {
            let mut obj = Object {
                name: "registry-key".to_string(),
                meta_category: "misc".to_string(),
                ..Default::default()
            };
            obj.attributes.push(Attribute {
                r#type: "regkey".to_string(),
                value: reg.key.clone().unwrap_or_default(),
                ..Default::default()
            });
            return Some(obj);
        }
        None
    }
}
