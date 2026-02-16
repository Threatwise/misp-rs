use crate::models::object::Object;
use crate::models::attribute::Attribute;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;
use stix_rs::observables::autonomous_system::AutonomousSystem;

pub struct AsnTemplate;

impl ObjectTemplate for AsnTemplate {
    fn name(&self) -> &'static str { "asn" }

    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = AutonomousSystem::builder();
        for attr in &obj.attributes {
            if attr.r#type == "asn" {
                if let Ok(n) = attr.value.trim_start_matches("AS").parse::<u32>() {
                    builder = builder.number(n);
                }
            }
        }
        Some(StixObjectEnum::AutonomousSystem(builder.build()))
    }

    fn from_stix(&self, stix: &StixObjectEnum) -> Option<Object> {
        if let StixObjectEnum::AutonomousSystem(asn) = stix {
            let mut obj = Object {
                name: "asn".to_string(),
                meta_category: "network".to_string(),
                ..Default::default()
            };
            obj.attributes.push(Attribute {
                r#type: "asn".to_string(),
                value: format!("AS{}", asn.number.unwrap_or_default()),
                ..Default::default()
            });
            return Some(obj);
        }
        None
    }
}
