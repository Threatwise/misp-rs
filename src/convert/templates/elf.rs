use crate::models::object::Object;
use crate::models::attribute::Attribute;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;
use stix_rs::observables::file::File;

pub struct ElfTemplate;

impl ObjectTemplate for ElfTemplate {
    fn name(&self) -> &'static str { "elf" }

    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = File::builder();
        
        for attr in &obj.attributes {
            match attr.r#type.as_str() {
                "entrypoint-address" => { builder = builder.property("x_misp_entrypoint_address", attr.value.clone()); },
                "arch" => { builder = builder.property("x_misp_arch", attr.value.clone()); },
                "type" => { builder = builder.property("x_misp_type", attr.value.clone()); },
                _ => {}
            }
        }
        
        Some(StixObjectEnum::File(builder.build()))
    }

    fn from_stix(&self, stix: &StixObjectEnum) -> Option<Object> {
        if let StixObjectEnum::File(f) = stix {
            if f.custom_properties.contains_key("x_misp_arch") {
                let mut obj = Object {
                    name: "elf".to_string(),
                    meta_category: "file".to_string(),
                    ..Default::default()
                };

                for (key, val) in &f.custom_properties {
                    let misp_type = match key.as_str() {
                        "x_misp_entrypoint_address" => "entrypoint-address",
                        "x_misp_arch" => "arch",
                        "x_misp_type" => "type",
                        _ => continue,
                    };
                    if let Some(s) = val.as_str() {
                        obj.attributes.push(Attribute {
                            r#type: misp_type.to_string(),
                            value: s.to_string(),
                            ..Default::default()
                        });
                    }
                }
                return Some(obj);
            }
        }
        None
    }
}
