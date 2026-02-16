use crate::models::object::Object;
use crate::models::attribute::Attribute;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;
use stix_rs::observables::file::File;

pub struct PeTemplate;

impl ObjectTemplate for PeTemplate {
    fn name(&self) -> &'static str { "pe" }

    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = File::builder();
        
        for attr in &obj.attributes {
            match attr.r#type.as_str() {
                "original-filename" | "internal-filename" => { builder = builder.name(attr.value.clone()); },
                "imphash" => { builder = builder.property("x_misp_imphash", attr.value.clone()); },
                "impfuzzy" => { builder = builder.property("x_misp_impfuzzy", attr.value.clone()); },
                "compilation-timestamp" => { builder = builder.property("x_misp_compilation_timestamp", attr.value.clone()); },
                "type" => { builder = builder.property("x_misp_type", attr.value.clone()); },
                _ => {}
            }
        }
        
        Some(StixObjectEnum::File(builder.build()))
    }

    fn from_stix(&self, stix: &StixObjectEnum) -> Option<Object> {
        if let StixObjectEnum::File(f) = stix {
            // Very basic heuristic to check if it's a PE object
            if f.custom_properties.contains_key("x_misp_imphash") || f.custom_properties.contains_key("x_misp_type") {
                let mut obj = Object {
                    name: "pe".to_string(),
                    meta_category: "file".to_string(),
                    ..Default::default()
                };

                if let Some(name) = &f.name {
                    obj.attributes.push(Attribute {
                        r#type: "original-filename".to_string(),
                        value: name.clone(),
                        ..Default::default()
                    });
                }

                for (key, val) in &f.custom_properties {
                    let misp_type = match key.as_str() {
                        "x_misp_imphash" => "imphash",
                        "x_misp_impfuzzy" => "impfuzzy",
                        "x_misp_compilation_timestamp" => "compilation-timestamp",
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
