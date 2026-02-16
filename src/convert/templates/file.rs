use crate::models::object::Object;
use crate::models::attribute::Attribute;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;
use stix_rs::observables::file::File;
use std::collections::HashMap;

pub struct FileTemplate;

impl ObjectTemplate for FileTemplate {
    fn name(&self) -> &'static str { "file" }

    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = File::builder();
        let mut hashes = HashMap::new();
        
        for attr in &obj.attributes {
            match attr.r#type.as_str() {
                "filename" => { builder = builder.name(attr.value.clone()); },
                "md5" => { hashes.insert("MD5".to_string(), attr.value.clone()); },
                "sha1" => { hashes.insert("SHA-1".to_string(), attr.value.clone()); },
                "sha256" => { hashes.insert("SHA-256".to_string(), attr.value.clone()); },
                "size-in-bytes" => {
                    if let Ok(size) = attr.value.parse::<u64>() {
                        builder = builder.size(size);
                    }
                },
                _ => {}
            }
        }
        
        if !hashes.is_empty() {
            builder = builder.hashes(hashes);
        }
        
        Some(StixObjectEnum::File(builder.build()))
    }

    fn from_stix(&self, stix: &StixObjectEnum) -> Option<Object> {
        if let StixObjectEnum::File(f) = stix {
            let mut obj = Object {
                name: "file".to_string(),
                meta_category: "file".to_string(),
                ..Default::default()
            };

            if let Some(name) = &f.name {
                obj.attributes.push(Attribute {
                    r#type: "filename".to_string(),
                    value: name.clone(),
                    ..Default::default()
                });
            }

            if let Some(hashes) = &f.hashes {
                for (algo, value) in hashes {
                    let misp_type = match algo.to_lowercase().as_str() {
                        "md5" => "md5",
                        "sha-1" | "sha1" => "sha1",
                        "sha-256" | "sha256" => "sha256",
                        _ => continue,
                    };
                    obj.attributes.push(Attribute {
                        r#type: misp_type.to_string(),
                        value: value.clone(),
                        ..Default::default()
                    });
                }
            }
            return Some(obj);
        }
        None
    }
}
