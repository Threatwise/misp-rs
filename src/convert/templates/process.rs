use crate::models::object::Object;
use crate::models::attribute::Attribute;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;
use stix_rs::observables::process::Process;

pub struct ProcessTemplate;

impl ObjectTemplate for ProcessTemplate {
    fn name(&self) -> &'static str { "process" }

    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = Process::builder();
        for attr in &obj.attributes {
            match attr.r#type.as_str() {
                "name" => { builder = builder.name(attr.value.clone()); },
                "pid" => { if let Ok(p) = attr.value.parse::<u32>() { builder = builder.pid(p); } },
                "command-line" => { builder = builder.command_line(attr.value.clone()); },
                _ => {}
            }
        }
        Some(StixObjectEnum::Process(builder.build()))
    }

    fn from_stix(&self, stix: &StixObjectEnum) -> Option<Object> {
        if let StixObjectEnum::Process(p) = stix {
            let mut obj = Object {
                name: "process".to_string(),
                meta_category: "misc".to_string(),
                ..Default::default()
            };

            if let Some(name) = &p.name {
                obj.attributes.push(Attribute {
                    r#type: "name".to_string(),
                    value: name.clone(),
                    ..Default::default()
                });
            }

            if let Some(pid) = p.pid {
                obj.attributes.push(Attribute {
                    r#type: "pid".to_string(),
                    value: pid.to_string(),
                    ..Default::default()
                });
            }

            if let Some(cmd) = &p.command_line {
                obj.attributes.push(Attribute {
                    r#type: "command-line".to_string(),
                    value: cmd.clone(),
                    ..Default::default()
                });
            }
            return Some(obj);
        }
        None
    }
}
