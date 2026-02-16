use crate::models::object::Object;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;
use stix_rs::observables::directory::Directory;

pub struct DirectoryTemplate;
impl ObjectTemplate for DirectoryTemplate {
    fn name(&self) -> &'static str { "directory" }
    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = Directory::builder();
        for attr in &obj.attributes {
            if attr.r#type == "path" { builder = builder.path(attr.value.clone()); }
        }
        Some(StixObjectEnum::Directory(builder.build()))
    }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

// Database doesn't have a direct STIX observable in 2.1, so we'll skip or use custom
