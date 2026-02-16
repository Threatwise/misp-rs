use crate::models::object::Object;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;

pub struct DocumentTemplate;
impl ObjectTemplate for DocumentTemplate {
    fn name(&self) -> &'static str { "document" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct FaviconTemplate;
impl ObjectTemplate for FaviconTemplate {
    fn name(&self) -> &'static str { "favicon" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct ImageTemplate;
impl ObjectTemplate for ImageTemplate {
    fn name(&self) -> &'static str { "image" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}
