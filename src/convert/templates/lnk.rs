use crate::models::object::Object;

use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;

pub struct LnkTemplate;

impl ObjectTemplate for LnkTemplate {
    fn name(&self) -> &'static str { "lnk" }

    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> {
        None
    }

    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> {
        None
    }
}
