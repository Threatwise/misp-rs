use crate::models::object::Object;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;

pub struct DeviceTemplate;
impl ObjectTemplate for DeviceTemplate {
    fn name(&self) -> &'static str { "device" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct PhoneTemplate;
impl ObjectTemplate for PhoneTemplate {
    fn name(&self) -> &'static str { "phone" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}
