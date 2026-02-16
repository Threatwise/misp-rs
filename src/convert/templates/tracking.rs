use crate::models::object::Object;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;

pub struct PostalAddressTemplate;
impl ObjectTemplate for PostalAddressTemplate {
    fn name(&self) -> &'static str { "postal-address" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct RealEstateTemplate;
impl ObjectTemplate for RealEstateTemplate {
    fn name(&self) -> &'static str { "real-estate" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct TrackingIdTemplate;
impl ObjectTemplate for TrackingIdTemplate {
    fn name(&self) -> &'static str { "tracking-id" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}
