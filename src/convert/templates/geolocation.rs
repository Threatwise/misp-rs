use crate::models::object::Object;

use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;

pub struct GeolocationTemplate;

impl ObjectTemplate for GeolocationTemplate {
    fn name(&self) -> &'static str { "geolocation" }

    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> {
        None
    }

    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> {
        None
    }
}
