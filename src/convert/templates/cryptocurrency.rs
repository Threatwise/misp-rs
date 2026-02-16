use crate::models::object::Object;

use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;

pub struct CryptocurrencyTemplate;

impl ObjectTemplate for CryptocurrencyTemplate {
    fn name(&self) -> &'static str { "cryptocurrency" }

    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> {
        None
    }

    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> {
        None
    }
}
