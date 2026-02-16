use crate::models::object::Object;

use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;

pub struct ArtifactTemplate;

impl ObjectTemplate for ArtifactTemplate {
    fn name(&self) -> &'static str { "artifact" }

    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> {
        None
    }

    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> {
        None
    }
}

pub struct PcapTemplate;
impl ObjectTemplate for PcapTemplate {
    fn name(&self) -> &'static str { "pcap" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}
