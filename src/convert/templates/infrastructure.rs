use crate::models::object::Object;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;

pub struct AilLeakTemplate;
impl ObjectTemplate for AilLeakTemplate {
    fn name(&self) -> &'static str { "ail-leak" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct AttackStepTemplate;
impl ObjectTemplate for AttackStepTemplate {
    fn name(&self) -> &'static str { "attack-step" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct AuthenticationFailureReportTemplate;
impl ObjectTemplate for AuthenticationFailureReportTemplate {
    fn name(&self) -> &'static str { "authentication-failure-report" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct AvSignatureTemplate;
impl ObjectTemplate for AvSignatureTemplate {
    fn name(&self) -> &'static str { "av-signature" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct BgpRankingTemplate;
impl ObjectTemplate for BgpRankingTemplate {
    fn name(&self) -> &'static str { "bgp-ranking" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct CapAlertTemplate;
impl ObjectTemplate for CapAlertTemplate {
    fn name(&self) -> &'static str { "cap-alert" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct CapInfoTemplate;
impl ObjectTemplate for CapInfoTemplate {
    fn name(&self) -> &'static str { "cap-info" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct CapResourceTemplate;
impl ObjectTemplate for CapResourceTemplate {
    fn name(&self) -> &'static str { "cap-resource" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}
