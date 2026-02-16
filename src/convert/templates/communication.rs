use crate::models::object::Object;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;

pub struct CowrieTemplate;
impl ObjectTemplate for CowrieTemplate {
    fn name(&self) -> &'static str { "cowrie" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct DdosTemplate;
impl ObjectTemplate for DdosTemplate {
    fn name(&self) -> &'static str { "ddos" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct ShortMessageServiceTemplate;
impl ObjectTemplate for ShortMessageServiceTemplate {
    fn name(&self) -> &'static str { "short-message-service" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct Ss7AttackTemplate;
impl ObjectTemplate for Ss7AttackTemplate {
    fn name(&self) -> &'static str { "ss7-attack" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct DomainCrawledTemplate;
impl ObjectTemplate for DomainCrawledTemplate {
    fn name(&self) -> &'static str { "domain-crawled" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct NetworkSocketTemplate;
impl ObjectTemplate for NetworkSocketTemplate {
    fn name(&self) -> &'static str { "network-socket" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}
