use crate::models::object::Object;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;

pub struct ForensicCaseTemplate;
impl ObjectTemplate for ForensicCaseTemplate {
    fn name(&self) -> &'static str { "forensic-case" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct ForensicEvidenceTemplate;
impl ObjectTemplate for ForensicEvidenceTemplate {
    fn name(&self) -> &'static str { "forensic-evidence" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct LegalEntityTemplate;
impl ObjectTemplate for LegalEntityTemplate {
    fn name(&self) -> &'static str { "legal-entity" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct PassiveSshTemplate;
impl ObjectTemplate for PassiveSshTemplate {
    fn name(&self) -> &'static str { "passive-ssh" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct PcapMetadataTemplate;
impl ObjectTemplate for PcapMetadataTemplate {
    fn name(&self) -> &'static str { "pcap-metadata" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct PeSectionTemplate;
impl ObjectTemplate for PeSectionTemplate {
    fn name(&self) -> &'static str { "pe-section" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct RegexpTemplate;
impl ObjectTemplate for RegexpTemplate {
    fn name(&self) -> &'static str { "regexp" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct RtirTemplate;
impl ObjectTemplate for RtirTemplate {
    fn name(&self) -> &'static str { "rtir" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}
