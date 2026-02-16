use crate::models::object::Object;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;

pub struct SandboxReportTemplate;
impl ObjectTemplate for SandboxReportTemplate {
    fn name(&self) -> &'static str { "sandbox-report" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> {
        None
    }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct ForensicsAnalysisTemplate;
impl ObjectTemplate for ForensicsAnalysisTemplate {
    fn name(&self) -> &'static str { "forensics-analysis" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}
