use crate::models::object::Object;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;

pub struct IntelligenceReportTemplate;
impl ObjectTemplate for IntelligenceReportTemplate {
    fn name(&self) -> &'static str { "intelligence-report" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct InternalReferenceTemplate;
impl ObjectTemplate for InternalReferenceTemplate {
    fn name(&self) -> &'static str { "internal-reference" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct IocTemplate;
impl ObjectTemplate for IocTemplate {
    fn name(&self) -> &'static str { "ioc" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct NewsAgencyTemplate;
impl ObjectTemplate for NewsAgencyTemplate {
    fn name(&self) -> &'static str { "news-agency" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct NewsMediaTemplate;
impl ObjectTemplate for NewsMediaTemplate {
    fn name(&self) -> &'static str { "news-media" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct ReportTemplate;
impl ObjectTemplate for ReportTemplate {
    fn name(&self) -> &'static str { "report" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct YaraTemplate;
impl ObjectTemplate for YaraTemplate {
    fn name(&self) -> &'static str { "yara" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}
