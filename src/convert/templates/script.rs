use crate::models::object::Object;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;

pub struct ScriptTemplate;
impl ObjectTemplate for ScriptTemplate {
    fn name(&self) -> &'static str { "script" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct ShellCommandsTemplate;
impl ObjectTemplate for ShellCommandsTemplate {
    fn name(&self) -> &'static str { "shell-commands" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}
