use crate::models::object::Object;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;
use stix_rs::Identity;
use stix_rs::vocab::IdentityClass;

pub struct OrganizationTemplate;
impl ObjectTemplate for OrganizationTemplate {
    fn name(&self) -> &'static str { "organization" }
    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = Identity::builder();
        builder = builder.identity_class(IdentityClass::Organization);
        for attr in &obj.attributes {
            if attr.r#type == "name" { builder = builder.name(attr.value.clone()); }
        }
        Some(StixObjectEnum::Identity(builder.build().ok()?))
    }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct PersonTemplate;
impl ObjectTemplate for PersonTemplate {
    fn name(&self) -> &'static str { "person" }
    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = Identity::builder();
        builder = builder.identity_class(IdentityClass::Individual);
        for attr in &obj.attributes {
            if attr.r#type == "name" { builder = builder.name(attr.value.clone()); }
        }
        Some(StixObjectEnum::Identity(builder.build().ok()?))
    }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct EmployeeTemplate;
impl ObjectTemplate for EmployeeTemplate {
    fn name(&self) -> &'static str { "employee" }
    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = Identity::builder();
        builder = builder.identity_class(IdentityClass::Individual);
        for attr in &obj.attributes {
            if attr.r#type == "full-name" { builder = builder.name(attr.value.clone()); }
        }
        Some(StixObjectEnum::Identity(builder.build().ok()?))
    }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct TargetSystemTemplate;
impl ObjectTemplate for TargetSystemTemplate {
    fn name(&self) -> &'static str { "target-system" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}
