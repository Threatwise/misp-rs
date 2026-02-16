use crate::models::object::Object;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;
use stix_rs::observables::software::Software;

pub struct AndroidAppTemplate;
impl ObjectTemplate for AndroidAppTemplate {
    fn name(&self) -> &'static str { "android-app" }
    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = Software::builder();
        for attr in &obj.attributes {
            if attr.r#type == "package" { builder = builder.name(attr.value.clone()); }
        }
        Some(StixObjectEnum::Software(builder.build()))
    }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct IosAppTemplate;
impl ObjectTemplate for IosAppTemplate {
    fn name(&self) -> &'static str { "ios-app" }
    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = Software::builder();
        for attr in &obj.attributes {
            if attr.r#type == "bundle-id" { builder = builder.name(attr.value.clone()); }
        }
        Some(StixObjectEnum::Software(builder.build()))
    }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}
