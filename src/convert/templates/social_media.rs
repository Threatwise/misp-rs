use crate::models::object::Object;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;
use stix_rs::observables::user_account::UserAccount;

pub struct SocialMediaUserTemplate;
impl ObjectTemplate for SocialMediaUserTemplate {
    fn name(&self) -> &'static str { "social-media-user" }
    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = UserAccount::builder();
        for attr in &obj.attributes {
            if attr.r#type == "username" { builder = builder.account_login(attr.value.clone()); }
        }
        Some(StixObjectEnum::UserAccount(builder.build()))
    }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}
