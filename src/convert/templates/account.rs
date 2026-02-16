use crate::models::object::Object;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;
use stix_rs::observables::user_account::UserAccount;

pub struct FacebookAccountTemplate;
impl ObjectTemplate for FacebookAccountTemplate {
    fn name(&self) -> &'static str { "facebook-account" }
    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = UserAccount::builder();
        for attr in &obj.attributes {
            if attr.r#type == "account-id" { builder = builder.user_id(attr.value.clone()); }
        }
        Some(StixObjectEnum::UserAccount(builder.build()))
    }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct TwitterAccountTemplate;
impl ObjectTemplate for TwitterAccountTemplate {
    fn name(&self) -> &'static str { "twitter-account" }
    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = UserAccount::builder();
        for attr in &obj.attributes {
            if attr.r#type == "account-id" { builder = builder.user_id(attr.value.clone()); }
        }
        Some(StixObjectEnum::UserAccount(builder.build()))
    }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct TelegramAccountTemplate;
impl ObjectTemplate for TelegramAccountTemplate {
    fn name(&self) -> &'static str { "telegram-account" }
    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = UserAccount::builder();
        for attr in &obj.attributes {
            if attr.r#type == "account-id" { builder = builder.user_id(attr.value.clone()); }
        }
        Some(StixObjectEnum::UserAccount(builder.build()))
    }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct GithubUserTemplate;
impl ObjectTemplate for GithubUserTemplate {
    fn name(&self) -> &'static str { "github-user" }
    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = UserAccount::builder();
        for attr in &obj.attributes {
            if attr.r#type == "user-handle" { builder = builder.account_login(attr.value.clone()); }
        }
        Some(StixObjectEnum::UserAccount(builder.build()))
    }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}
