use crate::models::object::Object;
use crate::models::attribute::Attribute;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;
use stix_rs::observables::user_account::UserAccount;

pub struct UserAccountTemplate;

impl ObjectTemplate for UserAccountTemplate {
    fn name(&self) -> &'static str { "user-account" }

    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = UserAccount::builder();
        for attr in &obj.attributes {
            match attr.r#type.as_str() {
                "username" => { builder = builder.account_login(attr.value.clone()); },
                "display-name" => { builder = builder.display_name(attr.value.clone()); },
                "user-id" => { builder = builder.user_id(attr.value.clone()); },
                _ => {}
            }
        }
        Some(StixObjectEnum::UserAccount(builder.build()))
    }

    fn from_stix(&self, stix: &StixObjectEnum) -> Option<Object> {
        if let StixObjectEnum::UserAccount(ua) = stix {
            let mut obj = Object {
                name: "user-account".to_string(),
                meta_category: "account".to_string(),
                ..Default::default()
            };
            if let Some(login) = &ua.account_login {
                obj.attributes.push(Attribute {
                    r#type: "username".to_string(),
                    value: login.clone(),
                    ..Default::default()
                });
            }
            if let Some(name) = &ua.display_name {
                obj.attributes.push(Attribute {
                    r#type: "display-name".to_string(),
                    value: name.clone(),
                    ..Default::default()
                });
            }
            return Some(obj);
        }
        None
    }
}
