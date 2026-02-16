use crate::models::object::Object;
use crate::models::attribute::Attribute;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;
use stix_rs::observables::network_traffic::NetworkTraffic;

pub struct HttpRequestTemplate;

impl ObjectTemplate for HttpRequestTemplate {
    fn name(&self) -> &'static str { "http-request" }

    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = NetworkTraffic::builder();
        for attr in &obj.attributes {
            builder = match attr.r#type.as_str() {
                "method" => builder.property("x_misp_method", attr.value.clone()),
                "user-agent" => builder.property("x_misp_user_agent", attr.value.clone()),
                "url" => builder.property("x_misp_url", attr.value.clone()),
                _ => builder,
            };
        }
        Some(StixObjectEnum::NetworkTraffic(builder.build()))
    }

    fn from_stix(&self, stix: &StixObjectEnum) -> Option<Object> {
        if let StixObjectEnum::NetworkTraffic(nt) = stix {
            if nt.custom_properties.contains_key("x_misp_method") {
                let mut obj = Object {
                    name: "http-request".to_string(),
                    meta_category: "network".to_string(),
                    ..Default::default()
                };
                for (key, val) in &nt.custom_properties {
                    let misp_type = match key.as_str() {
                        "x_misp_method" => "method",
                        "x_misp_user_agent" => "user-agent",
                        "x_misp_url" => "url",
                        _ => continue,
                    };
                    if let Some(s) = val.as_str() {
                        obj.attributes.push(Attribute { r#type: misp_type.to_string(), value: s.to_string(), ..Default::default() });
                    }
                }
                return Some(obj);
            }
        }
        None
    }
}

pub struct CookieTemplate;
impl ObjectTemplate for CookieTemplate {
    fn name(&self) -> &'static str { "cookie" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct HttpResponseTemplate;
impl ObjectTemplate for HttpResponseTemplate {
    fn name(&self) -> &'static str { "http-response" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}
