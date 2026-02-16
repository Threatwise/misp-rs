use crate::models::object::Object;
use crate::models::attribute::Attribute;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;
use stix_rs::observables::network_traffic::NetworkTraffic;

pub struct IpPortTemplate;

impl ObjectTemplate for IpPortTemplate {
    fn name(&self) -> &'static str { "ip-port" }

    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = NetworkTraffic::builder();
        for attr in &obj.attributes {
            match attr.r#type.as_str() {
                "ip" | "dst-ip" => { /* In real STIX this would be a reference to an IPv4/6 address */ },
                "port" | "dst-port" => { if let Ok(p) = attr.value.parse::<u16>() { builder = builder.dst_port(p); } },
                _ => {}
            }
        }
        Some(StixObjectEnum::NetworkTraffic(builder.build()))
    }

    fn from_stix(&self, stix: &StixObjectEnum) -> Option<Object> {
        if let StixObjectEnum::NetworkTraffic(nt) = stix {
            let mut obj = Object {
                name: "ip-port".to_string(),
                meta_category: "network".to_string(),
                ..Default::default()
            };
            if let Some(port) = nt.dst_port {
                obj.attributes.push(Attribute {
                    r#type: "port".to_string(),
                    value: port.to_string(),
                    ..Default::default()
                });
            }
            return Some(obj);
        }
        None
    }
}
