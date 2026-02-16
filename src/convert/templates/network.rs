use crate::models::object::Object;
use crate::models::attribute::Attribute;
use crate::convert::templates::ObjectTemplate;
use stix_rs::StixObjectEnum;
use stix_rs::observables::network_traffic::NetworkTraffic;

pub struct NetworkConnectionTemplate;

impl ObjectTemplate for NetworkConnectionTemplate {
    fn name(&self) -> &'static str { "network-connection" }

    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = NetworkTraffic::builder();
        for attr in &obj.attributes {
            match attr.r#type.as_str() {
                "port-src" => { if let Ok(p) = attr.value.parse::<u16>() { builder = builder.src_port(p); } },
                "port-dst" => { if let Ok(p) = attr.value.parse::<u16>() { builder = builder.dst_port(p); } },
                "layer4-protocol" => { builder = builder.protocols(vec![attr.value.clone()]); },
                _ => {}
            }
        }
        Some(StixObjectEnum::NetworkTraffic(builder.build()))
    }

    fn from_stix(&self, stix: &StixObjectEnum) -> Option<Object> {
        if let StixObjectEnum::NetworkTraffic(nt) = stix {
            let mut obj = Object {
                name: "network-connection".to_string(),
                meta_category: "network".to_string(),
                ..Default::default()
            };

            if let Some(port) = nt.src_port {
                obj.attributes.push(Attribute {
                    r#type: "port-src".to_string(),
                    value: port.to_string(),
                    ..Default::default()
                });
            }

            if let Some(port) = nt.dst_port {
                obj.attributes.push(Attribute {
                    r#type: "port-dst".to_string(),
                    value: port.to_string(),
                    ..Default::default()
                });
            }

            if let Some(protocols) = &nt.protocols {
                for proto in protocols {
                    obj.attributes.push(Attribute {
                        r#type: "layer4-protocol".to_string(),
                        value: proto.clone(),
                        ..Default::default()
                    });
                }
            }
            return Some(obj);
        }
        None
    }
}

pub struct DomainIpTemplate;

impl ObjectTemplate for DomainIpTemplate {
    fn name(&self) -> &'static str { "domain-ip" }

    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        // MISP domain-ip usually maps to a Domain object in STIX
        // If it has multiple IPs, we'd ideally create relationships, 
        // but for now we'll return the Domain.
        for attr in &obj.attributes {
            if attr.r#type == "domain" {
                // In a real impl, we'd use a DomainBuilder
                // But let's stick to what we know exists
                return None; 
            }
        }
        None
    }

    fn from_stix(&self, stix: &StixObjectEnum) -> Option<Object> {
        match stix {
            StixObjectEnum::DomainName(d) => {
                let mut obj = Object {
                    name: "domain-ip".to_string(),
                    meta_category: "network".to_string(),
                    ..Default::default()
                };
                obj.attributes.push(Attribute {
                    r#type: "domain".to_string(),
                    value: d.value.clone(),
                    ..Default::default()
                });
                Some(obj)
            }
            _ => None
        }
    }
}

pub struct AsTemplate;
impl ObjectTemplate for AsTemplate {
    fn name(&self) -> &'static str { "as" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> {
        // Mapping to Autonomous System observable if available in stix_rs
        None
    }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct NetflowTemplate;
impl ObjectTemplate for NetflowTemplate {
    fn name(&self) -> &'static str { "netflow" }
    fn to_stix(&self, obj: &Object) -> Option<StixObjectEnum> {
        let mut builder = NetworkTraffic::builder();
        for attr in &obj.attributes {
            match attr.r#type.as_str() {
                "ip-src" => { builder = builder.property("x_misp_ip_src", attr.value.clone()); },
                "ip-dst" => { builder = builder.property("x_misp_ip_dst", attr.value.clone()); },
                _ => {}
            }
        }
        Some(StixObjectEnum::NetworkTraffic(builder.build()))
    }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct PassiveDnsTemplate;
impl ObjectTemplate for PassiveDnsTemplate {
    fn name(&self) -> &'static str { "passive-dns" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct SuricataTemplate;
impl ObjectTemplate for SuricataTemplate {
    fn name(&self) -> &'static str { "suricata" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct Fail2banTemplate;
impl ObjectTemplate for Fail2banTemplate {
    fn name(&self) -> &'static str { "fail2ban" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct HasshMd5Template;
impl ObjectTemplate for HasshMd5Template {
    fn name(&self) -> &'static str { "hassh-md5" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct Ja3Template;
impl ObjectTemplate for Ja3Template {
    fn name(&self) -> &'static str { "ja3" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}

pub struct JarmTemplate;
impl ObjectTemplate for JarmTemplate {
    fn name(&self) -> &'static str { "jarm" }
    fn to_stix(&self, _obj: &Object) -> Option<StixObjectEnum> { None }
    fn from_stix(&self, _stix: &StixObjectEnum) -> Option<Object> { None }
}
