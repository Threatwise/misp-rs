pub mod pattern;
pub mod templates;

pub use pattern::parse_stix_pattern;

use crate::models::attribute::Attribute;
use crate::models::event::Event;
use crate::models::object::{Object, ObjectReference};
use crate::errors::{ConversionError, ConversionResult, ConversionFailure};
use stix_rs::objects::Indicator;
use stix_rs::{AttackPattern, Vulnerability, Campaign, ThreatActor, Infrastructure, Location, Identity};
use stix_rs::Relationship as StixRelationship;
use stix_rs::bundle::Bundle;
use stix_rs::StixObjectEnum;
use stix_rs::vocab::IndicatorPatternType;
use chrono::{Utc, DateTime};

pub trait ToMisp {
    fn to_misp_event(&self) -> ConversionResult<Event>;
}

pub enum MispElement {
    Attribute(Attribute),
    Object(Object),
    Relationship(String, String, String), // source_uuid, target_uuid, type
}

pub trait ToMispElement {
    fn to_misp_element(&self) -> Result<Option<MispElement>, ConversionError>;
}

pub trait FromMisp {
    type Output;
    fn from_misp(event: &Event) -> Self::Output;
}

impl ToMispElement for StixObjectEnum {
    fn to_misp_element(&self) -> Result<Option<MispElement>, ConversionError> {
        // Try templates first
        for template in templates::get_templates() {
            if let Some(obj) = template.from_stix(self) {
                return Ok(Some(MispElement::Object(obj)));
            }
        }

        match self {
            StixObjectEnum::Indicator(i) => {
                let attrs = pattern::parse_stix_pattern(&i.pattern)?;
                if let Some(mut attr) = attrs.into_iter().next() {
                    attr.comment = i.description.clone().unwrap_or_default();
                    attr.timestamp = Some(i.common.created.timestamp().to_string());
                    Ok(Some(MispElement::Attribute(attr)))
                } else {
                    Ok(None)
                }
            },
            StixObjectEnum::Malware(m) => Ok(Some(MispElement::Attribute(Attribute {
                r#type: "malware-type".to_string(),
                value: m.name.clone(),
                comment: m.description.clone().unwrap_or_default(),
                category: "Antivirus detection".to_string(),
                to_ids: true,
                ..Default::default()
            }))),
            StixObjectEnum::Tool(t) => Ok(Some(MispElement::Attribute(Attribute {
                r#type: "text".to_string(),
                value: format!("Tool: {}", t.name),
                comment: t.description.clone().unwrap_or_default(),
                category: "External analysis".to_string(),
                ..Default::default()
            }))),
            StixObjectEnum::IPv4Addr(ip) => Ok(Some(MispElement::Attribute(Attribute {
                r#type: "ip-dst".to_string(),
                value: ip.value.clone(),
                category: "Network activity".to_string(),
                to_ids: true,
                ..Default::default()
            }))),
            StixObjectEnum::IPv6Addr(ip) => Ok(Some(MispElement::Attribute(Attribute {
                r#type: "ip-dst".to_string(),
                value: ip.value.clone(),
                category: "Network activity".to_string(),
                to_ids: true,
                ..Default::default()
            }))),
            StixObjectEnum::DomainName(d) => Ok(Some(MispElement::Attribute(Attribute {
                r#type: "domain".to_string(),
                value: d.value.clone(),
                category: "Network activity".to_string(),
                to_ids: true,
                ..Default::default()
            }))),
            StixObjectEnum::Url(u) => Ok(Some(MispElement::Attribute(Attribute {
                r#type: "url".to_string(),
                value: u.value.clone(),
                category: "Network activity".to_string(),
                to_ids: true,
                ..Default::default()
            }))),
            StixObjectEnum::EmailAddr(e) => Ok(Some(MispElement::Attribute(Attribute {
                r#type: "email-dst".to_string(),
                value: e.value.clone(),
                category: "Network activity".to_string(),
                to_ids: true,
                ..Default::default()
            }))),
            StixObjectEnum::Vulnerability(v) => Ok(Some(MispElement::Attribute(vulnerability_to_misp_attribute(v)))),
            StixObjectEnum::AttackPattern(ap) => Ok(Some(MispElement::Attribute(attack_pattern_to_misp_attribute(ap)))),
            StixObjectEnum::Campaign(c) => Ok(Some(MispElement::Attribute(campaign_to_misp_attribute(c)))),
            StixObjectEnum::ThreatActor(ta) => Ok(Some(MispElement::Attribute(threat_actor_to_misp_attribute(ta)))),
            StixObjectEnum::Infrastructure(infra) => Ok(Some(MispElement::Attribute(infrastructure_to_misp_attribute(infra)))),
            StixObjectEnum::Location(loc) => Ok(Some(MispElement::Attribute(location_to_misp_attribute(loc)))),
            StixObjectEnum::Identity(ident) => Ok(Some(MispElement::Attribute(identity_to_misp_attribute(ident)))),
            StixObjectEnum::Relationship(r) => {
                Ok(Some(MispElement::Relationship(
                    r.source_ref.clone(),
                    r.target_ref.clone(),
                    r.relationship_type.clone()
                )))
            },
            _ => Ok(None),
        }
    }
}

fn vulnerability_to_misp_attribute(v: &Vulnerability) -> Attribute {
    Attribute {
        r#type: "vulnerability".to_string(),
        value: v.name.clone(),
        comment: v.description.clone().unwrap_or_default(),
        category: "External analysis".to_string(),
        ..Default::default()
    }
}

fn attack_pattern_to_misp_attribute(ap: &AttackPattern) -> Attribute {
    Attribute {
        r#type: "comment".to_string(),
        value: format!("Attack Pattern: {}", ap.name),
        comment: ap.description.clone().unwrap_or_default(),
        category: "Other".to_string(),
        ..Default::default()
    }
}

fn campaign_to_misp_attribute(c: &Campaign) -> Attribute {
    Attribute {
        r#type: "comment".to_string(),
        value: format!("Campaign: {}", c.name),
        comment: c.description.clone().unwrap_or_default(),
        category: "Other".to_string(),
        ..Default::default()
    }
}

fn threat_actor_to_misp_attribute(ta: &ThreatActor) -> Attribute {
    Attribute {
        r#type: "comment".to_string(),
        value: format!("Threat Actor: {}", ta.name),
        comment: ta.description.clone().unwrap_or_default(),
        category: "Other".to_string(),
        ..Default::default()
    }
}

fn infrastructure_to_misp_attribute(infra: &Infrastructure) -> Attribute {
    Attribute {
        r#type: "comment".to_string(),
        value: format!("Infrastructure: {}", infra.name),
        comment: infra.description.clone().unwrap_or_default(),
        category: "Other".to_string(),
        ..Default::default()
    }
}

fn location_to_misp_attribute(loc: &Location) -> Attribute {
    Attribute {
        r#type: "comment".to_string(),
        value: format!("Location: {}", loc.name.clone().unwrap_or_else(|| "Unknown".to_string())),
        comment: loc.description.clone().unwrap_or_default(),
        category: "Other".to_string(),
        ..Default::default()
    }
}

fn identity_to_misp_attribute(ident: &Identity) -> Attribute {
    Attribute {
        r#type: "comment".to_string(),
        value: format!("Identity: {}", ident.name),
        comment: String::new(), // Identity in stix-rs seems to lack a direct description field at top level
        category: "Other".to_string(),
        ..Default::default()
    }
}

impl ToMisp for Bundle {
    fn to_misp_event(&self) -> ConversionResult<Event> {
        let mut event = Event::default();
        event.info = "Imported STIX Bundle".to_string();
        let mut failures = Vec::new();
        let mut relationships = Vec::new();

        for object in &self.objects {
            match object.to_misp_element() {
                Ok(Some(MispElement::Attribute(attr))) => event.attributes.push(attr),
                Ok(Some(MispElement::Object(obj))) => event.objects.push(obj),
                Ok(Some(MispElement::Relationship(src, target, rel_type))) => {
                    relationships.push((src, target, rel_type));
                },
                Ok(None) => {},
                Err(e) => failures.push(ConversionFailure {
                    source_id: "unknown".to_string(), 
                    error: e,
                }),
            }
        }
        
        for (src, target, rel_type) in relationships {
            for obj in &mut event.objects {
                if obj.uuid == src || src.ends_with(&obj.uuid) {
                    obj.object_references.push(ObjectReference {
                        relationship_type: rel_type.clone(),
                        referenced_uuid: target.clone(),
                        ..Default::default()
                    });
                }
            }
        }

        ConversionResult {
            successful: vec![event],
            failed: failures,
        }
    }
}

impl FromMisp for Bundle {
    type Output = Bundle;
    fn from_misp(event: &Event) -> Self::Output {
        let mut objects = Vec::new();

        if let Some(org) = &event.org {
            if let Ok(ident) = Identity::builder()
                .name(org.name.clone())
                .identity_class(stix_rs::vocab::IdentityClass::Organization)
                .build() 
            {
                objects.push(StixObjectEnum::Identity(ident));
            }
        }

        if let Some(orgc) = &event.orgc {
            if let Ok(ident) = Identity::builder()
                .name(orgc.name.clone())
                .identity_class(stix_rs::vocab::IdentityClass::Organization)
                .build() 
            {
                objects.push(StixObjectEnum::Identity(ident));
            }
        }

        for attr in &event.attributes {
            if let Some(stix_obj) = attribute_to_stix(attr, event.threat_level_id.as_deref()) {
                objects.push(stix_obj);
            }
        }

        for obj in &event.objects {
            if let Some(stix_obj) = misp_object_to_stix(obj) {
                objects.push(stix_obj);
            }
            
            for reference in &obj.object_references {
                let stix_rel = StixRelationship::new(
                    format!("x-misp-object--{}", obj.uuid),
                    format!("x-misp-object--{}", reference.referenced_uuid),
                    reference.relationship_type.clone()
                );
                objects.push(StixObjectEnum::Relationship(stix_rel));
            }
        }

        Bundle::new(objects)
    }
}

fn attribute_to_stix(attr: &Attribute, event_threat_level: Option<&str>) -> Option<StixObjectEnum> {
    let pattern = match attr.r#type.as_str() {
        "ip-dst" | "ip-src" => Some(format!("[ipv4-addr:value = '{}']", attr.value)),
        "domain" | "hostname" => Some(format!("[domain-name:value = '{}']", attr.value)),
        "url" => Some(format!("[url:value = '{}']", attr.value)),
        "email-dst" | "email-src" => Some(format!("[email-addr:value = '{}']", attr.value)),
        "md5" => Some(format!("[file:hashes.MD5 = '{}']", attr.value)),
        "sha1" => Some(format!("[file:hashes.'SHA-1' = '{}']", attr.value)),
        "sha256" => Some(format!("[file:hashes.'SHA-256' = '{}']", attr.value)),
        "sha512" => Some(format!("[file:hashes.'SHA-512' = '{}']", attr.value)),
        "ssdeep" => Some(format!("[file:hashes.ssdeep = '{}']", attr.value)),
        "ip-dst|port" | "ip-src|port" => {
            let parts: Vec<&str> = attr.value.split('|').collect();
            if parts.len() == 2 {
                Some(format!("[ipv4-addr:value = '{}' AND network-traffic:dst_port = {}]", parts[0], parts[1]))
            } else {
                None
            }
        },
        "hostname|port" => {
            let parts: Vec<&str> = attr.value.split('|').collect();
            if parts.len() == 2 {
                Some(format!("[domain-name:value = '{}' AND network-traffic:dst_port = {}]", parts[0], parts[1]))
            } else {
                None
            }
        },
        _ => None,
    };

    if let Some(p) = pattern {
        let mut builder = Indicator::builder();
        builder = builder.pattern(p)
            .pattern_type(IndicatorPatternType::Stix)
            .valid_from(Utc::now())
            .description(attr.comment.clone());
            
        if let Some(fs) = &attr.first_seen {
            if let Some(dt) = convert_timestamp(fs) {
                builder = builder.valid_from(dt);
            }
        }
        if let Some(ls) = &attr.last_seen {
            if let Some(dt) = convert_timestamp(ls) {
                builder = builder.valid_until(dt);
            }
        }

        if let Some(tl) = event_threat_level {
            if let Some(_conf) = misp_threat_level_to_confidence(tl) {
                // TODO: Set confidence once stix-rs supports it in builder
            }
        }

        // TODO: Apply markings once stix-rs supports it in builder
        
        if let Ok(indicator) = builder.build() 
        {
            return Some(StixObjectEnum::Indicator(indicator));
        }
    }
    None
}

fn misp_object_to_stix(obj: &Object) -> Option<StixObjectEnum> {
    for template in templates::get_templates() {
        if template.name() == obj.name {
            if let Some(stix) = template.to_stix(obj) {
                return Some(stix);
            }
        }
    }
    None
}

pub fn convert_timestamp(misp_ts: &str) -> Option<DateTime<Utc>> {
    misp_ts.parse::<i64>().ok().and_then(|ts| {
        DateTime::from_timestamp(ts, 0)
    })
}

pub fn misp_threat_level_to_confidence(threat_level: &str) -> Option<u32> {
    match threat_level {
        "1" => Some(100), // High
        "2" => Some(50),  // Medium
        "3" => Some(25),  // Low
        "4" => Some(0),   // Undefined
        _ => None,
    }
}

pub fn misp_distribution_to_stix_marking(distribution: &str) -> Vec<String> {
    const TLP_WHITE: &str = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9";
    const TLP_GREEN: &str = "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da";
    const TLP_AMBER: &str = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82";
    const TLP_RED: &str = "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed";

    match distribution {
        "0" => vec![TLP_RED.to_string()],
        "1" | "2" => vec![TLP_AMBER.to_string()],
        "3" => vec![TLP_GREEN.to_string()],
        _ => vec![TLP_WHITE.to_string()],
    }
}

pub fn tags_to_stix_markings(tags: &[crate::models::tag::Tag]) -> Vec<String> {
    let mut markings = Vec::new();
    for tag in tags {
        let name = tag.name.to_lowercase();
        if name == "tlp:white" { markings.push("marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9".to_string()); }
        else if name == "tlp:green" { markings.push("marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da".to_string()); }
        else if name == "tlp:amber" { markings.push("marking-definition--f88d31f6-486f-44da-b317-01333bde0b82".to_string()); }
        else if name == "tlp:red" { markings.push("marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed".to_string()); }
    }
    markings
}
