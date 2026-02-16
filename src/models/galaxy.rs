use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use stix_rs::StixObjectEnum;
use stix_rs::{ThreatActor, IntrusionSet, Malware, Tool, AttackPattern, Vulnerability, CourseOfAction, Infrastructure};

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Galaxy {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub uuid: String,
    pub name: String,
    pub r#type: String,
    pub description: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    pub namespace: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clusters: Vec<GalaxyCluster>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct GalaxyCluster {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub uuid: String,
    pub value: String,
    pub description: String,
    pub galaxy_id: String,
    pub source: String,
    pub authors: Vec<String>,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distribution: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sharing_group_id: Option<String>,
    pub org_id: String,
    pub orgc_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extends_uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extends_version: Option<String>,
    pub published: bool,
    pub deleted: bool,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub meta: HashMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relations: Vec<GalaxyClusterRelation>,
}

impl GalaxyCluster {
    pub fn to_stix(&self, galaxy_type: &str) -> Option<StixObjectEnum> {
        match galaxy_type {
            "threat-actor" => {
                let mut builder = ThreatActor::builder();
                builder = builder.name(self.value.clone());
                if !self.description.is_empty() {
                    builder = builder.description(self.description.clone());
                }
                Some(StixObjectEnum::ThreatActor(builder.build().ok()?))
            },
            "intrusion-set" | "mitre-intrusion-set" => {
                let mut builder = IntrusionSet::builder();
                builder = builder.name(self.value.clone());
                if !self.description.is_empty() {
                    builder = builder.description(self.description.clone());
                }
                Some(StixObjectEnum::IntrusionSet(builder.build().ok()?))
            },
            "malware" | "mitre-malware" | "ransomware" => {
                let mut builder = Malware::builder();
                builder = builder.name(self.value.clone());
                builder = builder.is_family(true);
                if !self.description.is_empty() {
                    builder = builder.description(self.description.clone());
                }
                Some(StixObjectEnum::Malware(builder.build().ok()?))
            },
            "tool" | "mitre-tool" | "exploit-kit" => {
                let mut builder = Tool::builder();
                builder = builder.name(self.value.clone());
                if !self.description.is_empty() {
                    builder = builder.description(self.description.clone());
                }
                Some(StixObjectEnum::Tool(builder.build().ok()?))
            },
            "attack-pattern" | "mitre-attack-pattern" => {
                let mut builder = AttackPattern::builder();
                builder = builder.name(self.value.clone());
                if !self.description.is_empty() {
                    builder = builder.description(self.description.clone());
                }
                Some(StixObjectEnum::AttackPattern(builder.build().ok()?))
            },
            "vulnerability" => {
                let mut builder = Vulnerability::builder();
                builder = builder.name(self.value.clone());
                if !self.description.is_empty() {
                    builder = builder.description(self.description.clone());
                }
                Some(StixObjectEnum::Vulnerability(builder.build().ok()?))
            },
            "course-of-action" | "mitre-course-of-action" => {
                let mut builder = CourseOfAction::builder();
                builder = builder.name(self.value.clone());
                if !self.description.is_empty() {
                    builder = builder.description(self.description.clone());
                }
                Some(StixObjectEnum::CourseOfAction(builder.build().ok()?))
            },
            "botnet" => {
                let mut builder = Infrastructure::builder();
                builder = builder.name(self.value.clone());
                if !self.description.is_empty() {
                    builder = builder.description(self.description.clone());
                }
                Some(StixObjectEnum::Infrastructure(builder.build().ok()?))
            },
            _ => None,
        }
    }

    pub fn from_stix(stix: &StixObjectEnum) -> Option<(Self, String)> {
        match stix {
            StixObjectEnum::ThreatActor(ta) => {
                let cluster = Self {
                    uuid: ta.common.id.to_string(),
                    value: ta.name.clone(),
                    description: ta.description.clone().unwrap_or_default(),
                    ..Default::default()
                };
                Some((cluster, "threat-actor".to_string()))
            },
            StixObjectEnum::IntrusionSet(is) => {
                let cluster = Self {
                    uuid: is.common.id.to_string(),
                    value: is.name.clone(),
                    description: is.description.clone().unwrap_or_default(),
                    ..Default::default()
                };
                Some((cluster, "intrusion-set".to_string()))
            },
            StixObjectEnum::Malware(m) => {
                let cluster = Self {
                    uuid: m.common.id.to_string(),
                    value: m.name.clone(),
                    description: m.description.clone().unwrap_or_default(),
                    ..Default::default()
                };
                Some((cluster, "malware".to_string()))
            },
            StixObjectEnum::Tool(t) => {
                let cluster = Self {
                    uuid: t.common.id.to_string(),
                    value: t.name.clone(),
                    description: t.description.clone().unwrap_or_default(),
                    ..Default::default()
                };
                Some((cluster, "tool".to_string()))
            },
            StixObjectEnum::AttackPattern(ap) => {
                let cluster = Self {
                    uuid: ap.common.id.to_string(),
                    value: ap.name.clone(),
                    description: ap.description.clone().unwrap_or_default(),
                    ..Default::default()
                };
                Some((cluster, "attack-pattern".to_string()))
            },
            StixObjectEnum::Vulnerability(v) => {
                let cluster = Self {
                    uuid: v.common.id.to_string(),
                    value: v.name.clone(),
                    description: v.description.clone().unwrap_or_default(),
                    ..Default::default()
                };
                Some((cluster, "vulnerability".to_string()))
            },
            StixObjectEnum::CourseOfAction(coa) => {
                let cluster = Self {
                    uuid: coa.common.id.to_string(),
                    value: coa.name.clone(),
                    description: coa.description.clone().unwrap_or_default(),
                    ..Default::default()
                };
                Some((cluster, "course-of-action".to_string()))
            },
            StixObjectEnum::Infrastructure(infra) => {
                let cluster = Self {
                    uuid: infra.common.id.to_string(),
                    value: infra.name.clone(),
                    description: infra.description.clone().unwrap_or_default(),
                    ..Default::default()
                };
                Some((cluster, "infrastructure".to_string()))
            },
            _ => None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct GalaxyClusterRelation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub galaxy_cluster_uuid: String,
    pub referenced_galaxy_cluster_uuid: String,
    pub referenced_galaxy_cluster_type: String,
    pub referenced_galaxy_cluster_value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distribution: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sharing_group_id: Option<String>,
    pub default: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}
