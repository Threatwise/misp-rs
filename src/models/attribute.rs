use serde::{Deserialize, Serialize};
use crate::models::tag::Tag;
use crate::models::sighting::Sighting;
use crate::models::galaxy::Galaxy;
use crate::validation::AttributeType;
use crate::errors::ValidationError;
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Attribute {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub uuid: String,
    pub r#type: String,
    pub category: String,
    pub value: String,
    pub comment: String,
    pub to_ids: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distribution: Option<String>,
    #[serde(rename = "Tag", default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<Tag>,

    // Extended fields
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_relation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sharing_group_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_correlation: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value1: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value2: Option<String>,
    
    #[serde(rename = "Sighting", default, skip_serializing_if = "Vec::is_empty")]
    pub sightings: Vec<Sighting>,
    #[serde(rename = "Galaxy", default, skip_serializing_if = "Vec::is_empty")]
    pub galaxies: Vec<Galaxy>,
    #[serde(rename = "DecayScore", default, skip_serializing_if = "Vec::is_empty")]
    pub decay_scores: Vec<DecayScore>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AttributeWrapper {
    #[serde(rename = "Attribute")]
    pub attribute: Attribute,
}

impl Attribute {
    pub fn new(attr_type: AttributeType, value: String) -> Result<Self, ValidationError> {
        attr_type.validate_value(&value)?;
        Ok(Self {
            uuid: Uuid::new_v4().to_string(),
            r#type: attr_type.as_str().to_string(),
            category: attr_type.category().to_string(),
            value,
            to_ids: attr_type.default_to_ids(),
            ..Default::default()
        })
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        let attr_type = AttributeType::from_str(&self.r#type)?;
        attr_type.validate_value(&self.value)
    }
}

impl Default for Attribute {
    fn default() -> Self {
        Self {
            id: None,
            uuid: Uuid::new_v4().to_string(),
            r#type: String::new(),
            category: String::new(),
            value: String::new(),
            comment: String::new(),
            to_ids: true,
            timestamp: None,
            distribution: None,
            tags: Vec::new(),
            event_id: None,
            object_id: None,
            object_relation: None,
            first_seen: None,
            last_seen: None,
            data: None,
            sharing_group_id: None,
            deleted: None,
            disable_correlation: None,
            value1: None,
            value2: None,
            sightings: Vec::new(),
            galaxies: Vec::new(),
            decay_scores: Vec::new(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct DecayScore {
    pub score: f64,
    pub base_score: f64,
    pub model: String,
}
