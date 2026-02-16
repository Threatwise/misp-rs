use serde::{Deserialize, Serialize};
use crate::models::attribute::Attribute;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Object {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub uuid: String,
    pub name: String,
    pub meta_category: String,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distribution: Option<String>,
    #[serde(rename = "Attribute", default, skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<Attribute>,

    // Extended fields
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    pub template_uuid: String,
    pub template_version: String,
    pub deleted: bool,
    pub comment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sharing_group_id: Option<String>,
    #[serde(rename = "ObjectReference", default, skip_serializing_if = "Vec::is_empty")]
    pub object_references: Vec<ObjectReference>,
}

impl Object {
    pub fn validate(&self) -> Result<(), crate::errors::ValidationError> {
        for attr in &self.attributes {
            attr.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ObjectWrapper {
    #[serde(rename = "Object")]
    pub object: Object,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct ObjectReference {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub uuid: String,
    pub timestamp: String,
    pub relationship_type: String,
    pub referenced_uuid: String,
    pub comment: String,
    pub deleted: bool,
}

impl Default for Object {
    fn default() -> Self {
        use uuid::Uuid;
        Self {
            id: None,
            uuid: Uuid::new_v4().to_string(),
            name: String::new(),
            meta_category: String::new(),
            description: String::new(),
            timestamp: None,
            distribution: None,
            attributes: Vec::new(),
            event_id: None,
            template_uuid: String::new(),
            template_version: String::new(),
            deleted: false,
            comment: String::new(),
            first_seen: None,
            last_seen: None,
            sharing_group_id: None,
            object_references: Vec::new(),
        }
    }
}
