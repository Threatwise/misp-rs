use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Relationship {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub uuid: String,
    pub event_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribute_uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub related_object_uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub related_attribute_uuid: Option<String>,
    pub relationship_type: String,
    pub comment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distribution: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sharing_group_id: Option<String>,
    pub deleted: bool,
}
