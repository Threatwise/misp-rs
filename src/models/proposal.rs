use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Proposal {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub old_id: String,
    pub event_id: String,
    pub r#type: String,
    pub category: String,
    pub value: String,
    pub comment: String,
    pub to_ids: bool,
    pub uuid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distribution: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sharing_group_id: Option<String>,
    pub deleted: bool,
}
