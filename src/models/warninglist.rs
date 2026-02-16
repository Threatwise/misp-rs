use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Warninglist {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    pub r#type: String,
    pub description: String,
    pub version: String,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warninglist_entry_count: Option<i32>,
    pub valid_attributes: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct WarninglistWrapper {
    #[serde(rename = "Warninglist")]
    pub warninglist: Warninglist,
}
