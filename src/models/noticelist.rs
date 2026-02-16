use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Noticelist {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    pub expanded: String,
    pub ref_url: Vec<String>,
    pub geographical_area: Vec<String>,
    pub version: String,
    pub enabled: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct NoticelistWrapper {
    #[serde(rename = "Noticelist")]
    pub noticelist: Noticelist,
}
