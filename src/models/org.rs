use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Org {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub uuid: String,
    pub name: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct OrgWrapper {
    #[serde(rename = "Organisation")]
    pub org: Org,
}
