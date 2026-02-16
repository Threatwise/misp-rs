use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct SharingGroup {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub uuid: String,
    pub name: String,
    pub releasability: String,
    pub description: String,
    pub organisation_uuid: String,
    pub org_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_user_id: Option<String>,
    pub active: bool,
    pub created: String,
    pub modified: String,
    pub local: bool,
    pub roaming: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub organisations: Vec<SharingGroupOrg>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<SharingGroupServer>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SharingGroupWrapper {
    #[serde(rename = "SharingGroup")]
    pub sharing_group: SharingGroup,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct SharingGroupOrg {
    pub id: String,
    pub uuid: String,
    pub name: String,
    pub extend: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct SharingGroupServer {
    pub id: String,
    pub url: String,
    pub name: String,
}
