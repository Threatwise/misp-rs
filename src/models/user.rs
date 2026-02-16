use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct User {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub email: String,
    pub org_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_id: Option<String>,
    pub role_id: String,
    pub autoalert: bool,
    pub authkey: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invited_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpgkey: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certif_public: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nids_sid: Option<String>,
    pub termsaccepted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub newsread: Option<String>,
    pub change_pw: bool,
    pub contactalert: bool,
    pub disabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date_created: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date_modified: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct UserWrapper {
    #[serde(rename = "User")]
    pub user: User,
}
