use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Feed {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    pub provider: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules: Option<String>,
    pub enabled: bool,
    pub distribution: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sharing_group_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag_id: Option<String>,
    pub default: bool,
    pub source_format: String,
    pub fixed_event: bool,
    pub delta_merge: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    pub publish: bool,
    pub override_ids: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settings: Option<String>,
    pub input_source: String,
    pub delete_local_file: bool,
    pub lookup_visible: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub headers: Option<String>,
    pub caching_enabled: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct FeedWrapper {
    #[serde(rename = "Feed")]
    pub feed: Feed,
}
