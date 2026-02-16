use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Sighting {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub uuid: String,
    pub attribute_uuid: String,
    pub event_id: String,
    pub org_id: String,
    pub date_sighting: String,
    pub r#type: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SightingWrapper {
    #[serde(rename = "Sighting")]
    pub sighting: Sighting,
}
