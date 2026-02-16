use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Tag {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    pub colour: String,
    pub exportable: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TagWrapper {
    #[serde(rename = "Tag")]
    pub tag: Tag,
}
