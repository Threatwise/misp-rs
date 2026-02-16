use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Taxonomy {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub namespace: String,
    pub description: String,
    pub version: String,
    pub enabled: bool,
    pub exclusive: bool,
    pub required: bool,
    pub highlighted: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TaxonomyPredicate {
    pub value: String,
    pub expanded: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub exclusive: bool,
    pub entries: Vec<TaxonomyEntry>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TaxonomyEntry {
    pub value: String,
    pub expanded: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub colour: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub numerical_value: Option<i32>,
}
