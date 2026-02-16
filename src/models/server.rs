use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Server {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    pub url: String,
    pub authkey: String,
    pub org_id: String,
    pub push: bool,
    pub pull: bool,
    pub push_sightings: bool,
    pub push_galaxy_clusters: bool,
    pub pull_galaxy_clusters: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lastpulledid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lastpushedid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_org_id: Option<String>,
    pub publish_without_email: bool,
    pub unpublish_event: bool,
    pub self_signed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pull_rules: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub push_rules: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_cert_file: Option<String>,
    pub internal: bool,
    pub skip_proxy: bool,
    pub caching_enabled: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ServerWrapper {
    #[serde(rename = "Server")]
    pub server: Server,
}
