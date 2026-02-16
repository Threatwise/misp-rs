use serde::{Deserialize, Serialize};
use crate::models::attribute::Attribute;
use crate::models::object::Object;
use crate::models::tag::Tag;
use crate::models::org::Org;
use crate::models::galaxy::Galaxy;
use crate::models::sharing_group::SharingGroup;
use crate::models::event_report::EventReport;

use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Event {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub uuid: String,
    pub info: String,
    pub published: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub analysis: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threat_level_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distribution: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orgc_id: Option<String>,
    #[serde(rename = "Org", skip_serializing_if = "Option::is_none")]
    pub org: Option<Org>,
    #[serde(rename = "Orgc", skip_serializing_if = "Option::is_none")]
    pub orgc: Option<Org>,
    #[serde(rename = "Attribute", default, skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<Attribute>,
    #[serde(rename = "Object", default, skip_serializing_if = "Vec::is_empty")]
    pub objects: Vec<Object>,
    #[serde(rename = "Tag", default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<Tag>,
    
    // Extended fields
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribute_count: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extends_uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_creator_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publish_timestamp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sighting_timestamp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_correlation: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proposal_email_lock: Option<bool>,

    #[serde(rename = "Galaxy", default, skip_serializing_if = "Vec::is_empty")]
    pub galaxies: Vec<Galaxy>,
    #[serde(rename = "RelatedEvent", default, skip_serializing_if = "Vec::is_empty")]
    pub related_events: Vec<RelatedEvent>,
    #[serde(rename = "SharingGroup", skip_serializing_if = "Option::is_none")]
    pub sharing_group: Option<SharingGroup>,
    #[serde(rename = "EventReport", default, skip_serializing_if = "Vec::is_empty")]
    pub event_reports: Vec<EventReport>,
}

impl Event {
    pub fn validate(&self) -> Result<(), crate::errors::ValidationError> {
        for attr in &self.attributes {
            attr.validate()?;
        }
        for obj in &self.objects {
            obj.validate()?;
        }

        // Reference validation
        let mut uuids = std::collections::HashSet::new();
        uuids.insert(self.uuid.as_str());
        for attr in &self.attributes { uuids.insert(attr.uuid.as_str()); }
        for obj in &self.objects {
            uuids.insert(obj.uuid.as_str());
            for attr in &obj.attributes { uuids.insert(attr.uuid.as_str()); }
        }

        for obj in &self.objects {
            for reference in &obj.object_references {
                if reference.referenced_uuid == obj.uuid {
                    return Err(crate::errors::ValidationError::CircularReference);
                }
                // Optional: check if referenced_uuid exists in uuids
            }
        }

        Ok(())
    }
}

impl Default for Event {
    fn default() -> Self {
        Self {
            id: None,
            uuid: Uuid::new_v4().to_string(),
            info: String::new(),
            published: false,
            timestamp: None,
            analysis: None,
            threat_level_id: None,
            distribution: None,
            org_id: None,
            orgc_id: None,
            org: None,
            orgc: None,
            attributes: Vec::new(),
            objects: Vec::new(),
            tags: Vec::new(),
            date: None,
            attribute_count: None,
            extends_uuid: None,
            protected: None,
            event_creator_email: None,
            publish_timestamp: None,
            sighting_timestamp: None,
            disable_correlation: None,
            locked: None,
            proposal_email_lock: None,
            galaxies: Vec::new(),
            related_events: Vec::new(),
            sharing_group: None,
            event_reports: Vec::new(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct RelatedEvent {
    #[serde(rename = "Event")]
    pub event: Event,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct EventWrapper {
    #[serde(rename = "Event")]
    pub event: Event,
}
