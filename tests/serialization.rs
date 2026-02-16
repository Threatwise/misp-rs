use misp_rs::models::event::EventWrapper;
use serde_json::json;

#[test]
fn test_event_serialization() {
    let event_json = json!({
        "Event": {
            "uuid": "5f4e3d2c-1b0a-4a3b-8c7d-6e5f4d3c2b1a",
            "info": "Test Event",
            "published": false,
            "Attribute": [
                {
                    "uuid": "1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d",
                    "type": "ip-dst",
                    "category": "Network activity",
                    "value": "1.2.3.4",
                    "comment": "Test IP",
                    "to_ids": true
                }
            ]
        }
    });

    let wrapper: EventWrapper = serde_json::from_value(event_json.clone()).unwrap();
    assert_eq!(wrapper.event.info, "Test Event");
    assert_eq!(wrapper.event.attributes.len(), 1);
    assert_eq!(wrapper.event.attributes[0].value, "1.2.3.4");

    let serialized = serde_json::to_value(wrapper).unwrap();
    assert_eq!(serialized, event_json);
}
