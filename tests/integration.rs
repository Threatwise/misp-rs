use misp_rs::models::event::Event;
use misp_rs::models::attribute::Attribute;
use misp_rs::models::object::Object;
use misp_rs::validation::AttributeType;

#[test]
fn test_event_validation() {
    let mut event = Event::default();
    event.attributes.push(Attribute::new(AttributeType::IpDst, "8.8.8.8".to_string()).unwrap());
    assert!(event.validate().is_ok());

    event.attributes.push(Attribute {
        r#type: "ip-dst".to_string(),
        value: "invalid".to_string(),
        ..Default::default()
    });
    assert!(event.validate().is_err());
}

#[test]
fn test_circular_reference_detection() {
    let mut event = Event::default();
    let mut obj = Object {
        name: "file".to_string(),
        ..Default::default()
    };
    let obj_uuid = obj.uuid.clone();
    
    use misp_rs::models::object::ObjectReference;
    obj.object_references.push(ObjectReference {
        referenced_uuid: obj_uuid.clone(),
        relationship_type: "refers-to".to_string(),
        ..Default::default()
    });
    
    event.objects.push(obj);
    assert!(event.validate().is_err());
}

#[test]
fn test_attribute_composite_validation() {
    let attr = Attribute::new(AttributeType::FilenameMd5, "test.exe|d41d8cd98f00b204e9800998ecf8427e".to_string());
    assert!(attr.is_ok());

    let attr_invalid = Attribute::new(AttributeType::FilenameMd5, "test.exe|invalid".to_string());
    assert!(attr_invalid.is_err());
}

#[test]
fn test_new_models_serialization() {
    use misp_rs::models::user::User;
    let user = User {
        email: "test@example.com".to_string(),
        ..Default::default()
    };
    let json = serde_json::to_string(&user).unwrap();
    assert!(json.contains("test@example.com"));

    use misp_rs::models::noticelist::Noticelist;
    let noticelist = Noticelist {
        name: "Test Noticelist".to_string(),
        ..Default::default()
    };
    let json = serde_json::to_string(&noticelist).unwrap();
    assert!(json.contains("Test Noticelist"));

    use misp_rs::models::warninglist::Warninglist;
    let warninglist = Warninglist {
        name: "Test Warninglist".to_string(),
        ..Default::default()
    };
    let json = serde_json::to_string(&warninglist).unwrap();
    assert!(json.contains("Test Warninglist"));

    use misp_rs::models::taxonomy::Taxonomy;
    let taxonomy = Taxonomy {
        namespace: "test".to_string(),
        ..Default::default()
    };
    let json = serde_json::to_string(&taxonomy).unwrap();
    assert!(json.contains("test"));
}
