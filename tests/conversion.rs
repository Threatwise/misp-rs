use misp_rs::models::event::Event;
use misp_rs::models::attribute::Attribute;
use misp_rs::convert::{ToMisp, FromMisp, parse_stix_pattern};
use stix_rs::bundle::Bundle;

#[test]
fn test_misp_to_stix_ip() {
    let mut event = Event::default();
    event.attributes.push(Attribute {
        r#type: "ip-dst".to_string(),
        value: "8.8.8.8".to_string(),
        ..Default::default()
    });

    let bundle = Bundle::from_misp(&event);
    assert!(!bundle.objects.is_empty());
    
    // Check if we have an indicator or an observable
    // Currently attribute_to_stix creates an Indicator
}

#[test]
fn test_stix_to_misp_ip() {
    use stix_rs::observables::ipv4_addr::IPv4Addr;
    use stix_rs::StixObjectEnum;

    let ip = IPv4Addr::builder().value("8.8.8.8").build();
    let bundle = Bundle::new(vec![StixObjectEnum::IPv4Addr(ip)]);
    
    let result = bundle.to_misp_event();
    assert!(result.failed.is_empty());
    let event = &result.successful[0];
    
    assert_eq!(event.attributes.len(), 1);
    assert_eq!(event.attributes[0].r#type, "ip-dst");
    assert_eq!(event.attributes[0].value, "8.8.8.8");
}

#[test]
fn test_misp_file_object_conversion() {
    use misp_rs::models::object::Object;

    let mut event = Event::default();
    let mut file_obj = Object {
        name: "file".to_string(),
        ..Default::default()
    };
    file_obj.attributes.push(Attribute {
        r#type: "filename".to_string(),
        value: "malware.exe".to_string(),
        ..Default::default()
    });
    file_obj.attributes.push(Attribute {
        r#type: "md5".to_string(),
        value: "d41d8cd98f00b204e9800998ecf8427e".to_string(),
        ..Default::default()
    });
    event.objects.push(file_obj);

    let bundle = Bundle::from_misp(&event);
    assert!(!bundle.objects.is_empty());
    
    // One of the objects should be a File
    let has_file = bundle.objects.iter().any(|obj| matches!(obj, stix_rs::StixObjectEnum::File(_)));
    assert!(has_file);
}

#[test]
fn test_stix_email_to_misp() {
    use stix_rs::observables::email_message::EmailMessage;
    use stix_rs::StixObjectEnum;

    let email = EmailMessage::builder()
        .from("attacker@example.com")
        .subject("Phishing")
        .build();
    let bundle = Bundle::new(vec![StixObjectEnum::EmailMessage(email)]);
    
    let result = bundle.to_misp_event();
    let event = &result.successful[0];
    
    assert_eq!(event.objects.len(), 1);
    assert_eq!(event.objects[0].name, "email");
    
    let from_attr = event.objects[0].attributes.iter().find(|a| a.r#type == "email-src").unwrap();
    assert_eq!(from_attr.value, "attacker@example.com");
}

#[test]
fn test_stix_indicator_pattern_parsing() {
    use stix_rs::objects::Indicator;
    use stix_rs::StixObjectEnum;
    use stix_rs::vocab::IndicatorPatternType;
    use chrono::Utc;

    let indicator = Indicator::builder()
        .pattern("[file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e']")
        .pattern_type(IndicatorPatternType::Stix)
        .valid_from(Utc::now())
        .build()
        .unwrap();
    
    let bundle = Bundle::new(vec![StixObjectEnum::Indicator(indicator)]);
    let result = bundle.to_misp_event();
    let event = &result.successful[0];
    
    assert_eq!(event.attributes.len(), 1);
    assert_eq!(event.attributes[0].r#type, "md5");
    assert_eq!(event.attributes[0].value, "d41d8cd98f00b204e9800998ecf8427e");
}

#[test]
fn test_stix_pattern_qualifiers() {
    let pattern = "[network-traffic:dst_port = 443] WITHIN 60 SECONDS";
    let attributes = parse_stix_pattern(pattern).unwrap();
    assert_eq!(attributes.len(), 1);
    assert_eq!(attributes[0].r#type, "port");
    assert_eq!(attributes[0].value, "443");

    let pattern2 = "[file:name = 'malware.exe'] START '2020-01-01T00:00:00Z' STOP '2020-01-01T00:01:00Z'";
    let attributes2 = parse_stix_pattern(pattern2).unwrap();
    assert_eq!(attributes2.len(), 1);
    assert_eq!(attributes2[0].r#type, "filename");
    assert_eq!(attributes2[0].value, "malware.exe");
}
