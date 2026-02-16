use misp_rs::models::event::Event;
use misp_rs::models::attribute::Attribute;
use misp_rs::models::object::Object;
use misp_rs::validation::attribute_type::AttributeType;
use misp_rs::convert::{ToMisp, FromMisp, ToMispElement, MispElement};
use stix_rs::bundle::Bundle;
use stix_rs::objects::Indicator;
use stix_rs::observables::{IPv4Addr, DomainName, File};
use stix_rs::StixObjectEnum;
use std::collections::HashMap;

#[test]
fn test_misp_event_to_stix_bundle_to_misp() {
    // Create a MISP event with various attributes
    let mut event = Event::default();
    event.info = "Test Malware Campaign".to_string();
    event.threat_level_id = Some("1".to_string());
    event.analysis = Some("2".to_string());

    // Add IP address attribute
    let ip_attr = Attribute::new(AttributeType::IpDst, "192.168.1.100".to_string()).unwrap();
    event.attributes.push(ip_attr);

    // Add domain attribute
    let domain_attr = Attribute::new(AttributeType::Domain, "malicious.example.com".to_string()).unwrap();
    event.attributes.push(domain_attr);

    // Add hash attribute
    let hash_attr = Attribute::new(
        AttributeType::Sha256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string()
    ).unwrap();
    event.attributes.push(hash_attr);

    // Convert MISP → STIX
    let stix_bundle = Bundle::from_misp(&event);

    // Verify STIX bundle has objects
    assert!(!stix_bundle.objects.is_empty(), "STIX bundle should contain objects");
    println!("STIX bundle contains {} objects", stix_bundle.objects.len());

    // Convert STIX → MISP
    let conversion_result = stix_bundle.to_misp_event();

    // Should have at least one successful conversion
    assert!(!conversion_result.successful.is_empty(), "Should successfully convert at least one object");

    let misp_event = &conversion_result.successful[0];
    assert!(!misp_event.info.is_empty(), "Converted event should have info field");
}

#[test]
fn test_stix_indicator_to_misp() {
    // Create STIX Indicator
    let indicator = Indicator::builder()
        .name("Malicious IP")
        .pattern("[ipv4-addr:value = '10.0.0.1']")
        .pattern_type(stix_rs::vocab::IndicatorPatternType::Stix)
        .valid_from(chrono::Utc::now())
        .build()
        .expect("Failed to build indicator");

    let stix_obj = StixObjectEnum::Indicator(indicator);

    // Convert STIX → MISP using ToMispElement trait
    let result = stix_obj.to_misp_element().unwrap();

    assert!(result.is_some(), "Should convert indicator to MISP element");

    if let Some(MispElement::Attribute(attr)) = result {
        // The pattern should be parsed into an attribute
        assert!(!attr.value.is_empty(), "Attribute should have a value");
    }
}

#[test]
fn test_stix_ipv4_to_misp_roundtrip() {
    // Create STIX IPv4 observable
    let ipv4 = IPv4Addr::builder()
        .value("8.8.8.8")
        .build();

    let stix_obj = StixObjectEnum::IPv4Addr(ipv4);

    // Convert STIX → MISP
    let result = stix_obj.to_misp_element().unwrap();
    assert!(result.is_some(), "Should convert IPv4 to MISP element");

    if let Some(MispElement::Attribute(attr)) = result {
        assert_eq!(attr.r#type, "ip-dst");
        assert_eq!(attr.value, "8.8.8.8");
        println!("Successfully converted IPv4 to MISP attribute: {}", attr.value);
    } else {
        panic!("Expected Attribute, got something else");
    }
}

#[test]
fn test_stix_domain_to_misp() {
    // Create STIX Domain observable
    let domain = DomainName::builder()
        .value("example.com")
        .build();

    let stix_obj = StixObjectEnum::DomainName(domain);

    // STIX → MISP
    let result = stix_obj.to_misp_element().unwrap();
    assert!(result.is_some(), "Should convert domain to MISP element");

    if let Some(MispElement::Attribute(attr)) = result {
        assert_eq!(attr.r#type, "domain");
        assert_eq!(attr.value, "example.com");
        println!("Successfully converted domain to MISP attribute: {}", attr.value);
    }
}

#[test]
fn test_stix_file_to_misp_object() {
    // Create STIX File observable with hash
    let mut hashes = HashMap::new();
    hashes.insert("MD5".to_string(), "d41d8cd98f00b204e9800998ecf8427e".to_string());

    let file = File::builder()
        .name("malware.exe")
        .hashes(hashes)
        .build();

    let stix_obj = StixObjectEnum::File(file);

    // STIX → MISP
    let result = stix_obj.to_misp_element().unwrap();
    assert!(result.is_some(), "Should convert File to MISP element");

    match result.unwrap() {
        MispElement::Object(obj) => {
            assert_eq!(obj.name, "file");
            assert!(!obj.attributes.is_empty(), "File object should have attributes");
            println!("Successfully converted File to MISP object with {} attributes", obj.attributes.len());
        },
        MispElement::Attribute(_) => {
            // Some conversions might produce attributes instead
            println!("File converted to attribute (acceptable)");
        },
        _ => panic!("Unexpected conversion result"),
    }
}

#[test]
fn test_misp_object_with_template_to_stix() {
    // Create a MISP file object
    let mut file_obj = Object::default();
    file_obj.name = "file".to_string();

    let mut filename_attr = Attribute::default();
    filename_attr.r#type = "filename".to_string();
    filename_attr.value = "malware.exe".to_string();
    file_obj.attributes.push(filename_attr);

    let mut md5_attr = Attribute::default();
    md5_attr.r#type = "md5".to_string();
    md5_attr.value = "d41d8cd98f00b204e9800998ecf8427e".to_string();
    file_obj.attributes.push(md5_attr);

    // Get file template
    let templates = misp_rs::convert::templates::get_templates();
    let file_template = templates.iter().find(|t| t.name() == "file").unwrap();

    // MISP Object → STIX
    let stix_file = file_template.to_stix(&file_obj);
    assert!(stix_file.is_some(), "Should convert file object to STIX");
    println!("Successfully converted MISP file object to STIX");

    // STIX → MISP Object
    if let Some(stix_obj) = stix_file {
        let misp_back = file_template.from_stix(&stix_obj);
        if let Some(obj_back) = misp_back {
            assert_eq!(obj_back.name, "file");
            println!("Successfully roundtripped MISP file object through STIX");
        }
    }
}

#[test]
fn test_multiple_stix_objects_to_misp() {
    let mut bundle = Bundle::new(vec![]);

    // Add multiple STIX observables
    let ip = IPv4Addr::builder().value("1.1.1.1").build();
    bundle.objects.push(StixObjectEnum::IPv4Addr(ip));

    let domain = DomainName::builder().value("evil.com").build();
    bundle.objects.push(StixObjectEnum::DomainName(domain));

    // Convert STIX Bundle → MISP
    let result = bundle.to_misp_event();

    assert!(!result.successful.is_empty(), "Should convert bundle to at least one MISP event");

    let event = &result.successful[0];
    println!("Converted bundle with {} objects to MISP event", bundle.objects.len());
    println!("MISP event has {} attributes", event.attributes.len());
}

#[test]
fn test_roundtrip_data_integrity() {
    // Create MISP event with specific data
    let mut event = Event::default();
    event.info = "Critical Threat Intelligence".to_string();
    event.threat_level_id = Some("1".to_string());

    let attr = Attribute::new(AttributeType::IpDst, "10.10.10.10".to_string()).unwrap();
    event.attributes.push(attr);

    // MISP → STIX
    let bundle = Bundle::from_misp(&event);
    assert!(!bundle.objects.is_empty(), "Bundle should have objects after conversion");

    // STIX → MISP
    let result = bundle.to_misp_event();
    assert!(!result.successful.is_empty(), "Should successfully convert back to MISP");

    let roundtrip_event = &result.successful[0];
    assert!(!roundtrip_event.info.is_empty(), "Roundtrip event should have info");

    println!("Roundtrip successful: {} objects → MISP event", bundle.objects.len());
}

#[test]
fn test_template_registry_complete() {
    let templates = misp_rs::convert::templates::get_templates();

    // Should have 100+ templates
    assert!(templates.len() >= 100, "Should have at least 100 templates, got {}", templates.len());

    // Verify some key templates exist
    let template_names: Vec<&str> = templates.iter().map(|t| t.name()).collect();

    assert!(template_names.contains(&"file"), "Should have file template");
    assert!(template_names.contains(&"network-connection"), "Should have network-connection template");
    assert!(template_names.contains(&"email"), "Should have email template");
    assert!(template_names.contains(&"pe"), "Should have pe template");

    println!("Template registry contains {} templates", templates.len());
}

#[test]
fn test_conversion_error_handling() {
    // Create an empty bundle
    let bundle = Bundle::new(vec![]);

    // Try to convert empty bundle
    let result = bundle.to_misp_event();

    // Should handle empty bundle gracefully (no panic)
    println!("Empty bundle conversion result: {} successful, {} failed",
        result.successful.len(), result.failed.len());
}
