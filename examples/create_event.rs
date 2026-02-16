use misp_rs::models::event::Event;
use misp_rs::models::attribute::Attribute;
use misp_rs::validation::attribute_type::AttributeType;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Create a new MISP event
    let mut event = Event::default();
    event.info = "Malware Campaign - APT28".to_string();
    event.threat_level_id = Some("1".to_string()); // High
    event.analysis = Some("2".to_string()); // Completed

    // Add various attributes
    let ip_attr = Attribute::new(AttributeType::IpDst, "192.168.1.100".to_string())?;
    event.attributes.push(ip_attr);

    let domain_attr = Attribute::new(AttributeType::Domain, "malicious.example.com".to_string())?;
    event.attributes.push(domain_attr);

    let hash_attr = Attribute::new(
        AttributeType::Sha256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string()
    )?;
    event.attributes.push(hash_attr);

    // Serialize to JSON
    let json = serde_json::to_string_pretty(&event)?;
    println!("Created MISP event:");
    println!("{}", json);

    Ok(())
}
