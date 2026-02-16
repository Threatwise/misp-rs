use misp_rs::validation::AttributeType;

#[test]
fn test_new_attribute_types() {
    let mac = AttributeType::from_str("mac-address").unwrap();
    assert_eq!(mac.as_str(), "mac-address");
    assert_eq!(mac.category(), "Network activity");
    assert!(mac.validate_value("00:11:22:33:44:55").is_ok());
    assert!(mac.validate_value("invalid").is_err());

    let sha224 = AttributeType::from_str("sha224").unwrap();
    assert_eq!(sha224.as_str(), "sha224");
    assert_eq!(sha224.category(), "Payload delivery");
    assert!(sha224.validate_value("d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f").is_ok());
    assert!(sha224.validate_value("invalid").is_err());

    let boolean = AttributeType::from_str("boolean").unwrap();
    assert_eq!(boolean.as_str(), "boolean");
    assert_eq!(boolean.category(), "Network activity");
    assert!(!boolean.default_to_ids());

    let dash = AttributeType::from_str("dash").unwrap();
    assert_eq!(dash.as_str(), "dash");
    assert_eq!(dash.category(), "Financial fraud");
}

#[test]
fn test_hash_validation() {
    let test_cases = vec![
        ("md5", "d41d8cd98f00b204e9800998ecf8427e", true),
        ("md5", "invalid", false),
        ("sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709", true),
        ("sha224", "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f", true),
        ("sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", true),
        ("sha384", "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b", true),
        ("sha512", "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e", true),
    ];

    for (t, val, expected) in test_cases {
        let attr_type = AttributeType::from_str(t).unwrap();
        assert_eq!(attr_type.validate_value(val).is_ok(), expected, "Failed for type {} with value {}", t, val);
    }
}

#[test]
fn test_network_validation() {
    let test_cases = vec![
        ("ip-dst", "1.1.1.1", true),
        ("ip-dst", "2001:db8::1", true),
        ("ip-dst", "invalid", false),
        ("domain", "example.com", true),
        ("domain", "not-a-domain", false),
        ("url", "https://example.com/path", true),
        ("port", "443", true),
        ("port", "0", false),
        ("port", "65536", false),
    ];

    for (t, val, expected) in test_cases {
        let attr_type = AttributeType::from_str(t).unwrap();
        assert_eq!(attr_type.validate_value(val).is_ok(), expected, "Failed for type {} with value {}", t, val);
    }
}
