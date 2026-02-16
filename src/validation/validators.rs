use regex::Regex;
use std::net::IpAddr;
use crate::errors::ValidationError;
use lazy_static::lazy_static;
use uuid::Uuid;

lazy_static! {
    static ref DOMAIN_RE: Regex = Regex::new(
        r"^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
    ).unwrap();
    static ref EMAIL_RE: Regex = Regex::new(
        r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
    ).unwrap();
    static ref MAC_RE: Regex = Regex::new(
        r"^([0-9a-fA-F]{2}[:.-]?){5}[0-9a-fA-F]{2}$"
    ).unwrap();
    static ref URL_RE: Regex = Regex::new(
        r"^(https?|ftp)://[^\s/$.?#].[^\s]*$"
    ).unwrap();
}

pub fn validate_ip(value: &str) -> Result<(), ValidationError> {
    value.parse::<IpAddr>()
        .map_err(|_| ValidationError::InvalidIp)?;
    Ok(())
}

pub fn validate_domain(value: &str) -> Result<(), ValidationError> {
    if !DOMAIN_RE.is_match(value) {
        return Err(ValidationError::InvalidDomain);
    }
    Ok(())
}

pub fn validate_md5(value: &str) -> Result<(), ValidationError> {
    if value.len() != 32 || !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ValidationError::InvalidHash("MD5"));
    }
    Ok(())
}

pub fn validate_sha1(value: &str) -> Result<(), ValidationError> {
    if value.len() != 40 || !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ValidationError::InvalidHash("SHA1"));
    }
    Ok(())
}

pub fn validate_sha256(value: &str) -> Result<(), ValidationError> {
    if value.len() != 64 || !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ValidationError::InvalidHash("SHA256"));
    }
    Ok(())
}

pub fn validate_sha224(value: &str) -> Result<(), ValidationError> {
    if value.len() != 56 || !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ValidationError::InvalidHash("SHA224"));
    }
    Ok(())
}

pub fn validate_sha384(value: &str) -> Result<(), ValidationError> {
    if value.len() != 96 || !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ValidationError::InvalidHash("SHA384"));
    }
    Ok(())
}

pub fn validate_sha512(value: &str) -> Result<(), ValidationError> {
    if value.len() != 128 || !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ValidationError::InvalidHash("SHA512"));
    }
    Ok(())
}

pub fn validate_url(value: &str) -> Result<(), ValidationError> {
    if !URL_RE.is_match(value) {
        return Err(ValidationError::InvalidUrl);
    }
    Ok(())
}

pub fn validate_email(value: &str) -> Result<(), ValidationError> {
    if !EMAIL_RE.is_match(value) {
        return Err(ValidationError::InvalidEmail);
    }
    Ok(())
}

pub fn validate_mac(value: &str) -> Result<(), ValidationError> {
    if !MAC_RE.is_match(value) {
        return Err(ValidationError::InvalidMacAddress);
    }
    Ok(())
}

pub fn validate_uuid(value: &str) -> Result<(), ValidationError> {
    Uuid::parse_str(value)
        .map_err(|_| ValidationError::InvalidUuid)?;
    Ok(())
}

pub fn validate_timestamp(value: &str) -> Result<(), ValidationError> {
    value.parse::<i64>()
        .map_err(|_| ValidationError::InvalidTimestamp)?;
    Ok(())
}

pub fn validate_distribution(value: &str) -> Result<(), ValidationError> {
    match value {
        "0" | "1" | "2" | "3" | "4" => Ok(()),
        _ => Err(ValidationError::InvalidDistribution),
    }
}

pub fn validate_threat_level(value: &str) -> Result<(), ValidationError> {
    match value {
        "1" | "2" | "3" | "4" => Ok(()),
        _ => Err(ValidationError::InvalidThreatLevel),
    }
}
