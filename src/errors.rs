use thiserror::Error;

#[derive(Error, Debug)]
pub enum MispError {
    #[error("JSON serialization error: {0}")]
    JsonError(#[from] serde_json::Error),

    #[error("Validation error: {0}")]
    ValidationError(#[from] ValidationError),

    #[error("Conversion error: {0}")]
    ConversionError(#[from] ConversionError),
}

#[derive(Error, Debug)]
pub enum ValidationError {
    #[error("Invalid attribute type: {0}")]
    InvalidAttributeType(String),

    #[error("Invalid IP address")]
    InvalidIp,

    #[error("Invalid domain")]
    InvalidDomain,

    #[error("Invalid {0} hash")]
    InvalidHash(&'static str),

    #[error("Invalid URL")]
    InvalidUrl,

    #[error("Invalid email")]
    InvalidEmail,

    #[error("Invalid UUID")]
    InvalidUuid,

    #[error("Invalid timestamp")]
    InvalidTimestamp,

    #[error("Invalid distribution level")]
    InvalidDistribution,

    #[error("Invalid threat level")]
    InvalidThreatLevel,

    #[error("Invalid composite attribute format")]
    InvalidCompositeFormat,

    #[error("Invalid port number")]
    InvalidPort,

    #[error("Invalid MAC address")]
    InvalidMacAddress,

    #[error("Circular reference detected")]
    CircularReference,
}

#[derive(Error, Debug)]
pub enum ConversionError {
    #[error("Unsupported STIX object type: {0}")]
    UnsupportedStixObject(String),

    #[error("Unsupported MISP object template: {0}")]
    UnsupportedMispObject(String),

    #[error("Failed to parse STIX pattern: {0}")]
    PatternParseError(String),

    #[error("Missing required field: {0}")]
    MissingField(String),

    #[error("Incompatible data format")]
    IncompatibleFormat,
}

pub struct ConversionResult<T> {
    pub successful: Vec<T>,
    pub failed: Vec<ConversionFailure>,
}

#[derive(Debug)]
pub struct ConversionFailure {
    pub source_id: String,
    pub error: ConversionError,
}
