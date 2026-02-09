use serde::{Deserialize, Serialize};
use thiserror::Error;
#[derive(Error, Debug, Clone, Serialize, Deserialize)]
pub enum LicenseError {
    #[error("Crypto error: {0}")]
    CryptoError(String),
    #[error("Signature validation failed")]
    SignatureValidationFailed,
    #[error("License validation failed: {0}")]
    ValidationFailed(String),
    #[error("Invalid license: {0}")]
    InvalidLicense(String),
    #[error("License expired")]
    LicenseExpired,
    #[error("License revoked")]
    LicenseRevoked,
    #[error("Activation limit exceeded")]
    ActivationLimitExceeded,
    #[error("Hardware binding mismatch")]
    HardwareBindingMismatch,
    #[error("Offline validation not allowed")]
    OfflineNotAllowed,
    #[error("Server error: {0}")]
    ServerError(String),
    #[error("Network error: {0}")]
    NetworkError(String),
    #[error("Serialization error: {0}")]
    SerializationError(String),
    #[error("Deserialization error: {0}")]
    DeserializationError(String),
    #[error("IO error: {0}")]
    IoError(String),
    #[error("Configuration error: {0}")]
    ConfigError(String),
    #[error("License not found")]
    LicenseNotFound,
    #[error("Invalid activation token")]
    InvalidActivationToken,
    #[error("Grace period expired")]
    GracePeriodExpired,
}
impl From<std::io::Error> for LicenseError {
    fn from(err: std::io::Error) -> Self {
        LicenseError::IoError(err.to_string())
    }
}
impl From<serde_json::Error> for LicenseError {
    fn from(err: serde_json::Error) -> Self {
        LicenseError::SerializationError(err.to_string())
    }
}
impl From<serde_cbor::Error> for LicenseError {
    fn from(err: serde_cbor::Error) -> Self {
        LicenseError::SerializationError(err.to_string())
    }
}
impl From<reqwest::Error> for LicenseError {
    fn from(err: reqwest::Error) -> Self {
        LicenseError::NetworkError(err.to_string())
    }
}
