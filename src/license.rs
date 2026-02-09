use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicensePayload {
    pub license_id: Uuid,
    pub customer_id: String,
    pub product_id: String,
    pub expires_at: DateTime<Utc>,
    pub issued_at: DateTime<Utc>,
    pub max_activations: u32,
    pub features: Vec<String>,
    pub metadata: serde_json::Value,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct License {
    pub version: u32,
    pub payload: LicensePayload,
    pub signature: Vec<u8>,
    pub algorithm: String,
}
impl License {
    pub fn license_id(&self) -> Uuid {
        self.payload.license_id
    }
    pub fn customer_id(&self) -> &str {
        &self.payload.customer_id
    }
    pub fn product_id(&self) -> &str {
        &self.payload.product_id
    }
    pub fn expires_at(&self) -> DateTime<Utc> {
        self.payload.expires_at
    }
    pub fn features(&self) -> &[String] {
        &self.payload.features
    }
    pub fn has_feature(&self, feature: &str) -> bool {
        self.payload.features.iter().any(|f| f == feature)
    }
    pub fn is_expired(&self) -> bool {
        self.payload.expires_at < Utc::now()
    }
    pub fn days_remaining(&self) -> i64 {
        let now = Utc::now();
        let duration = self.payload.expires_at - now;
        duration.num_days()
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseFeatures {
    pub premium: bool,
    pub api_access: bool,
    pub max_users: u32,
    pub custom_domains: u32,
    pub storage_gb: u32,
    pub support_level: String,
    pub expires_at: Option<DateTime<Utc>>,
}
