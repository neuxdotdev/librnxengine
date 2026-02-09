use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivationRequest {
    pub license_id: Uuid,
    pub hardware_fingerprint: String,
    pub machine_name: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub timestamp: DateTime<Utc>,
    pub nonce: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivationResponse {
    pub activation_id: Uuid,
    pub license_id: Uuid,
    pub activated_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub activation_token: String,
    pub refresh_token: Option<String>,
    pub hardware_bound: bool,
    pub max_activations: u32,
    pub current_activations: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivationRecord {
    pub id: Uuid,
    pub license_id: Uuid,
    pub hardware_fingerprint: String,
    pub machine_name: String,
    pub activated_at: DateTime<Utc>,
    pub last_checkin: DateTime<Utc>,
    pub is_active: bool,
    pub ip_address: Option<String>,
}
