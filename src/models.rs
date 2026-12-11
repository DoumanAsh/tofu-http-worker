use serde_derive::{Deserialize, Serialize};

/// Terraform / OpenTofu LockInfo payload
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockInfo {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Operation", default)]
    #[serde(skip_serializing_if = "String::is_empty")]
    pub operation: String,
    #[serde(rename = "Info", default)]
    #[serde(skip_serializing_if = "String::is_empty")]
    pub info: String,
    #[serde(rename = "Who", default)]
    #[serde(skip_serializing_if = "String::is_empty")]
    pub who: String,
    #[serde(rename = "Version", default)]
    #[serde(skip_serializing_if = "String::is_empty")]
    pub version: String,
    #[serde(rename = "Created", default)]
    #[serde(skip_serializing_if = "String::is_empty")]
    pub created: String,
    #[serde(rename = "Path", default)]
    #[serde(skip_serializing_if = "String::is_empty")]
    pub path: String,
}

#[derive(Deserialize)]
pub struct StateRow {
    pub state: String,
}

#[derive(Deserialize)]
pub struct LockRow {
    pub lock_info: String,
}
