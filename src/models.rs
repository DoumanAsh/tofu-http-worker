use serde_derive::{Deserialize, Serialize};

/// Terraform / OpenTofu LockInfo payload
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockInfo<'a> {
    #[serde(rename = "ID")]
    pub id: &'a str,
    #[serde(rename = "Operation", default)]
    #[serde(skip_serializing_if = "str::is_empty")]
    pub operation: &'a str,
    #[serde(rename = "Info", default)]
    #[serde(skip_serializing_if = "str::is_empty")]
    pub info: &'a str,
    #[serde(rename = "Who", default)]
    #[serde(skip_serializing_if = "str::is_empty")]
    pub who: &'a str,
    #[serde(rename = "Version", default)]
    #[serde(skip_serializing_if = "str::is_empty")]
    pub version: &'a str,
    #[serde(rename = "Created", default)]
    #[serde(skip_serializing_if = "str::is_empty")]
    pub created: &'a str,
    #[serde(rename = "Path", default)]
    #[serde(skip_serializing_if = "str::is_empty")]
    pub path: &'a str,
}

#[derive(Deserialize)]
pub struct StateRow {
    pub state: String,
}

#[derive(Deserialize)]
pub struct LockRow {
    lock_info: String,
}

impl LockRow {
    #[inline(always)]
    pub fn lock_info(&self) -> serde_json::Result<LockInfo<'_>> {
        serde_json::from_str(&self.lock_info)
    }
}
