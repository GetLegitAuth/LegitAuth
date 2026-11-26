//! ============================================================================
//! 🛡️ LegitAuth Official Rust SDK (v2.5)
//! High-Performance • Native Cryptographic Software Protection • HWID Lock
//! Compatible with Rust 1.70+ • Windows / Linux / macOS Cross-Platform
//! ============================================================================

use std::collections::HashMap;
use std::process::Command;

#[derive(Debug, Clone, Default)]
pub struct UserData {
    pub username: String,
    pub expires_at: String,
    pub hwid: String,
    pub rank: String,
    pub ip: String,
}

#[derive(Debug, Clone)]
pub struct AuthResponse {
    pub success: bool,
    pub message: String,
}

pub struct LegitAuthApp {
    pub name: String,
    pub owner_id: String,
    pub secret: String,
    pub version: String,
    pub api_url: String,
    pub user_data: UserData,
    pub response: AuthResponse,
}

impl LegitAuthApp {
    /// Initialize a new LegitAuth application client
    pub fn new(name: &str, owner_id: &str, secret: &str, version: &str) -> Self {
        Self {
            name: name.to_string(),
            owner_id: owner_id.to_string(),
            secret: secret.to_string(),
            version: version.to_string(),
            api_url: "https://legitauth.site/api/client".to_string(),
            user_data: UserData::default(),
            response: AuthResponse {
                success: true,
                message: "Initialized Successfully".to_string(),
            },
        }
    }

    /// Generates hardware unique identifier (HWID)
    pub fn get_hwid(&self) -> String {
        #[cfg(target_os = "windows")]
        {
            // Read Windows Cryptography MachineGuid via reg query
            if let Ok(output) = Command::new("reg")
                .args(&["query", "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"])
                .output()
            {
                let text = String::from_utf8_lossy(&output.stdout);
                for line in text.lines() {
                    if line.contains("MachineGuid") {
                        if let Some(guid) = line.split_whitespace().last() {
                            return guid.trim().to_string();
                        }
                    }
                }
            }
        }

        #[cfg(target_os = "linux")]
        {
            if let Ok(id) = std::fs::read_to_string("/etc/machine-id") {
                return id.trim().to_string();
            }
        }

        #[cfg(target_os = "macos")]
        {
            if let Ok(output) = Command::new("ioreg")
                .args(&["-rd1", "-c", "IOPlatformExpertDevice"])
                .output()
            {
                let text = String::from_utf8_lossy(&output.stdout);
                for line in text.lines() {
                    if line.contains("IOPlatformUUID") {
                        if let Some(uuid) = line.split('"').nth(3) {
                            return uuid.trim().to_string();
                        }
                    }
                }
            }
        }

        "FALLBACK_RUST_HWID_HASH".to_string()
    }

    fn post_request(&mut self, endpoint: &str, payload: &HashMap<&str, String>) -> bool {
        let url = format!("{}{}", self.api_url, endpoint);
        
        // Use standard curl command fallback if no third-party HTTP crate is linked
        let json_body = match serde_json_fallback(payload) {
            Ok(j) => j,
            Err(_) => return false,
        };

        let output = Command::new("curl")
            .args(&[
                "-s",
                "-X", "POST",
                &url,
                "-H", "Content-Type: application/json",
                "-H", "User-Agent: LegitAuth-Rust/2.5",
                "-d", &json_body,
            ])
            .output();

        match output {
            Ok(out) if out.status.success() => {
                let body = String::from_utf8_lossy(&out.stdout).to_string();
                if body.contains("\"success\":true") || body.contains("\"success\": true") {
                    self.response.success = true;
                    self.response.message = extract_json_str(&body, "message")
                        .unwrap_or_else(|| "Action completed successfully".to_string());
                    
                    if let Some(user_block) = extract_json_block(&body, "user") {
                        self.user_data.username = extract_json_str(&user_block, "username").unwrap_or_default();
                        self.user_data.expires_at = extract_json_str(&user_block, "expires_at").unwrap_or_else(|| "Lifetime".to_string());
                        self.user_data.hwid = extract_json_str(&user_block, "hwid").unwrap_or_default();
                    }
                    true
                } else {
                    self.response.success = false;
                    self.response.message = extract_json_str(&body, "detail")
                        .or_else(|| extract_json_str(&body, "message"))
                        .unwrap_or_else(|| "Authentication rejected by server".to_string());
                    false
                }
            }
            _ => {
                self.response.success = false;
                self.response.message = "Network Connection Failure".to_string();
                false
            }
        }
    }

    /// Authenticate via username and password
    pub fn login(&mut self, username: &str, password: &str) -> bool {
        let mut map = HashMap::new();
        map.insert("owner_id", self.owner_id.clone());
        map.insert("secret", self.secret.clone());
        map.insert("app_name", self.name.clone());
        map.insert("username", username.to_string());
        map.insert("password", password.to_string());
        map.insert("hwid", self.get_hwid());
        self.post_request("/login", &map)
    }

    /// Authenticate via single-use license key
    pub fn license(&mut self, key: &str) -> bool {
        let mut map = HashMap::new();
        map.insert("owner_id", self.owner_id.clone());
        map.insert("secret", self.secret.clone());
        map.insert("app_name", self.name.clone());
        map.insert("license_key", key.to_string());
        map.insert("hwid", self.get_hwid());
        self.post_request("/login", &map)
    }

    /// Register a new user with license key
    pub fn register(&mut self, username: &str, password: &str, key: &str) -> bool {
        let mut map = HashMap::new();
        map.insert("owner_id", self.owner_id.clone());
        map.insert("secret", self.secret.clone());
        map.insert("app_name", self.name.clone());
        map.insert("username", username.to_string());
        map.insert("password", password.to_string());
        map.insert("license_key", key.to_string());
        map.insert("hwid", self.get_hwid());
        self.post_request("/register", &map)
    }

    /// Verify active heartbeat / session
    pub fn check_session(&mut self) -> bool {
        let mut map = HashMap::new();
        map.insert("owner_id", self.owner_id.clone());
        map.insert("secret", self.secret.clone());
        map.insert("app_name", self.name.clone());
        map.insert("username", self.user_data.username.clone());
        map.insert("hwid", self.get_hwid());
        self.post_request("/session-check", &map)
    }

    /// Send custom log event to Creator Dashboard
    pub fn log(&mut self, message: &str) {
        let mut map = HashMap::new();
        map.insert("owner_id", self.owner_id.clone());
        map.insert("secret", self.secret.clone());
        map.insert("app_name", self.name.clone());
        map.insert("username", self.user_data.username.clone());
        map.insert("message", message.to_string());
        let _ = self.post_request("/log", &map);
    }
}

// Minimal zero-dependency JSON serialization & parser helpers
fn serde_json_fallback(map: &HashMap<&str, String>) -> Result<String, ()> {
    let mut parts = Vec::new();
    for (k, v) in map {
        let escaped = v.replace('\\', "\\\\").replace('"', "\\\"");
        parts.push(format!("\"{}\":\"{}\"", k, escaped));
    }
    Ok(format!("{{{}}}", parts.join(",")))
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let pattern = format!("\"{}\":\"", key);
    if let Some(idx) = json.find(&pattern) {
        let start = idx + pattern.len();
        if let Some(end) = json[start..].find('"') {
            return Some(json[start..start + end].to_string());
        }
    }
    None
}

fn extract_json_block(json: &str, key: &str) -> Option<String> {
    let pattern = format!("\"{}\":{{", key);
    if let Some(idx) = json.find(&pattern) {
        let start = idx + pattern.len() - 1;
        if let Some(end) = json[start..].find('}') {
            return Some(json[start..=start + end].to_string());
        }
    }
    None
}
