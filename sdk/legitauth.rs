//! ============================================================================
//! 🛡️ LegitAuth Official Rust SDK (Ed25519 Cryptographic Edition)
//! Zero External Crates • Pure Rust SHA-256/512 + Ed25519 • Replay-Safe Nonces
//! Rolling Leases • Offline Permits • Remote Variables • Rust 1.70+
//! ============================================================================

#![allow(dead_code)]

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const PINNED_KEY_ID: &str = "__LEGITAUTH_ED25519_KEY_ID__";
const PINNED_PUBLIC_PEM: &str = "__LEGITAUTH_ED25519_PUBLIC_PEM__";
const API_PREFIX: &str = "/api/client/v3";

#[derive(Debug, Clone, Default)]
pub struct UserData {
    pub username: String,
    pub expires_at: String,
    pub hwid: String,
    pub rank: String,
    pub ip: String,
    pub license_key: String,
    pub identity_id: String,
    pub plan: String,
}

#[derive(Debug, Clone)]
pub struct AuthResponse {
    pub success: bool,
    pub message: String,
    pub code: String,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateInfo {
    pub update_available: bool,
    pub current_version: String,
    pub latest_version: String,
    pub download_url: String,
    pub changelog: String,
    pub force_update: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DeviceStartInfo {
    pub device_code: String,
    pub user_code: String,
    pub verification_url: String,
    pub expires_in_seconds: i64,
    pub poll_interval_seconds: i64,
}

pub struct LegitAuthApp {
    pub name: String,
    pub owner_id: String,
    pub secret: String,
    pub version: String,
    pub api_url: String,
    pub user_data: UserData,
    pub response: AuthResponse,
    pub dev_message: String,
    pub server_version: String,

    response_keys: HashMap<String, String>,
    seed: [u8; 32],
    public_pem: String,
    installation_hash: String,
    storage_dir: PathBuf,
    storage_name: String,

    token: String,
    session_id: String,
    identity_id: String,
    app_id: String,
    slot: String,
    cred_kind: String,
    cred_salt: String,
    cred_verifier: String,
    identity_snapshot: JsonNode,
    offline_record: JsonNode,
    offline_session: bool,
    deadline_ms: u64,
    server_epoch_ms: u64,
    anchor_instant: Option<Instant>,
    anchor_wall_ms: u64,
    heartbeat_sec: f64,
    jitter_sec: f64,
    cached_hwid: String,
}

impl LegitAuthApp {
    /// Initialize a new LegitAuth application client with Ed25519 security.
    pub fn new(name: &str, owner_id: &str, secret: &str, version: &str) -> Self {
        let hwid = Self::compute_hwid();
        let base_url = "https://legitauth.site".to_string();
        let storage_dir = default_state_dir();
        let _ = fs::create_dir_all(&storage_dir);

        let mut response_keys = HashMap::new();
        if !PINNED_PUBLIC_PEM.starts_with("__LEGITAUTH") && !PINNED_PUBLIC_PEM.trim().is_empty() {
            let pem = PINNED_PUBLIC_PEM.replace("\\n", "\n");
            if let Some((_, kid)) = pem_to_raw32_and_kid(&pem) {
                response_keys.insert(kid, pem);
            }
        }

        let ident_name = format!("legitauth.v3.identity.{}", sha256_hex(format!("{}\n{}", base_url, hwid).as_bytes()));
        let seed = load_or_create_seed(&storage_dir, &ident_name);
        let pub32 = ed_pub_from_seed(&seed);
        let public_pem = pem_from_raw32(&pub32);
        let (_, installation_hash) = pem_to_raw32_and_kid(&public_pem).unwrap_or(([0u8; 32], String::new()));
        let storage_name = format!("legitauth.v3.{}", sha256_hex(format!("{}\n{}\n{}\n{}", base_url, owner_id, name, hwid).as_bytes()));

        Self {
            name: name.to_string(),
            owner_id: owner_id.to_string(),
            secret: secret.to_string(),
            version: version.to_string(),
            api_url: base_url,
            user_data: UserData::default(),
            response: AuthResponse {
                success: true,
                message: "Initialized Successfully".to_string(),
                code: "OK".to_string(),
            },
            dev_message: String::new(),
            server_version: String::new(),
            response_keys,
            seed,
            public_pem,
            installation_hash,
            storage_dir,
            storage_name,
            token: String::new(),
            session_id: String::new(),
            identity_id: String::new(),
            app_id: String::new(),
            slot: String::new(),
            cred_kind: String::new(),
            cred_salt: String::new(),
            cred_verifier: String::new(),
            identity_snapshot: JsonNode::Null,
            offline_record: JsonNode::Null,
            offline_session: false,
            deadline_ms: 0,
            server_epoch_ms: 0,
            anchor_instant: None,
            anchor_wall_ms: 0,
            heartbeat_sec: 60.0,
            jitter_sec: 5.0,
            cached_hwid: hwid,
        }
    }

    pub fn set_api_url(&mut self, url: &str) {
        let mut clean = url.trim().trim_end_matches('/').to_string();
        if clean.ends_with("/api/client/v3") {
            clean.truncate(clean.len() - 14);
        } else if clean.ends_with("/api/client") {
            clean.truncate(clean.len() - 11);
        }
        let hwid = self.get_hwid();
        self.api_url = clean;
        self.storage_name = format!("legitauth.v3.{}", sha256_hex(format!("{}\n{}\n{}\n{}", self.api_url, self.owner_id, self.name, hwid).as_bytes()));
    }

    pub fn pin_public_key_pem(&mut self, pem: &str) {
        if let Some((_, kid)) = pem_to_raw32_and_kid(pem) {
            self.response_keys.insert(kid, pem.to_string());
        }
    }

    pub fn get_hwid(&self) -> String {
        if !self.cached_hwid.is_empty() {
            return self.cached_hwid.clone();
        }
        Self::compute_hwid()
    }

    fn compute_hwid() -> String {
        let mut parts: Vec<String> = Vec::new();
        #[cfg(target_os = "windows")]
        {
            if let Ok(output) = Command::new("reg")
                .args(&["query", "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"])
                .output()
            {
                let text = String::from_utf8_lossy(&output.stdout);
                for line in text.lines() {
                    if line.contains("MachineGuid") {
                        if let Some(guid) = line.split_whitespace().last() {
                            parts.push(guid.trim().to_string());
                        }
                    }
                }
            }
            if let Ok(output) = Command::new("whoami").args(&["/user"]).output() {
                let text = String::from_utf8_lossy(&output.stdout);
                for line in text.lines() {
                    if line.contains("S-1-") {
                        if let Some(sid) = line.split_whitespace().last() {
                            parts.push(sid.trim().to_string());
                            break;
                        }
                    }
                }
            }
            if let Ok(output) = Command::new("powershell")
                .args(&[
                    "-NoProfile", "-NonInteractive", "-Command",
                    "$u=(Get-CimInstance Win32_ComputerSystemProduct).UUID; $b=(Get-CimInstance Win32_BaseBoard).SerialNumber; \"$u|$b\"",
                ])
                .output()
            {
                let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if !text.is_empty() && text != "|" {
                    parts.push(text);
                }
            }
        }
        #[cfg(target_os = "linux")]
        {
            if let Ok(id) = fs::read_to_string("/etc/machine-id") {
                parts.push(id.trim().to_string());
            }
        }
        #[cfg(target_os = "macos")]
        {
            if let Ok(output) = Command::new("ioreg").args(&["-rd1", "-c", "IOPlatformExpertDevice"]).output() {
                let text = String::from_utf8_lossy(&output.stdout);
                for line in text.lines() {
                    if line.contains("IOPlatformUUID") {
                        if let Some(uuid) = line.split('"').nth(3) {
                            parts.push(uuid.trim().to_string());
                        }
                    }
                }
            }
        }
        let raw = if parts.is_empty() {
            "FALLBACK_RUST_HWID".to_string()
        } else {
            parts.join("|")
        };
        sha256_hex(raw.as_bytes())
    }

    fn wall_ms() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
    }

    fn anchor_clock(&mut self, server_ms: u64) {
        self.server_epoch_ms = server_ms;
        self.anchor_instant = Some(Instant::now());
        self.anchor_wall_ms = Self::wall_ms();
    }

    fn trusted_now_ms(&self) -> u64 {
        match self.anchor_instant {
            Some(inst) if self.server_epoch_ms > 0 => self.server_epoch_ms + inst.elapsed().as_millis() as u64,
            _ => Self::wall_ms(),
        }
    }

    pub fn has_access(&self) -> bool {
        (!self.token.is_empty() && self.deadline_ms > self.trusted_now_ms()) || (self.offline_session && self.valid_offline_record(&self.offline_record))
    }

    fn http_call(&self, method: &str, path: &str, body: &str, extra_headers: &[(&str, &str)]) -> Result<(u16, String), String> {
        let url = format!("{}{}", self.api_url.trim_end_matches('/'), path);
        let marker = "__LEGITAUTH_HTTP_STATUS__:";
        let fmt_str = format!("\n{}{{http_code}}", marker);
        let mut cmd = Command::new("curl");
        cmd.args(&["-sS", "--max-time", "15", "-X", method, &url, "-w", &fmt_str, "-H", "Content-Type: application/json", "-H", "User-Agent: LegitAuth-Rust/3.0"]);
        for (k, v) in extra_headers {
            cmd.arg("-H").arg(format!("{}: {}", k, v));
        }
        if method != "GET" {
            cmd.arg("--data-binary").arg(body);
        }
        let out = cmd.output().map_err(|e| format!("curl exec error: {}", e))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).to_string());
        }
        let full = String::from_utf8_lossy(&out.stdout).to_string();
        if let Some(pos) = full.rfind(marker) {
            let text = full[..pos].trim_end_matches(&['\r', '\n'][..]).to_string();
            let code = full[pos + marker.len()..].trim().parse::<u16>().unwrap_or(0);
            if code == 0 {
                return Err("Network connection failure".to_string());
            }
            Ok((code, text))
        } else {
            Err("Malformed HTTP response".to_string())
        }
    }

    fn ensure_server_key(&mut self) -> bool {
        if !self.response_keys.is_empty() {
            return true;
        }
        let path = format!("{}/public-key", API_PREFIX);
        let Ok((200, text)) = self.http_call("GET", &path, "", &[]) else {
            self.response = AuthResponse { success: false, message: "Unable to contact public-key endpoint.".into(), code: "NETWORK_ERROR".into() };
            return false;
        };
        let Ok(doc) = parse_json(&text) else { return false; };
        let pem = doc.str("publicKeyPem");
        let kid = doc.str("keyId");
        if let Some((_, computed)) = pem_to_raw32_and_kid(&pem) {
            if computed == kid {
                self.response_keys.insert(kid, pem);
                return true;
            }
        }
        self.response = AuthResponse { success: false, message: "Invalid Ed25519 public key payload.".into(), code: "RESPONSE_INVALID".into() };
        false
    }

    fn send_signed(&mut self, path: &str, body_obj: &JsonNode, authenticated: bool) -> (bool, JsonNode, String) {
        if !self.ensure_server_key() {
            return (false, JsonNode::Null, self.response.code.clone());
        }
        let body_json = body_obj.dump();
        let body_sha = sha256_hex(body_json.as_bytes());
        let nonce = hex_encode(&random_bytes(24));
        let ts = self.trusted_now_ms().to_string();

        let mut sig_header = String::new();
        let mut auth_header = String::new();
        if authenticated {
            if self.token.is_empty() {
                self.response = AuthResponse { success: false, message: "Sign in first.".into(), code: "NOT_SIGNED_IN".into() };
                return (false, JsonNode::Null, "NOT_SIGNED_IN".into());
            }
            let proof = JsonNode::obj(&[
                ("type", JsonNode::Str("legitauth.request.v3".into())),
                ("method", JsonNode::Str("POST".into())),
                ("path", JsonNode::Str(path.into())),
                ("bodySha256", JsonNode::Str(body_sha.clone())),
                ("nonce", JsonNode::Str(nonce.clone())),
                ("timestamp", JsonNode::Str(ts.clone())),
                ("tokenHash", JsonNode::Str(sha256_hex(self.token.as_bytes()))),
            ]).dump();
            sig_header = ed_sign_b64(&self.seed, proof.as_bytes());
            auth_header = format!("Bearer {}", self.token);
        }

        let mut hdrs = vec![("X-LegitAuth-Nonce", nonce.as_str())];
        if authenticated {
            hdrs.push(("Authorization", auth_header.as_str()));
            hdrs.push(("X-LegitAuth-Timestamp", ts.as_str()));
            hdrs.push(("X-LegitAuth-Signature", sig_header.as_str()));
        }

        let (status, raw) = match self.http_call("POST", path, &body_json, &hdrs) {
            Ok(v) => v,
            Err(e) => {
                self.response = AuthResponse { success: false, message: format!("Network error: {}", e), code: "NETWORK_ERROR".into() };
                return (false, JsonNode::Null, "NETWORK_ERROR".into());
            }
        };

        let Ok(outer) = parse_json(&raw) else {
            self.response = AuthResponse { success: false, message: "Invalid JSON server response.".into(), code: "RESPONSE_INVALID".into() };
            return (false, JsonNode::Null, "RESPONSE_INVALID".into());
        };
        let Some(ver) = outer.get("verification") else {
            self.response = AuthResponse { success: false, message: "Missing verification block.".into(), code: "RESPONSE_INVALID".into() };
            return (false, JsonNode::Null, "RESPONSE_INVALID".into());
        };
        let key_id = ver.str("keyId");
        let signed_payload = ver.str("signedPayload");
        let sig_b64 = ver.str("signature");
        let Some(pem) = self.response_keys.get(&key_id) else {
            self.response = AuthResponse { success: false, message: "Untrusted server keyId.".into(), code: "RESPONSE_INVALID".into() };
            return (false, JsonNode::Null, "RESPONSE_INVALID".into());
        };
        let Some((pub32, computed_kid)) = pem_to_raw32_and_kid(pem) else {
            return (false, JsonNode::Null, "RESPONSE_INVALID".into());
        };
        if computed_kid != key_id || !ed_verify_raw32(&pub32, signed_payload.as_bytes(), &sig_b64) {
            self.response = AuthResponse { success: false, message: "Server Ed25519 signature verification failed.".into(), code: "RESPONSE_INVALID".into() };
            return (false, JsonNode::Null, "RESPONSE_INVALID".into());
        }
        let Ok(claims) = parse_json(&signed_payload) else {
            return (false, JsonNode::Null, "RESPONSE_INVALID".into());
        };
        let outer_copy = outer.without("verification");
        let req_ok = claims.get("request").map(|r| {
            r.str("method") == "POST" && r.str("path") == path && r.str("nonce") == nonce && r.str("bodySha256") == body_sha
        }).unwrap_or(false);
        let resp_ok = claims.get("response").map(|r| JsonNode::equals(r, &outer_copy)).unwrap_or(false);
        if claims.str("type") != "legitauth.response.v3" || claims.str("keyId") != key_id || claims.i64("httpStatus") != status as i64 || !req_ok || !resp_ok {
            self.response = AuthResponse { success: false, message: "Signed response claims mismatch.".into(), code: "RESPONSE_INVALID".into() };
            return (false, JsonNode::Null, "RESPONSE_INVALID".into());
        }

        self.anchor_clock(parse_iso_utc_ms(&claims.str("serverTime")));
        let verified = claims.get("response").cloned().unwrap_or(JsonNode::Null);
        let code = verified.str("code");
        let msg = verified.str("message");
        let data = verified.get("data").cloned().unwrap_or(JsonNode::Null);

        if !verified.bool_val("success") || status >= 400 {
            self.response = AuthResponse { success: false, message: if msg.is_empty() { "Authentication failed.".into() } else { msg }, code: code.clone() };
            return (false, data, code);
        }
        self.response = AuthResponse { success: true, message: if msg.is_empty() { "OK".into() } else { msg }, code: code.clone() };
        (true, data, code)
    }

    pub fn init(&mut self) -> bool {
        let path = format!("{}/initialize", API_PREFIX);
        let req = JsonNode::obj(&[
            ("owner_id", JsonNode::Str(self.owner_id.clone())),
            ("secret", JsonNode::Str(self.secret.clone())),
            ("app_name", JsonNode::Str(self.name.clone())),
            ("version", JsonNode::Str(self.version.clone())),
        ]);
        let (ok, data, _) = self.send_signed(&path, &req, false);
        if ok {
            self.app_id = data.str("appId");
            self.dev_message = data.str("devMessage");
            self.server_version = data.str("version");
        }
        ok
    }

    fn apply_user(&mut self, data: &JsonNode) {
        self.identity_id = data.str("identityId");
        self.user_data.identity_id = self.identity_id.clone();
        if let Some(ident) = data.get("identity") {
            let t = ident.str("type");
            let uname = if t == "user" { ident.str("name") } else { String::new() };
            let mut lkey = ident.str("licenseKey");
            if lkey.is_empty() && t == "license" { lkey = ident.str("name"); }
            self.user_data.username = if !uname.is_empty() { uname } else { lkey.clone() };
            self.user_data.license_key = lkey;
            self.user_data.hwid = ident.str("hwid");
            self.user_data.ip = ident.str("ipAddress");
            self.user_data.plan = ident.str("plan");
            self.user_data.rank = if self.user_data.plan.is_empty() { "Member".into() } else { self.user_data.plan.clone() };
            let exp = ident.str("expiry");
            self.user_data.expires_at = if exp.is_empty() { "Lifetime".into() } else { exp };
        }
    }

    fn slot_of(kind: &str, val: &str) -> String {
        let norm = if kind == "user" { val.trim().to_lowercase() } else { val.trim().to_string() };
        sha256_hex(format!("{}\n{}", kind, norm).as_bytes())
    }

    fn auth_core(&mut self, kind: &str, username: &str, password: &str, key: &str) -> bool {
        if !self.token.is_empty() || self.offline_session {
            self.logout_inner(false);
        }
        let ch_path = format!("{}/challenge", API_PREFIX);
        let ch_req = JsonNode::obj(&[
            ("owner_id", JsonNode::Str(self.owner_id.clone())),
            ("secret", JsonNode::Str(self.secret.clone())),
            ("app_name", JsonNode::Str(self.name.clone())),
            ("installationPublicKey", JsonNode::Str(self.public_pem.clone())),
        ]);
        let (ok, ch_data, code) = self.send_signed(&ch_path, &ch_req, false);
        if !ok {
            if code == "NETWORK_ERROR" && kind != "register" {
                return self.try_offline_login(kind, username, password, key);
            }
            return false;
        }

        let op_raw = JsonNode::obj(&[
            ("type", JsonNode::Str(if kind == "license" { "license".into() } else { "user".into() })),
            ("owner_id", JsonNode::Str(self.owner_id.clone())),
            ("secret", JsonNode::Str(self.secret.clone())),
            ("app_name", JsonNode::Str(self.name.clone())),
            ("version", JsonNode::Str(self.version.clone())),
            ("hwid", JsonNode::Str(self.get_hwid())),
            ("pc_name", JsonNode::Str("RustClient".into())),
            ("username", JsonNode::Str(username.into())),
            ("password", JsonNode::Str(password.into())),
            ("license_key", JsonNode::Str(key.into())),
        ]).dump();
        let proof = JsonNode::obj(&[
            ("challenge", JsonNode::Str(ch_data.str("payload"))),
            ("operation", JsonNode::Str(op_raw.clone())),
        ]).dump();
        let sig = ed_sign_b64(&self.seed, proof.as_bytes());
        let route = if kind == "register" { format!("{}/register", API_PREFIX) } else { format!("{}/login", API_PREFIX) };
        let auth_req = JsonNode::obj(&[
            ("challengeId", JsonNode::Str(ch_data.str("challengeId"))),
            ("operationPayload", JsonNode::Str(op_raw)),
            ("signature", JsonNode::Str(sig)),
        ]);
        let (ok2, data, _) = self.send_signed(&route, &auth_req, false);
        if !ok2 {
            return false;
        }

        self.token = data.str("token");
        self.session_id = data.str("sessionId");
        self.app_id = data.str("application");
        self.dev_message = data.str("devMessage");
        self.server_version = data.str("appVersion");
        self.deadline_ms = parse_iso_utc_ms(&data.str("accessDeadline"));
        let hb = data.i64("heartbeatSeconds");
        if hb > 0 { self.heartbeat_sec = (hb as f64).clamp(5.0, 3600.0); }
        let jt = data.i64("jitterSeconds");
        if jt >= 0 { self.jitter_sec = (jt as f64).clamp(0.0, 15.0); }
        self.apply_user(&data);
        self.identity_snapshot = JsonNode::obj(&[
            ("identityId", JsonNode::Str(self.identity_id.clone())),
            ("identity", data.get("identity").cloned().unwrap_or(JsonNode::Null)),
        ]);

        let cred_kind = if kind == "license" { "license" } else { "user" };
        let sec = if cred_kind == "user" { password } else { key };
        let salt = random_bytes(16);
        self.cred_kind = cred_kind.into();
        self.cred_salt = b64_encode(&salt);
        self.cred_verifier = pbkdf2_sha256_b64(sec, &salt);
        self.slot = Self::slot_of(cred_kind, if cred_kind == "user" { username } else { key });
        self.offline_session = false;
        true
    }

    pub fn login(&mut self, username: &str, password: &str) -> bool { self.auth_core("user", username, password, "") }
    pub fn license(&mut self, key: &str) -> bool { self.auth_core("license", "", "", key) }
    pub fn register(&mut self, username: &str, password: &str, key: &str) -> bool { self.auth_core("register", username, password, key) }

    pub fn check_session(&mut self) -> bool {
        let path = format!("{}/session/check", API_PREFIX);
        let (ok, data, _) = self.send_signed(&path, &JsonNode::obj(&[]), true);
        if ok {
            self.deadline_ms = parse_iso_utc_ms(&data.str("accessDeadline"));
            self.apply_user(&data);
        }
        ok
    }

    pub fn get_var(&mut self, var_name: &str) -> Option<String> {
        let path = format!("{}/data/get", API_PREFIX);
        let (ok, data, _) = self.send_signed(&path, &JsonNode::obj(&[("name", JsonNode::Str(var_name.into()))]), true);
        if ok { Some(data.str("value")) } else { None }
    }

    pub fn get_metadata(&mut self, key: &str) -> Option<String> {
        let path = format!("{}/metadata/get", API_PREFIX);
        let (ok, data, _) = self.send_signed(&path, &JsonNode::obj(&[("key", JsonNode::Str(key.into()))]), true);
        if ok { Some(data.str("value")) } else { None }
    }

    pub fn get_flag(&mut self, key: &str, default_val: bool) -> bool {
        let path = format!("{}/flags/check", API_PREFIX);
        let (ok, data, _) = self.send_signed(&path, &JsonNode::obj(&[("key", JsonNode::Str(key.into()))]), true);
        if ok {
            matches!(data.get("enabled"), Some(JsonNode::Bool(true)))
        } else {
            default_val
        }
    }

    pub fn get_script(&mut self, script_name: &str) -> Option<(String, String)> {
        let path = format!("{}/scripts/get", API_PREFIX);
        let (ok, data, _) = self.send_signed(&path, &JsonNode::obj(&[("name", JsonNode::Str(script_name.into()))]), true);
        if !ok { return None; }
        let signed_payload = data.str("signedPayload");
        let sig = data.str("signature");
        let Ok(claims) = parse_json(&signed_payload) else {
            self.response = AuthResponse { success: false, message: "Invalid script payload.".into(), code: "SCRIPT_INVALID".into() };
            return None;
        };
        let kid = claims.str("keyId");
        let Some(pem) = self.response_keys.get(&kid) else { return None; };
        let Some((pub32, computed)) = pem_to_raw32_and_kid(pem) else { return None; };
        if computed != kid || !ed_verify_raw32(&pub32, signed_payload.as_bytes(), &sig) {
            self.response = AuthResponse { success: false, message: "Signed script verification failed.".into(), code: "SCRIPT_INVALID".into() };
            return None;
        }
        let content = data.str("content");
        let csha = sha256_hex(content.as_bytes());
        if claims.str("type") != "legitauth.script.v1"
            || claims.str("name") != script_name
            || claims.str("sha256") != csha
            || (!self.app_id.is_empty() && claims.str("appId") != self.app_id)
        {
            self.response = AuthResponse { success: false, message: "Signed script claim mismatch.".into(), code: "SCRIPT_INVALID".into() };
            return None;
        }
        let mut rt = claims.str("runtime");
        if rt.is_empty() { rt = data.str("runtime"); }
        Some((rt, content))
    }

    pub fn change_password(&mut self, current_password: &str, new_password: &str) -> bool {
        let path = format!("{}/account/password", API_PREFIX);
        let req = JsonNode::obj(&[
            ("currentPassword", JsonNode::Str(current_password.into())),
            ("newPassword", JsonNode::Str(new_password.into())),
        ]);
        let (ok, _, _) = self.send_signed(&path, &req, true);
        if ok && self.cred_kind == "user" {
            let salt = random_bytes(16);
            self.cred_salt = b64_encode(&salt);
            self.cred_verifier = pbkdf2_sha256_b64(new_password, &salt);
        }
        ok
    }

    pub fn check_update(&mut self) -> Option<UpdateInfo> {
        let path = format!("{}/update/check", API_PREFIX);
        let req = JsonNode::obj(&[
            ("owner_id", JsonNode::Str(self.owner_id.clone())),
            ("secret", JsonNode::Str(self.secret.clone())),
            ("app_name", JsonNode::Str(self.name.clone())),
            ("version", JsonNode::Str(self.version.clone())),
        ]);
        let (ok, data, _) = self.send_signed(&path, &req, false);
        if ok {
            Some(UpdateInfo {
                update_available: matches!(data.get("updateAvailable"), Some(JsonNode::Bool(true))),
                current_version: data.str("currentVersion"),
                latest_version: data.str("latestVersion"),
                download_url: data.str("downloadUrl"),
                changelog: data.str("changelog"),
                force_update: matches!(data.get("forceUpdate"), Some(JsonNode::Bool(true))),
            })
        } else {
            None
        }
    }

    pub fn device_start(&mut self) -> Option<DeviceStartInfo> {
        let path = format!("{}/device/start", API_PREFIX);
        let req = JsonNode::obj(&[
            ("owner_id", JsonNode::Str(self.owner_id.clone())),
            ("secret", JsonNode::Str(self.secret.clone())),
            ("app_name", JsonNode::Str(self.name.clone())),
            ("hwid", JsonNode::Str(self.get_hwid())),
            ("installationPublicKey", JsonNode::Str(self.public_pem.clone())),
        ]);
        let (ok, data, _) = self.send_signed(&path, &req, false);
        if ok {
            Some(DeviceStartInfo {
                device_code: data.str("deviceCode"),
                user_code: data.str("userCode"),
                verification_url: data.str("verificationUrl"),
                expires_in_seconds: data.i64("expiresInSeconds"),
                poll_interval_seconds: data.i64("pollIntervalSeconds"),
            })
        } else {
            None
        }
    }

    pub fn device_poll(&mut self, device_code: &str) -> bool {
        let proof = JsonNode::obj(&[
            ("action", JsonNode::Str("devicePoll".into())),
            ("deviceCode", JsonNode::Str(device_code.into())),
        ]).dump();
        let sig = ed_sign_b64(&self.seed, proof.as_bytes());
        let path = format!("{}/device/poll", API_PREFIX);
        let req = JsonNode::obj(&[
            ("deviceCode", JsonNode::Str(device_code.into())),
            ("signature", JsonNode::Str(sig)),
        ]);
        let (ok, data, _) = self.send_signed(&path, &req, false);
        if ok && data.str("status") == "approved" && !data.str("token").is_empty() {
            self.token = data.str("token");
            self.session_id = data.str("sessionId");
            self.app_id = data.str("application");
            self.dev_message = data.str("devMessage");
            self.server_version = data.str("appVersion");
            self.deadline_ms = parse_iso_utc_ms(&data.str("accessDeadline"));
            let hb = data.i64("heartbeatSeconds");
            if hb > 0 { self.heartbeat_sec = (hb as f64).clamp(5.0, 3600.0); }
            let jt = data.i64("jitterSeconds");
            if jt >= 0 { self.jitter_sec = (jt as f64).clamp(0.0, 15.0); }
            self.apply_user(&data);
            self.identity_snapshot = JsonNode::obj(&[
                ("identityId", JsonNode::Str(self.identity_id.clone())),
                ("identity", data.get("identity").cloned().unwrap_or(JsonNode::Null)),
            ]);
            self.offline_session = false;
            return true;
        }
        false
    }

    pub fn spawn_heartbeat(app: std::sync::Arc<std::sync::Mutex<Self>>) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || loop {
            let (wait_ms, active) = {
                let guard = app.lock().unwrap();
                let r = random_bytes(2);
                let frac = (((u16::from_le_bytes([r[0], r[1]]) % 2000) as f64) / 1000.0) - 1.0;
                let secs = (guard.heartbeat_sec + frac * guard.jitter_sec).max(5.0);
                ((secs * 1000.0) as u64, !guard.token.is_empty())
            };
            if !active { break; }
            std::thread::sleep(std::time::Duration::from_millis(wait_ms));
            let mut guard = app.lock().unwrap();
            if guard.token.is_empty() { break; }
            guard.check_session();
        })
    }

    pub fn save_credentials(&self, username: &str, password: &str) -> bool {
        let payload = JsonNode::obj(&[
            ("username", JsonNode::Str(username.into())),
            ("password", JsonNode::Str(password.into())),
        ]).dump();
        let key = format!("{}.credentials", self.storage_name);
        let p = state_file_path(&self.storage_dir, &key);
        #[cfg(target_os = "windows")]
        {
            let b64 = b64_encode(payload.as_bytes());
            if let Ok(out) = Command::new("powershell")
                .args(&["-NoProfile", "-NonInteractive", "-Command", "Add-Type -AssemblyName System.Security; $b=[Convert]::FromBase64String($env:LA_IN); [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect($b,$null,'CurrentUser'))"])
                .env("LA_IN", &b64)
                .output()
            {
                let enc = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !enc.is_empty() {
                    return fs::write(p, format!("DPAPI1:{}", enc)).is_ok();
                }
            }
        }
        fs::write(p, payload).is_ok()
    }

    pub fn load_credentials(&self) -> Option<(String, String)> {
        let key = format!("{}.credentials", self.storage_name);
        let raw = fs::read_to_string(state_file_path(&self.storage_dir, &key)).ok()?;
        let json_str = if let Some(rest) = raw.strip_prefix("DPAPI1:") {
            #[cfg(target_os = "windows")]
            {
                let out = Command::new("powershell")
                    .args(&["-NoProfile", "-NonInteractive", "-Command", "Add-Type -AssemblyName System.Security; $b=[Convert]::FromBase64String($env:LA_IN); [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect($b,$null,'CurrentUser'))"])
                    .env("LA_IN", rest.trim())
                    .output()
                    .ok()?;
                String::from_utf8_lossy(&out.stdout).to_string()
            }
            #[cfg(not(target_os = "windows"))]
            { return None; }
        } else {
            raw
        };
        let doc = parse_json(&json_str).ok()?;
        let u = doc.str("username");
        if u.is_empty() { None } else { Some((u, doc.str("password"))) }
    }

    pub fn clear_credentials(&self) -> bool {
        let key = format!("{}.credentials", self.storage_name);
        let p = state_file_path(&self.storage_dir, &key);
        if p.exists() { fs::remove_file(p).is_ok() } else { true }
    }

    pub fn save_offline(&mut self) -> bool {
        if self.token.is_empty() || self.cred_kind.is_empty() {
            self.response = AuthResponse { success: false, message: "Sign in online first.".into(), code: "NOT_SIGNED_IN".into() };
            return false;
        }
        let ch_path = format!("{}/offline/challenge", API_PREFIX);
        let (ok, ch_data, _) = self.send_signed(&ch_path, &JsonNode::obj(&[]), true);
        if !ok { return false; }
        let op = JsonNode::obj(&[("action", JsonNode::Str("offlinePermit".into())), ("sessionId", JsonNode::Str(self.session_id.clone()))]).dump();
        let proof = JsonNode::obj(&[("challenge", JsonNode::Str(ch_data.str("payload"))), ("operation", JsonNode::Str(op))]).dump();
        let sig = ed_sign_b64(&self.seed, proof.as_bytes());
        let p_path = format!("{}/offline/permit", API_PREFIX);
        let (ok2, permit_data, _) = self.send_signed(&p_path, &JsonNode::obj(&[("challengeId", JsonNode::Str(ch_data.str("challengeId"))), ("signature", JsonNode::Str(sig))]), true);
        if !ok2 { return false; }

        let rec = JsonNode::obj(&[
            ("appId", JsonNode::Str(self.app_id.clone())),
            ("identityId", JsonNode::Str(self.identity_id.clone())),
            ("kind", JsonNode::Str(self.cred_kind.clone())),
            ("salt", JsonNode::Str(self.cred_salt.clone())),
            ("verifier", JsonNode::Str(self.cred_verifier.clone())),
            ("iterations", JsonNode::Num("120000".into())),
            ("permit", permit_data),
            ("trustedTime", JsonNode::Num((self.trusted_now_ms() as i64).to_string())),
            ("localTime", JsonNode::Num((Self::wall_ms() as i64).to_string())),
            ("user", self.identity_snapshot.clone()),
        ]);
        if !self.valid_offline_record(&rec) {
            self.response = AuthResponse { success: false, message: "Offline permit failed verification.".into(), code: "OFFLINE_INVALID".into() };
            return false;
        }
        let key = format!("{}.offline.{}", self.storage_name, self.slot);
        fs::write(state_file_path(&self.storage_dir, &key), rec.dump()).is_ok()
    }

    fn valid_offline_record(&self, rec: &JsonNode) -> bool {
        if Self::wall_ms() < self.anchor_wall_ms || (Self::wall_ms() as i64) < rec.i64("localTime") { return false; }
        let Some(permit) = rec.get("permit") else { return false; };
        let payload = permit.str("signedPayload");
        let sig = permit.str("signature");
        let Ok(claims) = parse_json(&payload) else { return false; };
        let kid = claims.str("keyId");
        let Some(pem) = self.response_keys.get(&kid) else { return false; };
        let Some((pub32, computed)) = pem_to_raw32_and_kid(pem) else { return false; };
        if computed != kid || !ed_verify_raw32(&pub32, payload.as_bytes(), &sig) { return false; }
        let rec_now = if self.server_epoch_ms > 0 {
            self.trusted_now_ms() as i64
        } else {
            rec.i64("trustedTime") + (Self::wall_ms() as i64 - rec.i64("localTime"))
        };
        let issued = claims.i64("issuedAt");
        let expires = claims.i64("expiresAt");
        claims.str("type") == "legitauth.offline.v1"
            && claims.str("appId") == rec.str("appId")
            && claims.str("subjectId") == rec.str("identityId")
            && claims.str("installationKeyHash") == self.installation_hash
            && rec_now + 5000 >= issued
            && rec_now < expires
            && (expires - issued) <= 2_592_000_000
            && rec_now + 1000 >= rec.i64("trustedTime")
    }

    fn try_offline_login(&mut self, kind: &str, username: &str, password: &str, key: &str) -> bool {
        let s = Self::slot_of(kind, if kind == "user" { username } else { key });
        let fkey = format!("{}.offline.{}", self.storage_name, s);
        let Ok(raw) = fs::read_to_string(state_file_path(&self.storage_dir, &fkey)) else { return false; };
        let Ok(rec) = parse_json(&raw) else { return false; };
        if !self.valid_offline_record(&rec) { return false; }
        let salt = b64_decode(&rec.str("salt"));
        let iters = if rec.i64("iterations") > 0 { rec.i64("iterations") as u32 } else { 60000 };
        let actual = pbkdf2_sha256_b64_iters(if kind == "user" { password } else { key }, &salt, iters);
        if actual != rec.str("verifier") {
            self.response = AuthResponse { success: false, message: "Incorrect offline credentials.".into(), code: "INVALID_CREDENTIALS".into() };
            return false;
        }
        if self.server_epoch_ms == 0 {
            let t = (rec.i64("trustedTime") + Self::wall_ms() as i64 - rec.i64("localTime")) as u64;
            self.anchor_clock(t);
        }
        self.app_id = rec.str("appId");
        self.identity_id = rec.str("identityId");
        self.slot = s;
        self.offline_record = rec.clone();
        self.offline_session = true;
        if let Some(u) = rec.get("user").cloned() {
            self.apply_user(&u);
        }
        self.response = AuthResponse { success: true, message: "Signed in with verified offline permit.".into(), code: "OFFLINE_ACCESS".into() };
        true
    }

    pub fn log(&mut self, message: &str) {
        let path = format!("{}/logs/add", API_PREFIX);
        let _ = self.send_signed(&path, &JsonNode::obj(&[("message", JsonNode::Str(message.into()))]), true);
    }

    pub fn logout(&mut self) {
        self.logout_inner(true);
    }

    fn logout_inner(&mut self, clear_offline: bool) {
        if !self.token.is_empty() {
            let path = format!("{}/session/logout", API_PREFIX);
            let _ = self.send_signed(&path, &JsonNode::obj(&[]), true);
        }
        self.token.clear();
        self.session_id.clear();
        self.deadline_ms = 0;
        self.offline_session = false;
        self.user_data = UserData::default();
        if clear_offline && !self.slot.is_empty() {
            let fkey = format!("{}.offline.{}", self.storage_name, self.slot);
            let _ = fs::remove_file(state_file_path(&self.storage_dir, &fkey));
            self.slot.clear();
        }
    }
}

// ==========================================
// --- Zero-Crate Cryptography + JSON Engine ---
// ==========================================
#[cfg(windows)]
extern "system" {
    fn BCryptGenRandom(hAlgorithm: *mut std::ffi::c_void, pbBuffer: *mut u8, cbBuffer: u32, dwFlags: u32) -> i32;
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    #[cfg(windows)]
    unsafe {
        BCryptGenRandom(std::ptr::null_mut(), buf.as_mut_ptr(), len as u32, 2);
    }
    #[cfg(not(windows))]
    {
        use std::io::Read;
        if let Ok(mut f) = fs::File::open("/dev/urandom") {
            let _ = f.read_exact(&mut buf);
        }
    }
    buf
}

fn default_state_dir() -> PathBuf {
    let base = std::env::var("LOCALAPPDATA")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| ".".into());
    PathBuf::from(base).join(".legitauth").join("v3")
}

fn state_file_path(dir: &PathBuf, key: &str) -> PathBuf {
    dir.join(format!("{}.dat", sha256_hex(key.as_bytes())))
}

fn load_or_create_seed(dir: &PathBuf, key: &str) -> [u8; 32] {
    let p = state_file_path(dir, key);
    if let Ok(s) = fs::read_to_string(&p) {
        let raw = b64_decode(s.trim());
        if raw.len() == 32 {
            let mut out = [0u8; 32];
            out.copy_from_slice(&raw);
            return out;
        }
    }
    let rnd = random_bytes(32);
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&rnd[..32]);
    let _ = fs::write(&p, b64_encode(&seed));
    seed
}

fn hex_encode(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 0xf) as usize] as char);
    }
    s
}

fn b64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((data.len() + 2) / 3) * 4);
    let mut i = 0;
    while i < data.len() {
        let mut v = (data[i] as u32) << 16;
        if i + 1 < data.len() { v |= (data[i + 1] as u32) << 8; }
        if i + 2 < data.len() { v |= data[i + 2] as u32; }
        out.push(T[((v >> 18) & 0x3f) as usize] as char);
        out.push(T[((v >> 12) & 0x3f) as usize] as char);
        out.push(if i + 1 < data.len() { T[((v >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if i + 2 < data.len() { T[(v & 0x3f) as usize] as char } else { '=' });
        i += 3;
    }
    out
}

fn b64_decode(s: &str) -> Vec<u8> {
    let mut tbl = [-1i32; 256];
    let alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (idx, &ch) in alpha.iter().enumerate() { tbl[ch as usize] = idx as i32; }
    let mut out = Vec::new();
    let mut val = 0i32;
    let mut valb = -8i32;
    for &c in s.as_bytes() {
        if c == b' ' || c == b'\r' || c == b'\n' || c == b'\t' { continue; }
        if c == b'=' { break; }
        let d = tbl[c as usize];
        if d == -1 { return Vec::new(); }
        val = (val << 6) + d;
        valb += 6;
        if valb >= 0 {
            out.push(((val >> valb) & 0xff) as u8);
            valb -= 8;
        }
    }
    out
}

fn sha256_bytes(msg: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
    ];
    let mut h: [u32; 8] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    let mut buf = msg.to_vec();
    buf.push(0x80);
    while buf.len() % 64 != 56 { buf.push(0); }
    buf.extend_from_slice(&((msg.len() as u64) * 8).to_be_bytes());
    for chunk in buf.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes([chunk[i*4], chunk[i*4+1], chunk[i*4+2], chunk[i*4+3]]); }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let [mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        let vals = [a,b,c,d,e,f,g,hh];
        for i in 0..8 { h[i] = h[i].wrapping_add(vals[i]); }
    }
    let mut out = [0u8; 32];
    for i in 0..8 { out[i*4..(i+1)*4].copy_from_slice(&h[i].to_be_bytes()); }
    out
}

fn sha256_hex(msg: &[u8]) -> String { hex_encode(&sha256_bytes(msg)) }

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 { k[..32].copy_from_slice(&sha256_bytes(key)); } else { k[..key.len()].copy_from_slice(key); }
    let mut ik = Vec::with_capacity(64 + data.len());
    let mut ok = Vec::with_capacity(64 + 32);
    for i in 0..64 { ik.push(k[i] ^ 0x36); ok.push(k[i] ^ 0x5c); }
    ik.extend_from_slice(data);
    let inner = sha256_bytes(&ik);
    ok.extend_from_slice(&inner);
    sha256_bytes(&ok)
}

fn pbkdf2_sha256_b64(secret: &str, salt: &[u8]) -> String {
    pbkdf2_sha256_b64_iters(secret, salt, 120000)
}

fn pbkdf2_sha256_b64_iters(secret: &str, salt: &[u8], iterations: u32) -> String {
    let rounds = if iterations > 0 { iterations } else { 120000 };
    let mut blk = salt.to_vec();
    blk.extend_from_slice(&[0, 0, 0, 1]);
    let mut u = hmac_sha256(secret.as_bytes(), &blk);
    let mut acc = u;
    for _ in 1..rounds {
        u = hmac_sha256(secret.as_bytes(), &u);
        for j in 0..32 { acc[j] ^= u[j]; }
    }
    b64_encode(&acc)
}

fn sha512_bytes(msg: &[u8]) -> [u8; 64] {
    const K: [u64; 80] = [
        0x428a2f98d728ae22,0x7137449123ef65cd,0xb5c0fbcfec4d3b2f,0xe9b5dba58189dbbc,
        0x3956c25bf348b538,0x59f111f1b605d019,0x923f82a4af194f9b,0xab1c5ed5da6d8118,
        0xd807aa98a3030242,0x12835b0145706fbe,0x243185be4ee4b28c,0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f,0x80deb1fe3b1696b1,0x9bdc06a725c71235,0xc19bf174cf692694,
        0xe49b69c19ef14ad2,0xefbe4786384f25e3,0x0fc19dc68b8cd5b5,0x240ca1cc77ac9c65,
        0x2de92c6f592b0275,0x4a7484aa6ea6e483,0x5cb0a9dcbd41fbd4,0x76f988da831153b5,
        0x983e5152ee66dfab,0xa831c66d2db43210,0xb00327c898fb213f,0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2,0xd5a79147930aa725,0x06ca6351e003826f,0x142929670a0e6e70,
        0x27b70a8546d22ffc,0x2e1b21385c26c926,0x4d2c6dfc5ac42aed,0x53380d139d95b3df,
        0x650a73548baf63de,0x766a0abb3c77b2a8,0x81c2c92e47edaee6,0x92722c851482353b,
        0xa2bfe8a14cf10364,0xa81a664bbc423001,0xc24b8b70d0f89791,0xc76c51a30654be30,
        0xd192e819d6ef5218,0xd69906245565a910,0xf40e35855771202a,0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8,0x1e376c085141ab53,0x2748774cdf8eeb99,0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63,0x4ed8aa4ae3418acb,0x5b9cca4f7763e373,0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc,0x78a5636f43172f60,0x84c87814a1f0ab72,0x8cc702081a6439ec,
        0x90befffa23631e28,0xa4506cebde82bde9,0xbef9a3f7b2c67915,0xc67178f2e372532b,
        0xca273eceea26619c,0xd186b8c721c0c207,0xeada7dd6cde0eb1e,0xf57d4f7fee6ed178,
        0x06f067aa72176fba,0x0a637dc5a2c898a6,0x113f9804bef90dae,0x1b710b35131c471b,
        0x28db77f523047d84,0x32caab7b40c72493,0x3c9ebe0a15c9bebc,0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6,0x597f299cfc657e2a,0x5fcb6fab3ad6faec,0x6c44198c4a475817,
    ];
    let mut h: [u64; 8] = [
        0x6a09e667f3bcc908,0xbb67ae8584caa73b,0x3c6ef372fe94f82b,0xa54ff53a5f1d36f1,
        0x510e527fade682d1,0x9b05688c2b3e6c1f,0x1f83d9abfb41bd6b,0x5be0cd19137e2179,
    ];
    let mut buf = msg.to_vec();
    buf.push(0x80);
    while buf.len() % 128 != 112 { buf.push(0); }
    buf.extend_from_slice(&(((msg.len() as u128) * 8).to_be_bytes()));
    for chunk in buf.chunks_exact(128) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes([chunk[i*8],chunk[i*8+1],chunk[i*8+2],chunk[i*8+3],chunk[i*8+4],chunk[i*8+5],chunk[i*8+6],chunk[i*8+7]]);
        }
        for i in 16..80 {
            let s0 = w[i-15].rotate_right(1) ^ w[i-15].rotate_right(8) ^ (w[i-15] >> 7);
            let s1 = w[i-2].rotate_right(19) ^ w[i-2].rotate_right(61) ^ (w[i-2] >> 6);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let [mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut hh] = h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        let vals = [a,b,c,d,e,f,g,hh];
        for i in 0..8 { h[i] = h[i].wrapping_add(vals[i]); }
    }
    let mut out = [0u8; 64];
    for i in 0..8 { out[i*8..(i+1)*8].copy_from_slice(&h[i].to_be_bytes()); }
    out
}

// --- Pure Rust TweetNaCl Ed25519 Engine ---
type Gf = [i64; 16];
const GF0: Gf = [0; 16];
const GF1: Gf = [1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0];
const ED_D: Gf = [0x78a3,0x1359,0x4dca,0x75eb,0xd8ab,0x4141,0x0a4d,0x0070,0xe898,0x7779,0x4079,0x8cc7,0xfe73,0x2b6f,0x6cee,0x5203];
const ED_D2: Gf = [0xf159,0x26b2,0x9b94,0xebd6,0xb156,0x8283,0x149a,0x00e0,0xd130,0xeef3,0x80f2,0x198e,0xfce7,0x56df,0xd9dc,0x2406];
const ED_X: Gf = [0xd51a,0x8f25,0x2d60,0xc956,0xa7b2,0x9525,0xc760,0x692c,0xdc5c,0xfdd6,0xe231,0xc0a4,0x53fe,0xcd6e,0x36d3,0x2169];
const ED_Y: Gf = [0x6658,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666];
const ED_I: Gf = [0xa0b0,0x4a0e,0x1b27,0xc4ee,0xe478,0xad2f,0x1806,0x2f43,0xd7a7,0x3dfb,0x0099,0x2b4d,0xdf0b,0x4fc1,0x2480,0x2b83];

fn car25519(o: &mut Gf) {
    for i in 0..16 {
        o[i] += 1i64 << 16;
        let c = o[i] >> 16;
        let nxt = if i < 15 { i + 1 } else { 0 };
        o[nxt] += c - 1 + 37 * (c - 1) * if i == 15 { 1 } else { 0 };
        o[i] -= c << 16;
    }
}
fn sel25519(p: &mut Gf, q: &mut Gf, b: i64) {
    let c = !(b - 1);
    for i in 0..16 { let t = c & (p[i] ^ q[i]); p[i] ^= t; q[i] ^= t; }
}
fn pack25519(n: &Gf) -> [u8; 32] {
    let mut t = *n;
    let mut m = [0i64; 16];
    car25519(&mut t); car25519(&mut t); car25519(&mut t);
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 { m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1); m[i - 1] &= 0xffff; }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        sel25519(&mut t, &mut m, 1 - b);
    }
    let mut o = [0u8; 32];
    for i in 0..16 { o[2 * i] = (t[i] & 0xff) as u8; o[2 * i + 1] = (t[i] >> 8) as u8; }
    o
}
fn unpack25519(n: &[u8; 32]) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 { o[i] = n[2 * i] as i64 + ((n[2 * i + 1] as i64) << 8); }
    o[15] &= 0x7fff;
    o
}
fn gf_add(a: &Gf, b: &Gf) -> Gf { let mut o = [0;16]; for i in 0..16 { o[i] = a[i] + b[i]; } o }
fn gf_sub(a: &Gf, b: &Gf) -> Gf { let mut o = [0;16]; for i in 0..16 { o[i] = a[i] - b[i]; } o }
fn gf_mul(a: &Gf, b: &Gf) -> Gf {
    let mut t = [0i64; 31];
    for i in 0..16 { for j in 0..16 { t[i + j] += a[i] * b[j]; } }
    for i in 0..15 { t[i] += 38 * t[i + 16]; }
    let mut o = [0i64; 16];
    o.copy_from_slice(&t[..16]);
    car25519(&mut o); car25519(&mut o);
    o
}
fn gf_sq(a: &Gf) -> Gf { gf_mul(a, a) }
fn gf_inv(i: &Gf) -> Gf {
    let mut c = *i;
    for a in (0..=253).rev() { c = gf_sq(&c); if a != 2 && a != 4 { c = gf_mul(&c, i); } }
    c
}
fn gf_pow2523(i: &Gf) -> Gf {
    let mut c = *i;
    for a in (0..=250).rev() { c = gf_sq(&c); if a != 1 { c = gf_mul(&c, i); } }
    c
}
fn pt_add(p: &mut [Gf; 4], q: &[Gf; 4]) {
    let a = gf_mul(&gf_sub(&p[1], &p[0]), &gf_sub(&q[1], &q[0]));
    let b = gf_mul(&gf_add(&p[0], &p[1]), &gf_add(&q[0], &q[1]));
    let c = gf_mul(&gf_mul(&p[3], &q[3]), &ED_D2);
    let mut d = gf_mul(&p[2], &q[2]);
    d = gf_add(&d, &d);
    let e = gf_sub(&b, &a);
    let f = gf_sub(&d, &c);
    let g = gf_add(&d, &c);
    let h = gf_add(&b, &a);
    p[0] = gf_mul(&e, &f); p[1] = gf_mul(&h, &g); p[2] = gf_mul(&g, &f); p[3] = gf_mul(&e, &h);
}
fn pt_cswap(p: &mut [Gf; 4], q: &mut [Gf; 4], b: i64) {
    for i in 0..4 { sel25519(&mut p[i], &mut q[i], b); }
}
fn pt_scalarmult(p: &mut [Gf; 4], q: &mut [Gf; 4], s: &[u8; 32]) {
    p[0] = GF0; p[1] = GF1; p[2] = GF1; p[3] = GF0;
    for i in (0..=255).rev() {
        let b = ((s[i / 8] >> (i & 7)) & 1) as i64;
        pt_cswap(p, q, b);
        pt_add(q, p);
        let p_copy = *p;
        pt_add(p, &p_copy);
        pt_cswap(p, q, b);
    }
}
fn pt_scalarbase(s: &[u8; 32]) -> [Gf; 4] {
    let mut p = [GF0; 4];
    let mut q = [ED_X, ED_Y, GF1, gf_mul(&ED_X, &ED_Y)];
    pt_scalarmult(&mut p, &mut q, s);
    p
}
fn pt_pack(p: &[Gf; 4]) -> [u8; 32] {
    let zi = gf_inv(&p[2]);
    let tx = gf_mul(&p[0], &zi);
    let ty = gf_mul(&p[1], &zi);
    let mut r = pack25519(&ty);
    r[31] ^= (pack25519(&tx)[0] & 1) << 7;
    r
}
fn mod_l(r: &mut [u8], x: &mut [i64; 64]) {
    const L: [i64; 32] = [0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10];
    for i in (32..=63).rev() {
        let mut carry = 0i64;
        let mut j = i - 32;
        while j < i - 12 {
            x[j] += carry - 16 * x[i] * L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry * 256;
            j += 1;
        }
        x[j] += carry;
        x[i] = 0;
    }
    let mut carry = 0i64;
    for j in 0..32 {
        x[j] += carry - (x[31] >> 4) * L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for j in 0..32 { x[j] -= carry * L[j]; }
    for i in 0..32 { x[i + 1] += x[i] >> 8; r[i] = (x[i] & 255) as u8; }
}
fn reduce_l(r: &mut [u8; 64]) {
    let mut x = [0i64; 64];
    for i in 0..64 { x[i] = r[i] as i64; r[i] = 0; }
    mod_l(r, &mut x);
}
fn ed_pub_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    let mut d = sha512_bytes(seed);
    d[0] &= 248; d[31] &= 127; d[31] |= 64;
    let mut k = [0u8; 32]; k.copy_from_slice(&d[..32]);
    pt_pack(&pt_scalarbase(&k))
}
fn ed_sign_b64(seed: &[u8; 32], msg: &[u8]) -> String {
    let mut d = sha512_bytes(seed);
    d[0] &= 248; d[31] &= 127; d[31] |= 64;
    let mut k = [0u8; 32]; k.copy_from_slice(&d[..32]);
    let pub32 = pt_pack(&pt_scalarbase(&k));

    let mut b1 = Vec::with_capacity(32 + msg.len());
    b1.extend_from_slice(&d[32..64]); b1.extend_from_slice(msg);
    let mut r = sha512_bytes(&b1);
    reduce_l(&mut r);
    let mut rk = [0u8; 32]; rk.copy_from_slice(&r[..32]);
    let r_enc = pt_pack(&pt_scalarbase(&rk));

    let mut b2 = Vec::with_capacity(64 + msg.len());
    b2.extend_from_slice(&r_enc); b2.extend_from_slice(&pub32); b2.extend_from_slice(msg);
    let mut h = sha512_bytes(&b2);
    reduce_l(&mut h);

    let mut x = [0i64; 64];
    for i in 0..32 { x[i] = r[i] as i64; }
    for i in 0..32 { for j in 0..32 { x[i + j] += (h[i] as i64) * (d[j] as i64); } }
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_enc);
    mod_l(&mut sig[32..], &mut x);
    b64_encode(&sig)
}
fn ed_verify_raw32(pub32: &[u8; 32], msg: &[u8], sig_b64: &str) -> bool {
    let sig = b64_decode(sig_b64);
    if sig.len() != 64 { return false; }
    const L: [u8; 32] = [0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10];
    let mut lt = false;
    for i in (0..32).rev() {
        if sig[32 + i] < L[i] { lt = true; break; }
        if sig[32 + i] > L[i] { return false; }
    }
    if !lt { return false; }

    let mut q = [GF0; 4];
    q[2] = GF1;
    q[1] = unpack25519(pub32);
    let mut num = gf_sq(&q[1]);
    let den = gf_add(&gf_mul(&num, &ED_D), &q[2]);
    num = gf_sub(&num, &q[2]);
    let den2 = gf_sq(&den);
    let den4 = gf_sq(&den2);
    let den6 = gf_mul(&den4, &den2);
    let mut t = gf_pow2523(&gf_mul(&gf_mul(&den6, &num), &den));
    t = gf_mul(&t, &num);
    t = gf_mul(&t, &den);
    t = gf_mul(&t, &den);
    q[0] = gf_mul(&t, &den);
    let chk = gf_mul(&gf_sq(&q[0]), &den);
    if pack25519(&chk) != pack25519(&num) { q[0] = gf_mul(&q[0], &ED_I); }
    let chk2 = gf_mul(&gf_sq(&q[0]), &den);
    if pack25519(&chk2) != pack25519(&num) { return false; }
    if (pack25519(&q[0])[0] & 1) == (pub32[31] >> 7) { q[0] = gf_sub(&GF0, &q[0]); }
    q[3] = gf_mul(&q[0], &q[1]);

    let mut buf = Vec::with_capacity(64 + msg.len());
    buf.extend_from_slice(&sig[..32]); buf.extend_from_slice(pub32); buf.extend_from_slice(msg);
    let mut h = sha512_bytes(&buf);
    reduce_l(&mut h);
    let mut hk = [0u8; 32]; hk.copy_from_slice(&h[..32]);
    let mut sk = [0u8; 32]; sk.copy_from_slice(&sig[32..64]);

    let mut p = [GF0; 4];
    pt_scalarmult(&mut p, &mut q, &hk);
    let sb = pt_scalarbase(&sk);
    pt_add(&mut p, &sb);
    pt_pack(&p) == sig[..32]
}

fn pem_from_raw32(pub32: &[u8; 32]) -> String {
    const SPKI: [u8; 12] = [0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00];
    let mut der = [0u8; 44];
    der[..12].copy_from_slice(&SPKI);
    der[12..].copy_from_slice(pub32);
    format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", b64_encode(&der))
}

fn pem_to_raw32_and_kid(pem: &str) -> Option<([u8; 32], String)> {
    const SPKI: [u8; 12] = [0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00];
    let body = pem.replace("-----BEGIN PUBLIC KEY-----", "").replace("-----END PUBLIC KEY-----", "");
    let der = b64_decode(&body);
    if der.len() != 44 || der[..12] != SPKI { return None; }
    let mut pub32 = [0u8; 32];
    pub32.copy_from_slice(&der[12..44]);
    Some((pub32, sha256_hex(&der)))
}

fn parse_iso_utc_ms(iso: &str) -> u64 {
    if iso.len() < 19 { return 0; }
    let y: i64 = iso[0..4].parse().unwrap_or(1970);
    let m: i64 = iso[5..7].parse().unwrap_or(1);
    let d: i64 = iso[8..10].parse().unwrap_or(1);
    let hh: i64 = iso[11..13].parse().unwrap_or(0);
    let mm: i64 = iso[14..16].parse().unwrap_or(0);
    let ss: i64 = iso[17..19].parse().unwrap_or(0);
    let ms: i64 = iso.find('.').and_then(|dot| iso.get(dot+1..dot+4)).and_then(|s| s.parse().ok()).unwrap_or(0);
    let yy = y - if m <= 2 { 1 } else { 0 };
    let era = if yy >= 0 { yy } else { yy - 399 } / 400;
    let yoe = yy - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    ((days * 86400 + hh * 3600 + mm * 60 + ss) as u64) * 1000 + (ms as u64)
}

#[derive(Debug, Clone)]
enum JsonNode {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<JsonNode>),
    Obj(Vec<(String, JsonNode)>),
}

impl JsonNode {
    fn obj(pairs: &[(&str, JsonNode)]) -> Self {
        JsonNode::Obj(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect())
    }
    fn get(&self, key: &str) -> Option<&JsonNode> {
        match self {
            JsonNode::Obj(map) => map.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn str(&self, key: &str) -> String {
        match self.get(key) {
            Some(JsonNode::Str(s)) => s.clone(),
            _ => String::new(),
        }
    }
    fn bool_val(&self, key: &str) -> bool {
        matches!(self.get(key), Some(JsonNode::Bool(true)))
    }
    fn i64(&self, key: &str) -> i64 {
        match self.get(key) {
            Some(JsonNode::Num(n)) => n.parse::<i64>().unwrap_or(0),
            _ => 0,
        }
    }
    fn without(&self, skip: &str) -> JsonNode {
        match self {
            JsonNode::Obj(map) => JsonNode::Obj(map.iter().filter(|(k, _)| k != skip).cloned().collect()),
            other => other.clone(),
        }
    }
    fn equals(a: &JsonNode, b: &JsonNode) -> bool {
        match (a, b) {
            (JsonNode::Null, JsonNode::Null) => true,
            (JsonNode::Bool(x), JsonNode::Bool(y)) => x == y,
            (JsonNode::Str(x), JsonNode::Str(y)) => x == y,
            (JsonNode::Num(x), JsonNode::Num(y)) => x == y || x.parse::<f64>().ok() == y.parse::<f64>().ok(),
            (JsonNode::Arr(x), JsonNode::Arr(y)) => x.len() == y.len() && x.iter().zip(y.iter()).all(|(u, v)| JsonNode::equals(u, v)),
            (JsonNode::Obj(x), JsonNode::Obj(y)) => x.len() == y.len() && x.iter().all(|(k, v)| b.get(k).map(|ov| JsonNode::equals(v, ov)).unwrap_or(false)),
            _ => false,
        }
    }
    fn esc(s: &str) -> String {
        let mut o = String::with_capacity(s.len());
        for ch in s.chars() {
            match ch {
                '"' => o.push_str("\\\""),
                '\\' => o.push_str("\\\\"),
                '\x08' => o.push_str("\\b"),
                '\x0c' => o.push_str("\\f"),
                '\n' => o.push_str("\\n"),
                '\r' => o.push_str("\\r"),
                '\t' => o.push_str("\\t"),
                c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
                c => o.push(c),
            }
        }
        o
    }
    fn dump(&self) -> String {
        match self {
            JsonNode::Null => "null".into(),
            JsonNode::Bool(b) => if *b { "true".into() } else { "false".into() },
            JsonNode::Num(n) => n.clone(),
            JsonNode::Str(s) => format!("\"{}\"", Self::esc(s)),
            JsonNode::Arr(a) => format!("[{}]", a.iter().map(|v| v.dump()).collect::<Vec<_>>().join(",")),
            JsonNode::Obj(o) => {
                let parts: Vec<String> = o.iter().map(|(k, v)| format!("\"{}\":{}", Self::esc(k), v.dump())).collect();
                format!("{{{}}}", parts.join(","))
            }
        }
    }
}

fn parse_json(src: &str) -> Result<JsonNode, ()> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    fn ws(b: &[u8], i: &mut usize) { while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\r' | b'\n') { *i += 1; } }
    fn read_str(b: &[u8], i: &mut usize) -> Result<String, ()> {
        if *i >= b.len() || b[*i] != b'"' { return Err(()); }
        *i += 1;
        let mut out = String::new();
        while *i < b.len() {
            let c = b[*i];
            if c == b'"' { *i += 1; return Ok(out); }
            if c == b'\\' {
                *i += 1;
                if *i >= b.len() { return Err(()); }
                let e = b[*i]; *i += 1;
                match e {
                    b'"' => out.push('"'), b'\\' => out.push('\\'), b'/' => out.push('/'),
                    b'b' => out.push('\x08'), b'f' => out.push('\x0c'), b'n' => out.push('\n'),
                    b'r' => out.push('\r'), b't' => out.push('\t'),
                    b'u' if *i + 4 <= b.len() => {
                        let hex = std::str::from_utf8(&b[*i..*i+4]).map_err(|_| ())?;
                        let cp = u32::from_str_radix(hex, 16).map_err(|_| ())?;
                        if let Some(ch) = char::from_u32(cp) { out.push(ch); }
                        *i += 4;
                    }
                    other => out.push(other as char),
                }
            } else {
                let s = std::str::from_utf8(&b[*i..]).map_err(|_| ())?;
                let ch = s.chars().next().ok_or(())?;
                out.push(ch);
                *i += ch.len_utf8();
            }
        }
        Err(())
    }
    fn parse_val(b: &[u8], i: &mut usize) -> Result<JsonNode, ()> {
        ws(b, i);
        if *i >= b.len() { return Err(()); }
        match b[*i] {
            b'{' => {
                *i += 1; ws(b, i);
                let mut map = Vec::new();
                if *i < b.len() && b[*i] == b'}' { *i += 1; return Ok(JsonNode::Obj(map)); }
                loop {
                    ws(b, i);
                    let k = read_str(b, i)?;
                    ws(b, i);
                    if *i >= b.len() || b[*i] != b':' { return Err(()); }
                    *i += 1;
                    map.push((k, parse_val(b, i)?));
                    ws(b, i);
                    if *i < b.len() && b[*i] == b',' { *i += 1; continue; }
                    if *i < b.len() && b[*i] == b'}' { *i += 1; return Ok(JsonNode::Obj(map)); }
                    return Err(());
                }
            }
            b'[' => {
                *i += 1; ws(b, i);
                let mut arr = Vec::new();
                if *i < b.len() && b[*i] == b']' { *i += 1; return Ok(JsonNode::Arr(arr)); }
                loop {
                    arr.push(parse_val(b, i)?);
                    ws(b, i);
                    if *i < b.len() && b[*i] == b',' { *i += 1; continue; }
                    if *i < b.len() && b[*i] == b']' { *i += 1; return Ok(JsonNode::Arr(arr)); }
                    return Err(());
                }
            }
            b'"' => Ok(JsonNode::Str(read_str(b, i)?)),
            b't' if b[*i..].starts_with(b"true") => { *i += 4; Ok(JsonNode::Bool(true)) }
            b'f' if b[*i..].starts_with(b"false") => { *i += 5; Ok(JsonNode::Bool(false)) }
            b'n' if b[*i..].starts_with(b"null") => { *i += 4; Ok(JsonNode::Null) }
            _ => {
                let st = *i;
                while *i < b.len() && b"-0123456789.eE+".contains(&b[*i]) { *i += 1; }
                if *i == st { return Err(()); }
                let n = std::str::from_utf8(&b[st..*i]).map_err(|_| ())?;
                Ok(JsonNode::Num(n.to_string()))
            }
        }
    }
    parse_val(bytes, &mut i)
}
