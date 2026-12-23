use crate::sys_win::{MappedDriveInfo, NetInfo};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{oneshot, Mutex, RwLock};

pub const WEB_PORT: u16 = 8787;
pub const DISCOVERY_PORT: u16 = 45879;
pub const SMB_SHARE_NAME: &str = "BZShare";
pub const SMB_USER_NAME: &str = "BZShareUser";

#[derive(Debug, Clone)]
pub enum AppSignal {
    TrayIdle,
    TrayActive(String),
    ExitApp,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AppConfig {
    pub share_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostSession {
    pub active: bool,
    pub persistent: bool,
    pub share_dir: String,
    pub pin: String,
    pub smb_password: String,
    pub smb_enabled: bool,
    pub web_enabled: bool,
    pub web_session_token: String,
    pub ip: String,
    pub computer_name: String,
    pub smb_path: String,
    pub smb_host_path: String,
    pub web_url: String,
    pub qr_url: String,
    pub qr_svg: String,
    pub started_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub duration_mins: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistentHostConfig {
    pub active: bool,
    pub pin: String,
    pub smb_password: String,
    pub share_dir: String,
    pub smb_enabled: bool,
    pub web_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebClientInfo {
    pub ip: String,
    pub device: String,
    pub first_seen: String,
    pub last_seen: String,
    pub downloads: u64,
    pub uploads: u64,
    pub blocked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredPeer {
    pub computer_name: String,
    pub ip: String,
    pub smb_share: String,
    pub smb_user: String,
    pub smb_enabled: bool,
    pub web_enabled: bool,
    pub web_port: u16,
    pub last_seen_ts: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub time: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingStart {
    pub duration_mins: u64,
    pub enable_smb: bool,
    pub enable_web: bool,
    #[serde(default)]
    pub persistent: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedCrashState {
    pub active: bool,
    pub share_dir: String,
    pub started_at: String,
}

pub struct AppState {
    pub api_token: String,
    pub share_dir: RwLock<PathBuf>,
    pub data_dir: PathBuf,
    pub is_elevated: bool,
    pub autostart_enabled: RwLock<bool>,
    pub host: RwLock<Option<HostSession>>,
    pub cached_net: RwLock<NetInfo>,
    pub cached_drives: RwLock<Vec<MappedDriveInfo>>,
    pub web_shutdown: Mutex<Option<oneshot::Sender<()>>>,
    pub web_clients: RwLock<HashMap<String, WebClientInfo>>,
    pub blocked_ips: RwLock<HashSet<String>>,
    pub peers: RwLock<HashMap<String, DiscoveredPeer>>,
    pub logs: RwLock<Vec<LogEntry>>,
    pub unclean_shutdown: RwLock<bool>,
    pub signal_cb: Mutex<Option<Box<dyn Fn(AppSignal) + Send + Sync>>>,
}

impl AppState {
    pub fn new(
        api_token: String,
        share_dir: PathBuf,
        data_dir: PathBuf,
        is_elevated: bool,
        unclean_shutdown: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            api_token,
            share_dir: RwLock::new(share_dir),
            data_dir,
            is_elevated,
            autostart_enabled: RwLock::new(false),
            host: RwLock::new(None),
            cached_net: RwLock::new(NetInfo::default()),
            cached_drives: RwLock::new(Vec::new()),
            web_shutdown: Mutex::new(None),
            web_clients: RwLock::new(HashMap::new()),
            blocked_ips: RwLock::new(HashSet::new()),
            peers: RwLock::new(HashMap::new()),
            logs: RwLock::new(Vec::new()),
            unclean_shutdown: RwLock::new(unclean_shutdown),
            signal_cb: Mutex::new(None),
        })
    }

    pub async fn emit_signal(&self, sig: AppSignal) {
        if let Some(cb) = self.signal_cb.lock().await.as_ref() {
            cb(sig);
        }
    }

    pub async fn log(&self, level: &str, message: impl Into<String>) {
        let mut logs = self.logs.write().await;
        logs.push(LogEntry {
            time: chrono::Local::now().format("%H:%M:%S").to_string(),
            level: level.to_string(),
            message: message.into(),
        });
        if logs.len() > 80 {
            let excess = logs.len() - 80;
            logs.drain(0..excess);
        }
    }

    pub fn config_path(&self) -> PathBuf {
        self.data_dir.join("config.json")
    }

    pub fn save_custom_share_dir(&self, path: &PathBuf) {
        let cfg = AppConfig {
            share_dir: Some(path.to_string_lossy().to_string()),
        };
        if let Ok(json) = serde_json::to_string_pretty(&cfg) {
            let _ = std::fs::write(self.config_path(), json);
        }
    }

    pub fn crash_state_path(&self) -> PathBuf {
        self.data_dir.join("active_session.json")
    }

    pub fn studio_state_path(&self) -> PathBuf {
        self.data_dir.join("studio_state.json")
    }

    pub fn pending_start_path(&self) -> PathBuf {
        self.data_dir.join("pending_start.json")
    }

    pub fn save_crash_state(&self, active: bool, share_dir: &str) {
        let p = self.crash_state_path();
        if active {
            let st = PersistedCrashState {
                active: true,
                share_dir: share_dir.to_string(),
                started_at: chrono::Local::now().to_rfc3339(),
            };
            if let Ok(json) = serde_json::to_string_pretty(&st) {
                let _ = std::fs::write(p, json);
            }
        } else {
            let _ = std::fs::remove_file(p);
        }
    }

    pub fn save_studio_state(&self, cfg: Option<&PersistentHostConfig>) {
        let p = self.studio_state_path();
        match cfg {
            Some(c) => {
                if let Ok(json) = serde_json::to_string_pretty(c) {
                    let _ = std::fs::write(p, json);
                }
            }
            None => {
                let _ = std::fs::remove_file(p);
            }
        }
    }

    pub fn load_studio_state(&self) -> Option<PersistentHostConfig> {
        let raw = std::fs::read_to_string(self.studio_state_path()).ok()?;
        serde_json::from_str::<PersistentHostConfig>(&raw).ok()
    }

    pub fn trusted_networks_path(&self) -> PathBuf {
        self.data_dir.join("trusted_networks.json")
    }

    pub fn load_trusted_networks(&self) -> Vec<String> {
        let Ok(raw) = std::fs::read_to_string(self.trusted_networks_path()) else {
            return Vec::new();
        };
        serde_json::from_str::<Vec<String>>(&raw).unwrap_or_default()
    }

    pub fn trust_network(&self, name: &str) {
        let clean = name.trim();
        if clean.is_empty() {
            return;
        }
        let mut list = self.load_trusted_networks();
        if !list.iter().any(|x| x.eq_ignore_ascii_case(clean)) {
            list.push(clean.to_string());
            if let Ok(json) = serde_json::to_string_pretty(&list) {
                let _ = std::fs::write(self.trusted_networks_path(), json);
            }
        }
    }

    pub fn is_network_trusted(&self, name: &str) -> bool {
        let clean = name.trim();
        if clean.is_empty() {
            return false;
        }
        self.load_trusted_networks()
            .iter()
            .any(|x| x.eq_ignore_ascii_case(clean))
    }
}

