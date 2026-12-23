use crate::state::{AppState, DiscoveredPeer, DISCOVERY_PORT, SMB_SHARE_NAME, SMB_USER_NAME, WEB_PORT};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::time::{interval, Duration};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BeaconPacket {
    app: String,
    computer_name: String,
    ip: String,
    smb_share: String,
    smb_user: String,
    smb_enabled: bool,
    web_enabled: bool,
    web_port: u16,
}

pub fn spawn_discovery_tasks(state: Arc<AppState>) {
    let state_tx = state.clone();
    tokio::spawn(async move {
        let mut tick = interval(Duration::from_secs(2));
        let sock = match UdpSocket::bind("0.0.0.0:0").await {
            Ok(s) => {
                let _ = s.set_broadcast(true);
                Some(s)
            }
            Err(_) => None,
        };

        loop {
            tick.tick().await;
            let host_opt = state_tx.host.read().await.clone();
            if let (Some(s), Some(h)) = (&sock, host_opt) {
                if h.active && !h.ip.is_empty() {
                    let pkt = BeaconPacket {
                        app: "bzshare-v1".to_string(),
                        computer_name: h.computer_name.clone(),
                        ip: h.ip.clone(),
                        smb_share: SMB_SHARE_NAME.to_string(),
                        smb_user: SMB_USER_NAME.to_string(),
                        smb_enabled: h.smb_enabled,
                        web_enabled: h.web_enabled,
                        web_port: WEB_PORT,
                    };
                    if let Ok(bytes) = serde_json::to_vec(&pkt) {
                        let _ = s.send_to(&bytes, format!("255.255.255.255:{DISCOVERY_PORT}")).await;
                        let parts: Vec<&str> = h.ip.split('.').collect();
                        if parts.len() == 4 {
                            let bcast = format!("{}.{}.{}.255:{DISCOVERY_PORT}", parts[0], parts[1], parts[2]);
                            let _ = s.send_to(&bytes, bcast).await;
                        }
                    }
                }
            }
        }
    });

    let state_rx = state.clone();
    tokio::spawn(async move {
        let sock = match UdpSocket::bind(format!("0.0.0.0:{DISCOVERY_PORT}")).await {
            Ok(s) => s,
            Err(e) => {
                state_rx
                    .log("WARN", format!("UDP peer discovery unavailable on port {DISCOVERY_PORT}: {e}"))
                    .await;
                return;
            }
        };

        let my_name = std::env::var("COMPUTERNAME").unwrap_or_default().to_lowercase();
        let mut buf = [0u8; 2048];

        loop {
            if let Ok(Ok((len, _addr))) =
                tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await
            {
                if let Ok(pkt) = serde_json::from_slice::<BeaconPacket>(&buf[..len]) {
                    if pkt.app == "bzshare-v1" && pkt.computer_name.to_lowercase() != my_name {
                        let now = chrono::Utc::now().timestamp();
                        let mut peers = state_rx.peers.write().await;
                        peers.insert(
                            pkt.ip.clone(),
                            DiscoveredPeer {
                                computer_name: pkt.computer_name,
                                ip: pkt.ip,
                                smb_share: pkt.smb_share,
                                smb_user: pkt.smb_user,
                                smb_enabled: pkt.smb_enabled,
                                web_enabled: pkt.web_enabled,
                                web_port: pkt.web_port,
                                last_seen_ts: now,
                            },
                        );
                    }
                }
            }

            let now = chrono::Utc::now().timestamp();
            let mut peers = state_rx.peers.write().await;
            peers.retain(|_, p| now - p.last_seen_ts <= 10);
        }
    });
}
