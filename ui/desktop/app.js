const TOKEN = document.querySelector('meta[name="bz-token"]').content;
let lastState = null;
let userInteracted = false;
let autoSwitchedOnce = false;
let lastClientSession = null;
let hostMode = "always";

const MODE_DESC = {
  always: "Stays connected even after closing BZShare or restarting PC. Ideal for studio teams.",
  open: "Active only while BZShare is running. Automatically locks when you quit.",
  timed: "Automatically locks and disconnects everyone when the countdown ends."
};

const $ = (id) => document.getElementById(id);

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

async function api(path, method = "GET", body = null) {
  const opts = { method, headers: { "x-bz-token": TOKEN } };
  if (body !== null) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const r = await fetch(path, opts);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || `Request failed (${r.status})`);
  return data;
}

function toast(msg, kind = "info") {
  const el = $("toast");
  let clean = String(msg ?? "").replace(/\s+/g, " ").trim();
  if (clean.length > 155) clean = clean.slice(0, 152) + "...";
  el.className = "toast show" + (kind === "error" ? " toast-error" : kind === "ok" ? " toast-ok" : "");
  el.innerHTML = `<span class="toast-dot"></span><span class="toast-msg">${esc(clean)}</span>`;
  el.title = "Click to dismiss";
  el.onclick = () => el.classList.remove("show");
  clearTimeout(window._bzToast);
  window._bzToast = setTimeout(() => el.classList.remove("show"), kind === "error" ? 4800 : 2800);
}

function copyText(text) {
  if (!text || text === "Disabled") return;
  navigator.clipboard.writeText(text).then(() => toast(`Copied: ${text}`));
}

function fmtSecs(sec) {
  if (sec === null || sec === undefined) return "Until closed";
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

function switchTab(tab) {
  const map = { host: ["paneHost", "tHost"], client: ["paneClient", "tClient"], audit: ["paneAudit", "tAudit"] };
  for (const [k, [pane, btn]] of Object.entries(map)) {
    $(pane).classList.toggle("hidden", k !== tab);
    $(btn).classList.toggle("active", k === tab);
  }
  if (tab === "audit") { loadAudit(); loadWifiSpeed(); }
}

function renderConnected(s) {
  const el = $("connectedList");
  const total = s.smb_sessions.length + s.web_clients.length;
  $("connCountBadge").textContent = `${total} active`;
  if (total === 0) {
    el.innerHTML = `<div class="empty-inline">No devices connected yet.</div>`;
    return;
  }

  let html = "";
  for (const sm of s.smb_sessions) {
    html += `<div class="list-item">
      <div>
        <div class="item-title mono">${esc(sm.client_ip)}</div>
        <div class="item-sub">Windows SMB &middot; Open files: ${sm.num_opens}</div>
      </div>
      <button class="btn btn-danger btn-xs" data-kick-smb="${esc(sm.client_ip)}">Disconnect</button>
    </div>`;
  }
  for (const wc of s.web_clients) {
    html += `<div class="list-item">
      <div>
        <div class="item-title">${esc(wc.device)} <span class="mono item-sub">(${esc(wc.ip)})</span></div>
        <div class="item-sub">Downloads: ${wc.downloads} &middot; Uploads: ${wc.uploads} &middot; ${esc(wc.last_seen)}</div>
      </div>
      ${wc.blocked
        ? `<span class="badge badge-red">Blocked</span>`
        : `<button class="btn btn-danger btn-xs" data-kick-web="${esc(wc.ip)}">Block</button>`}
    </div>`;
  }
  el.innerHTML = html;
}

function renderPeers(peers) {
  const el = $("peersList");
  if (!peers.length) {
    el.innerHTML = `<div class="empty-inline">Listening on local Wi-Fi... Start sharing on the host laptop to appear here.</div>`;
    return;
  }
  el.innerHTML = peers.map((p) => `
    <div class="list-item">
      <div>
        <div class="item-title">${esc(p.computer_name)}</div>
        <div class="item-sub mono">${esc(p.ip)}</div>
      </div>
      <div style="display:flex;gap:6px">
        <button class="btn btn-primary btn-xs" data-pick-peer="${esc(p.ip)}">Select</button>
        ${p.web_enabled ? `<button class="btn btn-secondary btn-xs" data-open-web="http://${esc(p.ip)}:${p.web_port}">Browser</button>` : ""}
      </div>
    </div>
  `).join("");
}

function renderMapped(drives) {
  const el = $("mappedList");
  if (!drives.length) {
    el.innerHTML = `<div class="empty-inline">No network drives mapped.</div>`;
    return;
  }
  el.innerHTML = drives.map((m) => `
    <div class="list-item">
      <div class="mono" style="font-size:12.5px"><strong>${esc(m.drive)}</strong> &rarr; ${esc(m.remote)}</div>
      <button class="btn btn-danger btn-xs" data-unmap="${esc(m.drive)}" data-remote="${esc(m.remote)}">Eject</button>
    </div>
  `).join("");
}

function renderLogs(logs) {
  const el = $("logBox");
  if (!logs.length) {
    el.innerHTML = `<div class="log-time">No activity recorded yet.</div>`;
    return;
  }
  el.innerHTML = logs.slice().reverse().map((l) => {
    const cls = l.level === "ERROR" ? "log-err" : l.level === "WARN" ? "log-warn" : "";
    return `<div><span class="log-time">[${esc(l.time)}]</span> <span class="${cls}">[${esc(l.level)}]</span> ${esc(l.message)}</div>`;
  }).join("");
}

async function pollState() {
  try {
    const s = await api("/api/state");
    lastState = s;

    $("shareDirText").textContent = s.share_dir;
    if ($("chkAutoStart")) $("chkAutoStart").checked = !!s.autostart_enabled;

    const wifiLabel = s.net.network_name || s.net.interface_alias || "Network";
    const parts = [
      s.net.computer_name || "PC",
      `IP ${s.net.ip || "Offline"}`,
      `${wifiLabel} (${s.net.network_category})`
    ];
    if (s.is_elevated) parts.push("Admin");
    $("netSummary").textContent = parts.join("  \u00B7  ");

    $("publicNetBanner").classList.toggle("hidden", s.net.network_category !== "Public");
    $("crashBanner").classList.toggle("hidden", !s.unclean_shutdown);

    const active = !!(s.host && s.host.active);
    if ($("btnChangeFolder")) {
      $("btnChangeFolder").disabled = active;
      $("btnChangeFolder").title = active
        ? "Stop sharing before changing the folder"
        : "Choose a different folder (e.g. on D:\\)";
    }

    $("statusPill").classList.toggle("active", active);
    $("statusText").textContent = active
      ? (s.host.persistent ? "Always-On \u00B7 Studio" : `Active \u00B7 ${fmtSecs(s.remaining_secs)}`)
      : "Locked";

    $("hostSetupCard").classList.toggle("hidden", active);
    $("hostActiveCard").classList.toggle("hidden", !active);

    if (active) {
      $("pinVal").textContent = s.host.pin;
      $("smbPathVal").textContent = s.host.smb_enabled ? s.host.smb_path : "Disabled";
      $("webUrlVal").textContent = s.host.web_enabled ? s.host.web_url : "Disabled";
      $("timerBadge").textContent = s.host.persistent ? "Always-On (Survives Restart)" : fmtSecs(s.remaining_secs);
      $("persistentActiveNote").classList.toggle("hidden", !s.host.persistent);

      const note = $("smbPassNote");
      if (s.host.smb_password && s.host.smb_password !== s.host.pin) {
        note.textContent = `Windows policy SMB password: ${s.host.smb_password}`;
        note.classList.remove("hidden");
      } else {
        note.classList.add("hidden");
      }

      if (s.host.web_enabled && s.host.qr_svg) {
        $("qrPlaceholder").classList.add("hidden");
        $("qrBox").classList.remove("hidden");
        if ($("qrSvg").dataset.url !== s.host.qr_url) {
          $("qrSvg").innerHTML = s.host.qr_svg;
          $("qrSvg").dataset.url = s.host.qr_url;
        }
      } else {
        $("qrPlaceholder").classList.remove("hidden");
        $("qrBox").classList.add("hidden");
      }
    } else {
      $("qrPlaceholder").classList.remove("hidden");
      $("qrBox").classList.add("hidden");
    }

    const peerBadge = $("peerTabBadge");
    const peerBanner = $("peerDetectedBanner");
    if (s.peers.length > 0) {
      peerBadge.textContent = `${s.peers.length} live`;
      peerBadge.classList.remove("hidden");
    } else {
      peerBadge.classList.add("hidden");
    }

    const firstPeer = s.peers[0];
    const movedHostPeer = lastClientSession && lastClientSession.computer_name
      ? s.peers.find((p) => p.computer_name === lastClientSession.computer_name && p.ip !== lastClientSession.ip)
      : null;
    const alreadyMappedToPeer = firstPeer && s.mapped_drives.some((m) => m.remote.includes(firstPeer.ip));

    if (!active && movedHostPeer) {
      $("peerDetectedText").innerHTML = `<strong>${esc(movedHostPeer.computer_name)}</strong> switched Wi-Fi to <code>${esc(movedHostPeer.ip)}</code>.`;
      $("btnQuickJoin").textContent = `Reconnect ${lastClientSession.drive}: Now`;
      $("btnQuickJoin").dataset.reconnectIp = movedHostPeer.ip;
      peerBanner.classList.remove("hidden");
    } else if (!active && firstPeer && !alreadyMappedToPeer) {
      $("peerDetectedText").innerHTML = `<strong>${esc(firstPeer.computer_name)}</strong> (${esc(firstPeer.ip)}) is sharing on this Wi-Fi.`;
      $("btnQuickJoin").textContent = "Join as Drive S:";
      delete $("btnQuickJoin").dataset.reconnectIp;
      peerBanner.classList.remove("hidden");

      if (!userInteracted && !autoSwitchedOnce) {
        autoSwitchedOnce = true;
        $("cIp").value = firstPeer.ip;
        switchTab("client");
        $("cPin").focus();
        toast(`Active host found: ${firstPeer.computer_name}. Enter the 4-digit PIN to join.`);
      }
    } else {
      peerBanner.classList.add("hidden");
    }

    renderConnected(s);
    renderPeers(s.peers);
    renderMapped(s.mapped_drives);
    renderLogs(s.logs);
  } catch (_) {}
}

async function startHost() {
  const btn = $("btnStartHost");
  btn.disabled = true;
  btn.textContent = "Starting secure session...";
  try {
    const isPersistent = hostMode === "always";
    const durMins = hostMode === "timed" ? parseInt($("durSelect").value, 10) : 0;
    const res = await api("/api/host/start", "POST", {
      duration_mins: durMins,
      enable_smb: isPersistent ? true : $("chkSmb").checked,
      enable_web: $("chkWeb").checked,
      persistent: isPersistent
    });
    if (res.elevating) {
      toast("Requesting Administrator permission...");
      return;
    }
    toast("Sharing is now active.", "ok");
    await pollState();
  } catch (e) {
    toast(e.message, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Start Sharing";
  }
}

async function stopHost() {
  try {
    await api("/api/host/stop", "POST");
    toast("Share stopped and locked.", "ok");
    await pollState();
  } catch (e) {
    toast(e.message, "error");
  }
}

async function changeFolder() {
  const btn = $("btnChangeFolder");
  btn.disabled = true;
  try {
    const res = await api("/api/host/change-folder", "POST");
    if (!res.cancelled && res.share_dir) {
      toast(`Shared folder changed to: ${res.share_dir}`);
      await pollState();
    }
  } catch (e) {
    toast(e.message, "error");
  } finally {
    btn.disabled = !!(lastState?.host?.active);
  }
}

async function connectClient() {
  const btn = $("btnConnect");
  btn.disabled = true;
  btn.textContent = "Connecting...";
  try {
    const targetIp = $("cIp").value.trim();
    const peerMatch = lastState?.peers?.find((p) => p.ip === targetIp);
    const res = await api("/api/client/connect", "POST", {
      ip: targetIp,
      host_name: peerMatch ? peerMatch.computer_name : null,
      share_name: peerMatch ? peerMatch.smb_share : null,
      username: peerMatch ? peerMatch.smb_user : null,
      pin: $("cPin").value.trim(),
      drive_letter: $("cDrive").value,
      persistent: $("chkPersistentClient").checked
    });
    lastClientSession = {
      ip: targetIp,
      computer_name: peerMatch ? peerMatch.computer_name : "",
      pin: $("cPin").value.trim(),
      drive: $("cDrive").value
    };
    toast(res.message || "Connected.", "ok");
    await pollState();
  } catch (e) {
    toast(e.message, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Connect & Open in Explorer";
  }
}

async function loadAudit() {
  try {
    const a = await api("/api/audit");
    $("auditBadges").innerHTML = `
      <span class="badge ${a.registry_safe ? "badge-green" : "badge-red"}">Registry: ${a.registry_safe ? "Hardened" : "Review Needed"}</span>
      <span class="badge ${a.bzshare_user_enabled ? "badge-green" : ""}">Isolated Account: ${a.bzshare_user_enabled ? "Active" : "Locked"}</span>
      <span class="badge">BZShare Firewall Rules: ${a.firewall_rules_count}</span>
    `;
    const gEl = $("ghostList");
    if (!a.ghost_shares.length) {
      gEl.innerHTML = `<div class="empty-inline" style="color:var(--green)">No forgotten SMB shares found on this PC.</div>`;
    } else {
      gEl.innerHTML = a.ghost_shares.map((g) => `
        <div class="list-item">
          <div>
            <div class="item-title">${esc(g.name)}</div>
            <div class="item-sub mono">${esc(g.path)}</div>
          </div>
          <button class="btn btn-danger btn-xs" data-remove-ghost="${esc(g.name)}">Remove</button>
        </div>
      `).join("");
    }
  } catch (e) {
    toast(e.message, "error");
  }
}

document.querySelectorAll(".seg-btn").forEach((b) => {
  b.addEventListener("click", () => {
    userInteracted = true;
    switchTab(b.dataset.tab);
  });
});
$("btnQuickJoin").addEventListener("click", async () => {
  userInteracted = true;
  const reconnectIp = $("btnQuickJoin").dataset.reconnectIp;
  if (reconnectIp && lastClientSession) {
    $("cIp").value = reconnectIp;
    $("cPin").value = lastClientSession.pin || "";
    $("cDrive").value = lastClientSession.drive || "S";
    switchTab("client");
    if (lastClientSession.pin) {
      await connectClient();
      return;
    }
  } else {
    const p = lastState?.peers?.[0];
    if (p) $("cIp").value = p.ip;
    switchTab("client");
  }
  $("cPin").focus();
});
$("btnStartHost").addEventListener("click", startHost);
$("btnStopHost").addEventListener("click", stopHost);
$("btnCrashClean").addEventListener("click", stopHost);
$("btnOpenFolder").addEventListener("click", () => api("/api/host/open-folder", "POST"));
if ($("btnChangeFolder")) $("btnChangeFolder").addEventListener("click", changeFolder);
if ($("chkAutoStart")) {
  $("chkAutoStart").addEventListener("change", async (e) => {
    const enabled = e.target.checked;
    try {
      await api("/api/app/autostart", "POST", { enabled });
      toast(enabled ? "BZShare will start silently in System Tray with Windows." : "Windows startup disabled.");
    } catch (err) {
      e.target.checked = !enabled;
      toast(err.message, "error");
    }
  });
}
$("btnCopySmb").addEventListener("click", () => copyText($("smbPathVal").textContent));
$("btnCopyWeb").addEventListener("click", () => copyText($("webUrlVal").textContent));
$("btnConnect").addEventListener("click", connectClient);
$("btnRescan").addEventListener("click", loadAudit);
$("btnQuit").addEventListener("click", () => api("/api/app/exit", "POST"));
document.querySelectorAll(".mode-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    hostMode = btn.dataset.mode;
    document.querySelectorAll(".mode-btn").forEach((b) => b.classList.toggle("active", b === btn));
    $("modeDesc").textContent = MODE_DESC[hostMode] || "";
    $("timerRow").classList.toggle("hidden", hostMode !== "timed");
    if (hostMode === "always") $("chkSmb").checked = true;
  });
});
$("btnMakePrivate").addEventListener("click", async () => {
  try {
    await api("/api/host/set-private", "POST", { alias: lastState?.net?.interface_alias || "" });
    toast("Network profile switched to Private.");
    pollState();
  } catch (e) {
    toast(e.message, "error");
  }
});

document.addEventListener("click", async (ev) => {
  const t = ev.target.closest("button");
  if (!t) return;
  try {
    if (t.dataset.kickSmb) {
      await api("/api/host/kick-smb", "POST", { ip: t.dataset.kickSmb });
      toast("SMB client disconnected.");
      pollState();
    } else if (t.dataset.kickWeb) {
      await api("/api/host/kick-web", "POST", { ip: t.dataset.kickWeb });
      toast("Web client blocked.");
      pollState();
    } else if (t.dataset.pickPeer) {
      $("cIp").value = t.dataset.pickPeer;
      $("cPin").focus();
      toast("Host selected. Enter the 4-digit PIN.");
    } else if (t.dataset.openWeb) {
      await api("/api/client/open-url", "POST", { url: t.dataset.openWeb });
    } else if (t.dataset.unmap) {
      const res = await api("/api/client/disconnect", "POST", {
        drive_letter: t.dataset.unmap,
        remote: t.dataset.remote || null
      });
      toast(res.message || "Drive ejected.");
      pollState();
    } else if (t.dataset.removeGhost) {
      await api("/api/audit/remove-share", "POST", { name: t.dataset.removeGhost });
      toast("Share removed.");
      loadAudit();
    }
  } catch (e) {
    toast(e.message, "error");
  }
});

pollState();
setInterval(pollState, 2500);



function renderWifiInfo(w) {
  const badges = $("wifiBadges");
  const hint = $("wifiHint");
  const btn = $("btnOptimizeWifi");
  if (!badges || !w) return;

  if (!w.connected) {
    badges.innerHTML = `<span class="badge">Ethernet / No active Wi-Fi adapter</span>`;
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Optimize Wi-Fi";
    }
    if (hint) hint.textContent = "Wired Ethernet already delivers maximum local transfer speed.";
    return;
  }

  const speedText = w.rx_mbps > 0 ? `${w.rx_mbps} Mbps` : "Unknown speed";
  const bandText = w.band || (w.channel >= 36 ? "5 GHz" : w.channel > 0 ? "2.4 GHz" : "Wi-Fi");
  const isFast = w.rx_mbps >= 150 && !bandText.includes("2.4");
  const fullyOpt = w.ac_max_perf && w.adapter_optimized;

  badges.innerHTML = `
    <span class="badge ${isFast ? "badge-green" : "badge-warn"}">${esc(bandText)} &middot; ${esc(speedText)}</span>
    ${w.signal_pct > 0 ? `<span class="badge">Signal: ${w.signal_pct}%</span>` : ""}
    <span class="badge ${w.ac_max_perf ? "badge-green" : "badge-warn"}">AC Power: ${w.ac_max_perf ? "Max Performance" : "Power Saving"}</span>
    <span class="badge ${fullyOpt ? "badge-green" : ""}">${fullyOpt ? "Adapter: Optimized" : "Tunable: " + ((w.tunable_props?.length || 0) + (w.ac_max_perf ? 0 : 1))}</span>
  `;

  if (btn) {
    btn.disabled = fullyOpt;
    btn.textContent = fullyOpt ? "Optimized" : "Optimize Wi-Fi";
  }

  if (hint) {
    if (w.slow_link) {
      hint.innerHTML = `Slow <strong>${esc(bandText)}</strong> link detected. For 5&ndash;10&times; faster phone transfers anywhere, connect this PC to your phone's offline <strong>5 GHz Hotspot</strong>.`;
    } else if (fullyOpt) {
      hint.textContent = "Wi-Fi power saving is disabled and 5 GHz band priority is active for maximum LAN throughput.";
    } else {
      hint.textContent = "Click Optimize Wi-Fi to disable AC power throttling and prefer 5 GHz (Wi-Fi may reconnect for ~3s).";
    }
  }
}

async function loadWifiSpeed() {
  try {
    const w = await api("/api/network/wifi-speed");
    renderWifiInfo(w);
  } catch (_) {}
}

async function optimizeWifi() {
  const btn = $("btnOptimizeWifi");
  if (!btn) return;
  btn.disabled = true;
  btn.textContent = "Optimizing...";
  try {
    const res = await api("/api/network/optimize-wifi", "POST");
    if (res.info) renderWifiInfo(res.info);
    if (res.changed && res.changed.length > 0) {
      toast(`Wi-Fi optimized (${res.changed.length} setting${res.changed.length > 1 ? "s" : ""} updated).`, "ok");
    } else {
      toast("Wi-Fi is already optimized.", "ok");
    }
    await pollState();
  } catch (e) {
    toast(e.message, "error");
    btn.disabled = false;
    btn.textContent = "Optimize Wi-Fi";
  }
}

if ($("btnRefreshWifi")) $("btnRefreshWifi").addEventListener("click", loadWifiSpeed);
if ($("btnOptimizeWifi")) $("btnOptimizeWifi").addEventListener("click", optimizeWifi);
