let curPath = "";
let hostLabel = "";
const $ = (id) => document.getElementById(id);

const ICON_FOLDER = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>`;
const ICON_FILE = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>`;

function fmtSize(b) {
  if (b < 1024) return `${b} B`;
  if (b < 1048576) return `${(b / 1024).toFixed(1)} KB`;
  if (b < 1073741824) return `${(b / 1048576).toFixed(1)} MB`;
  return `${(b / 1073741824).toFixed(2)} GB`;
}

function copyReliable(text, btn) {
  const showDone = () => {
    const orig = btn.dataset.origLabel || btn.textContent;
    btn.dataset.origLabel = orig;
    btn.textContent = "Copied";
    btn.classList.add("copied");
    $("statusMsg").textContent = `Copied to clipboard: ${text}`;
    clearTimeout(btn._ct);
    btn._ct = setTimeout(() => {
      btn.textContent = orig;
      btn.classList.remove("copied");
    }, 1400);
  };

  const execFallback = () => {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "0";
    ta.style.left = "0";
    ta.style.width = "1px";
    ta.style.height = "1px";
    ta.style.padding = "0";
    ta.style.border = "0";
    ta.style.outline = "none";
    ta.style.background = "transparent";
    ta.style.fontSize = "16px";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.focus({ preventScroll: true });
    ta.select();
    ta.setSelectionRange(0, text.length);
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (_) {}
    document.body.removeChild(ta);
    if (ok) {
      showDone();
    } else {
      $("statusMsg").textContent = `Tap and hold the value to copy: ${text}`;
    }
  };

  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(showDone).catch(execFallback);
  } else {
    execFallback();
  }
}

function getHashPath() {
  const h = window.location.hash || "";
  if (h.startsWith("#p=")) return decodeURIComponent(h.slice(3));
  return "";
}

function navigateTo(nextPath, push = true) {
  curPath = nextPath || "";
  const hash = curPath ? "#p=" + encodeURIComponent(curPath) : "#p=";
  if (push) {
    history.pushState({ path: curPath }, "", hash);
  }
  loadList();
  window.scrollTo({ top: 0, behavior: "instant" });
}

window.addEventListener("popstate", (ev) => {
  const p = (ev.state && typeof ev.state.path === "string") ? ev.state.path : getHashPath();
  curPath = p || "";
  loadList();
});

function renderNavAndCrumbs() {
  const inSub = !!curPath;
  $("btnNavBack").classList.toggle("hidden", !inSub);
  $("navBrand").classList.toggle("hidden", inSub);

  const parts = curPath ? curPath.split("/").filter(Boolean) : [];
  $("navTitle").textContent = inSub ? parts[parts.length - 1] : hostLabel;

  const bc = $("breadcrumbs");
  bc.innerHTML = "";
  const rootBtn = document.createElement("button");
  rootBtn.className = "crumb-link";
  rootBtn.textContent = "BZShare";
  rootBtn.addEventListener("click", () => navigateTo(""));
  bc.appendChild(rootBtn);

  let acc = "";
  parts.forEach((seg) => {
    const sep = document.createElement("span");
    sep.className = "crumb-sep";
    sep.textContent = "/";
    bc.appendChild(sep);

    acc = acc ? `${acc}/${seg}` : seg;
    const target = acc;
    const b = document.createElement("button");
    b.className = "crumb-link";
    b.textContent = seg;
    b.addEventListener("click", () => navigateTo(target));
    bc.appendChild(b);
  });
}

async function init() {
  const r = await fetch("/m/status", { cache: "no-store" });
  const d = await r.json();
  hostLabel = d.computer_name || "";
  if (d.blocked) {
    document.body.innerHTML = `<div class="wrap"><div class="card empty">Access was revoked by the host.</div></div>`;
    return;
  }
  $("loginCard").classList.toggle("hidden", d.authed);
  $("mainView").classList.toggle("hidden", !d.authed);

  if (d.authed && d.smb_enabled) {
    $("btnToggleSmb").classList.remove("hidden");
    $("smbHost").textContent = d.smb_host;
    $("smbUser").textContent = d.smb_user;
    $("smbPass").textContent = d.smb_pass;
    $("smbUrl").textContent = `smb://${d.smb_host}/${d.smb_share}`;
  } else {
    $("btnToggleSmb").classList.add("hidden");
    $("smbCard").classList.add("hidden");
  }

  if (d.authed) {
    curPath = getHashPath();
    history.replaceState({ path: curPath }, "", curPath ? "#p=" + encodeURIComponent(curPath) : "#p=");
    loadList();
  } else {
    $("navTitle").textContent = hostLabel;
  }
}

async function doLogin() {
  const pin = $("pinInput").value.trim();
  const r = await fetch("/m/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ pin })
  });
  if (r.ok) {
    $("loginErr").textContent = "";
    init();
  } else {
    $("loginErr").textContent = "Incorrect PIN. Try again.";
  }
}

async function loadList() {
  renderNavAndCrumbs();
  $("btnZipCur").href = "/m/download-zip?path=" + encodeURIComponent(curPath);

  const r = await fetch("/m/list?path=" + encodeURIComponent(curPath), { cache: "no-store" });
  if (r.status === 401) { init(); return; }
  const items = await r.json();
  const list = $("fileList");

  if (!items.length) {
    list.innerHTML = `<div class="card empty">This folder is empty. Tap the blue button above to upload files from your phone.</div>`;
    return;
  }

  list.innerHTML = "";
  for (const it of items) {
    const row = document.createElement("div");
    row.className = "item";

    const main = document.createElement("div");
    main.className = "item-main";
    main.innerHTML = `
      <div class="item-icon">${it.is_dir ? ICON_FOLDER : ICON_FILE}</div>
      <div style="min-width:0">
        <div class="item-name"></div>
        <div class="item-meta">${it.is_dir ? "Folder" : fmtSize(it.size)}</div>
      </div>`;
    main.querySelector(".item-name").textContent = it.name;

    const actions = document.createElement("div");
    actions.className = "item-actions";

    if (it.is_dir) {
      main.addEventListener("click", () => navigateTo(it.rel_path, true));
      row.appendChild(main);

      const zipA = document.createElement("a");
      zipA.className = "btn btn-xs";
      zipA.href = "/m/download-zip?path=" + encodeURIComponent(it.rel_path);
      zipA.textContent = "ZIP";
      actions.appendChild(zipA);
    } else {
      const dl = "/m/download?path=" + encodeURIComponent(it.rel_path);
      const isPreviewable = /\.(jpe?g|png|gif|webp|svg|pdf|mp3|wav|flac|ogg|m4a|mp4|webm|txt)$/i.test(it.name);
      main.addEventListener("click", () => {
        if (isPreviewable) {
          window.open(dl + "&inline=1", "_blank");
        } else {
          window.location.href = dl;
        }
      });
      row.appendChild(main);

      const a = document.createElement("a");
      a.className = "btn btn-xs";
      a.href = dl;
      a.textContent = "Save";
      actions.appendChild(a);
    }

    const delBtn = document.createElement("button");
    delBtn.className = "btn btn-xs";
    delBtn.style.color = "#ff3b30";
    delBtn.textContent = "Del";
    delBtn.addEventListener("click", async () => {
      if (!confirm(`Delete "${it.name}"?`)) return;
      const dr = await fetch("/m/delete", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: it.rel_path })
      });
      if (dr.ok) loadList();
    });
    actions.appendChild(delBtn);

    row.appendChild(actions);
    list.appendChild(row);
  }
}

function uploadFiles(files) {
  if (!files || !files.length) return;
  const fd = new FormData();
  for (const f of files) fd.append("files", f);

  const xhr = new XMLHttpRequest();
  const startedAt = Date.now();
  $("upBar").classList.remove("hidden");
  $("upFill").style.width = "0%";
  $("statusMsg").textContent = `Uploading ${files.length} file(s)...`;

  xhr.upload.onprogress = (e) => {
    if (e.lengthComputable) {
      const pct = Math.round((e.loaded / e.total) * 100);
      const secs = Math.max(0.1, (Date.now() - startedAt) / 1000);
      const mbps = (e.loaded / 1048576 / secs).toFixed(1);
      $("upFill").style.width = pct + "%";
      $("statusMsg").textContent = `Uploading: ${pct}% (${mbps} MB/s)`;
    }
  };
  xhr.onload = () => {
    $("upBar").classList.add("hidden");
    $("filePicker").value = "";
    if (xhr.status === 200) {
      $("statusMsg").textContent = "Upload complete.";
      loadList();
    } else {
      $("statusMsg").textContent = `Upload failed (HTTP ${xhr.status}).`;
    }
  };
  xhr.onerror = () => {
    $("upBar").classList.add("hidden");
    $("statusMsg").textContent = "Network error during upload.";
  };
  xhr.open("POST", "/m/upload?path=" + encodeURIComponent(curPath));
  xhr.send(fd);
}

$("btnLogin").addEventListener("click", doLogin);
$("pinInput").addEventListener("keydown", (e) => { if (e.key === "Enter") doLogin(); });
$("btnRefresh").addEventListener("click", loadList);

$("btnNavBack").addEventListener("click", () => {
  if (!curPath) return;
  const parts = curPath.split("/").filter(Boolean);
  parts.pop();
  navigateTo(parts.join("/"), true);
});

$("btnToggleSmb").addEventListener("click", () => {
  const hidden = $("smbCard").classList.toggle("hidden");
  $("btnToggleSmb").classList.toggle("active", !hidden);
  if (!hidden) window.scrollTo({ top: 0, behavior: "smooth" });
});

$("btnCloseSmb").addEventListener("click", () => {
  $("smbCard").classList.add("hidden");
  $("btnToggleSmb").classList.remove("active");
});

document.querySelectorAll("[data-copy]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const val = $(btn.dataset.copy).textContent;
    copyReliable(val, btn);
  });
});

$("filePicker").addEventListener("change", (e) => uploadFiles(e.target.files));
$("btnMkdir").addEventListener("click", async () => {
  const name = prompt("New folder name:");
  if (!name || !name.trim()) return;
  const r = await fetch("/m/mkdir", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ path: curPath, name: name.trim() })
  });
  if (r.ok) loadList();
});

init();



