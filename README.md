# BZShare

**Stop fighting Windows folder sharing — and stop accidentally exposing your entire PC on local Wi-Fi.**

BZShare is a lightweight (~2.9 MB) Rust desktop app for Windows that shares **one single isolated folder** (`Desktop\BZShare Shared Folder`, or any custom subfolder on `D:\`) across your team's laptops, print/CNC workstations, and phones — completely offline, with a 4-digit PIN, zero registry hacks, and a 1-click Kill Switch.

![BZShare Desktop UI](docs/screenshot.jpg)

## The Problem It Solves

If you work in a small design studio, 3D/CAD workshop, print/cutting shop, or freelance team, you just want 2–5 laptops on the same Wi-Fi to open, edit, save, and delete large project files directly in File Explorer (like a local `S:\` drive) — without uploading to the cloud or passing USB drives around.

Native Windows SMB sharing pushes teams into fragile, risky workarounds:
- **Forgotten open shares:** You share a folder for a quick handoff, forget it exists, and leave `D:\` or `C:\Users` exposed on cafe or client Wi-Fi months later.
- **Broken security defaults:** Quick "fix sharing" scripts weaken Windows security (`AllowInsecureGuestAuth`, `everyoneincludesanonymous`, `NoLmHash=0`) and open port 445 on **Public** networks.
- **Constant friction:** DHCP changes the host IP, Windows throws `Error 1219`, moved files trigger `Access Denied`, and phones cannot easily grab or send files to the same folder.

## How BZShare Fixes It

- **One Isolated Folder Only:** Exposes strictly your chosen folder (`Desktop\BZShare Shared Folder` by default, or any safe subfolder on `D:\`) via a hidden, restricted local account (`BZShareUser`) removed from `Users`. Whole drives and Windows system directories are blocked by design.
- **Zero Registry Weakening:** Never enables Guest or Anonymous access and opens firewall rules strictly on **Private** networks.
- **Direct Editing on Native Drive (`S:\`):** Teammates mount the folder as a native Windows drive so Rhino, Photoshop, CAD, slicers, and print/cutter software edit files in place — with an automatic ACL guard, instant File Explorer visibility, and human-readable connection diagnostics.
- **Built for Daily Studios:**
  - **Always-On (Default):** Survives closing BZShare and daily restarts (connects by hostname so DHCP IP changes don't break drive `S:\`).
  - **Silent Start with Windows (Tray):** Optional zero-UAC Scheduled Task keeps Auto-Discovery and Phone QR ready in System Tray with 0% idle CPU.
  - **While Open** or **Timed (30m–4h):** Automatically revokes access, locks the account, and removes firewall rules when finished.
  - **Trusted Studio Wi-Fi:** Remembers your office/workshop Wi-Fi networks while keeping unfamiliar public networks locked.
- **Instant Phone Access (QR + Live Cx File Explorer Guide):**
  - Scan the QR code for browser uploads, direct inline preview/streaming (photos, PDFs, audio, video), resumable downloads (`HTTP Range`), and single-pass folder `.zip` downloads.
  - Tap **SMB** in the phone header for a live pre-filled **Cx File Explorer** form preview with 1-tap copy (also works with Solid Explorer, Samsung My Files, and iOS Files).
- **Built-In Wi-Fi Transfer Optimizer (Security Tab):** Inspects live Wi-Fi link speed/band (`2.4 GHz` vs `5 GHz`) and offers a safe 1-click **Optimize Wi-Fi** action to remove AC power throttling and prefer 5 GHz.
- **100% Offline & Ultra-Light:** Works without internet (including offline routers and Windows Mobile Hotspot), ~20 MB RAM, zero background subprocess polling.

## Download & Quick Start

Download from [Releases](https://github.com/brouzb/bzshare/releases/latest):
- **Recommended Installer:** **`BZShare_Setup_v1.0.0.exe`** — Adds Start Menu & Desktop shortcuts, Private network discovery rule, and a clean uninstaller.
- **Portable (Optional):** **`BZShare_Portable_v1.0.0.exe`** — Single standalone executable.

1. **On the main PC (Host):** Open **BZShare** from the Start Menu, drop files into `BZShare Shared Folder` (or click **Change...** to pick a subfolder on `D:\`), and click **Start Sharing**.
2. **On teammate PCs (Join):** Open **BZShare** — it detects the host automatically. Enter the 4-digit PIN to open Drive `S:\`.
3. **On phones:** Scan the QR code for instant browser transfer/preview, or tap **SMB** to mount in your phone's file manager.

## Build from Source (Windows x64)

Requirements: Rust (`x86_64-pc-windows-msvc`), Visual Studio C++ Build Tools, and WebView2 Runtime (built into Windows 10/11).

```powershell
cargo build --release
```

To compile the Windows installer with Inno Setup 6:

```powershell
& "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\bzshare.iss
```

## License

MIT — see [LICENSE](LICENSE).


