use crate::state::{DISCOVERY_PORT, SMB_SHARE_NAME, SMB_USER_NAME, WEB_PORT};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x08000000;
const AUTOSTART_TASK_NAME: &str = "BZShare AutoStart";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetInfo {
    pub ip: String,
    pub interface_alias: String,
    #[serde(default)]
    pub network_name: String,
    pub network_category: String,
    pub computer_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmbStartResult {
    pub smb_password: String,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmbSessionInfo {
    pub client_ip: String,
    pub user_name: String,
    pub num_opens: u64,
    pub seconds_idle: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GhostShareInfo {
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAudit {
    pub ghost_shares: Vec<GhostShareInfo>,
    pub bzshare_share_active: bool,
    pub bzshare_user_enabled: bool,
    pub firewall_rules_count: usize,
    pub registry_safe: bool,
    pub registry_issues: Vec<String>,
    pub network_category: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MappedDriveInfo {
    pub drive: String,
    pub remote: String,
}

pub fn is_elevated() -> bool {
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

fn to_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

pub fn relaunch_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("Cannot locate executable: {e}"))?;
    let verb = to_wide(OsStr::new("runas"));
    let file = to_wide(exe.as_os_str());
    let params = to_wide(OsStr::new("--elevated"));
    let rc = unsafe {
        windows_sys::Win32::UI::Shell::ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL,
        )
    };
    if (rc as isize) > 32 {
        Ok(())
    } else {
        Err("Administrator permission was declined or cancelled.".to_string())
    }
}

fn clean_ps_module_path() -> String {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let prog_files = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
    format!(
        r"{sys_root}\system32\WindowsPowerShell\v1.0\Modules;{prog_files}\WindowsPowerShell\Modules"
    )
}

fn run_ps(script: &str, envs: &[(&str, &str)]) -> Result<String, String> {
    let wrapped = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $ErrorActionPreference = 'Stop'; {}",
        script
    );
    let mut cmd = Command::new("powershell.exe");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        &wrapped,
    ])
    .env("PSModulePath", clean_ps_module_path())
    .creation_flags(CREATE_NO_WINDOW);

    for (k, v) in envs {
        cmd.env(k, v);
    }

    let out = cmd.output().map_err(|e| format!("PowerShell spawn error: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();

    if out.status.success() {
        Ok(stdout)
    } else {
        Err(if stderr.is_empty() { stdout } else { stderr })
    }
}

pub fn get_local_app_data() -> PathBuf {
    let base = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    let dir = base.join("BZShare");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

pub fn get_desktop_share_dir() -> PathBuf {
    if let Ok(desk) = run_ps("[Environment]::GetFolderPath('Desktop')", &[]) {
        if !desk.is_empty() {
            let dir = PathBuf::from(desk).join("BZShare Shared Folder");
            let _ = std::fs::create_dir_all(&dir);
            return dir;
        }
    }
    let fallback = std::env::var("USERPROFILE")
        .map(|u| PathBuf::from(u).join("Desktop").join("BZShare Shared Folder"))
        .unwrap_or_else(|_| PathBuf::from(r"C:\BZShare Shared Folder"));
    let _ = std::fs::create_dir_all(&fallback);
    fallback
}

/// Prevents sharing whole drives or sensitive Windows system/profile roots.
pub fn validate_share_dir(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err("Please choose a full folder path on a local drive.".to_string());
    }
    let norm = path.to_string_lossy().trim_end_matches(['\\', '/']).to_lowercase();
    if norm.len() <= 2 || norm.starts_with(r"\\") {
        return Err("For safety, you cannot share an entire drive or network path. Pick a dedicated subfolder (e.g. D:\\StudioShare).".to_string());
    }

    let normal_count = path
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count();
    if normal_count == 0 {
        return Err("For safety, you cannot share an entire drive root. Create or pick a dedicated subfolder.".to_string());
    }

    let blocked_exact_or_prefix = [
        r"c:\windows",
        r"c:\program files",
        r"c:\program files (x86)",
        r"c:\programdata",
        r"c:\system volume information",
        r"c:\$recycle.bin",
    ];
    for b in blocked_exact_or_prefix {
        if norm == b || norm.starts_with(&format!("{b}\\")) {
            return Err("System and program directories cannot be shared. Please pick a dedicated project folder.".to_string());
        }
    }

    if norm == r"c:\users" {
        return Err("You cannot share the entire Users folder. Pick a dedicated subfolder.".to_string());
    }

    if let Ok(up) = std::env::var("USERPROFILE") {
        let up_low = up.trim_end_matches(['\\', '/']).to_lowercase();
        let desk_low = format!("{up_low}\\desktop");
        if norm == up_low || norm == desk_low {
            return Err("Pick a dedicated subfolder (such as Desktop\\BZShare Shared Folder or D:\\StudioShare), not your entire profile or Desktop.".to_string());
        }
    }

    let _ = std::fs::create_dir_all(path);
    if !path.is_dir() {
        return Err("Selected folder does not exist or could not be created.".to_string());
    }
    Ok(path.to_path_buf())
}

pub fn pick_folder_dialog(initial_dir: &str) -> Result<Option<String>, String> {
    let script = r#"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Windows.Forms
[System.Windows.Forms.Application]::EnableVisualStyles()
$owner = New-Object System.Windows.Forms.Form
$owner.TopMost = $true
$owner.StartPosition = 'Manual'
$owner.Location = New-Object System.Drawing.Point(-32000, -32000)
$owner.Size = New-Object System.Drawing.Size(1, 1)
$owner.ShowInTaskbar = $false
$owner.Show()
$owner.Activate()

$dlg = New-Object System.Windows.Forms.OpenFileDialog
$dlg.Title = 'Choose Isolated Folder for BZShare'
$dlg.ValidateNames = $false
$dlg.CheckFileExists = $false
$dlg.CheckPathExists = $true
$dlg.FileName = 'Select This Folder'
if ($env:BZ_INIT_DIR -and (Test-Path -LiteralPath $env:BZ_INIT_DIR)) {
    $dlg.InitialDirectory = $env:BZ_INIT_DIR
}
$res = $dlg.ShowDialog($owner)
$owner.Close()
$owner.Dispose()
if ($res -eq [System.Windows.Forms.DialogResult]::OK) {
    $picked = [System.IO.Path]::GetDirectoryName($dlg.FileName)
    if ($picked) { Write-Output $picked }
}
"#;
    let out = Command::new("powershell.exe")
        .args([
            "-STA",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .env("PSModulePath", clean_ps_module_path())
        .env("BZ_INIT_DIR", initial_dir)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to open folder picker: {e}"))?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            "Folder picker failed.".to_string()
        } else {
            err
        });
    }
    let picked = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if picked.is_empty() {
        Ok(None)
    } else {
        Ok(Some(picked))
    }
}

pub fn is_autostart_enabled() -> bool {
    Command::new("schtasks.exe")
        .args(["/Query", "/TN", AUTOSTART_TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn set_autostart(enabled: bool) -> Result<(), String> {
    if enabled {
        let exe = std::env::current_exe().map_err(|e| format!("Cannot locate executable: {e}"))?;
        let tr = format!("\"{}\" --tray", exe.to_string_lossy());
        let out = Command::new("schtasks.exe")
            .args([
                "/Create",
                "/TN",
                AUTOSTART_TASK_NAME,
                "/TR",
                &tr,
                "/SC",
                "ONLOGON",
                "/RL",
                "HIGHEST",
                "/F",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("schtasks failed: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            Err(if err.is_empty() { stdout } else { err })
        }
    } else {
        let _ = Command::new("schtasks.exe")
            .args(["/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        Ok(())
    }
}

pub fn open_in_explorer(target: &str) {
    let _ = Command::new("explorer.exe")
        .arg(target)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

pub fn open_url_in_browser(url: &str) {
    let _ = Command::new("cmd.exe")
        .args(["/C", "start", "", url])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

/// Zero-subprocess active LAN IPv4 check via OS routing table (< 0.1 ms, transmits no packets).
pub fn fast_local_ipv4() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    if sock.connect("192.0.2.1:80").is_ok() || sock.connect("8.8.8.8:80").is_ok() {
        if let Ok(addr) = sock.local_addr() {
            if let std::net::IpAddr::V4(v4) = addr.ip() {
                if !v4.is_loopback() && !v4.is_unspecified() {
                    return Some(v4.to_string());
                }
            }
        }
    }
    None
}

pub fn get_net_info() -> NetInfo {
    let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$comp = $env:COMPUTERNAME
$upIdx = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -ExpandProperty ifIndex)
$ipObj = Get-NetIPAddress -AddressFamily IPv4 |
    Where-Object {
        ($upIdx.Count -eq 0 -or $upIdx -contains $_.InterfaceIndex) -and
        $_.IPAddress -ne '127.0.0.1' -and
        $_.IPAddress -notmatch '^169\.254\.' -and
        $_.InterfaceAlias -notmatch 'Loopback|Virtual|VMware|Hyper-V|Bluetooth|vEthernet|WSL|Tailscale|WireGuard|Windscribe|VPN'
    } |
    Sort-Object InterfaceMetric |
    Select-Object -First 1

if (-not $ipObj) {
    $ipObj = Get-NetIPAddress -AddressFamily IPv4 |
        Where-Object {
            ($upIdx.Count -eq 0 -or $upIdx -contains $_.InterfaceIndex) -and
            $_.IPAddress -ne '127.0.0.1' -and
            $_.IPAddress -notmatch '^169\.254\.'
        } |
        Sort-Object InterfaceMetric |
        Select-Object -First 1
}

$ip = if ($ipObj) { $ipObj.IPAddress } else { '' }
$alias = if ($ipObj) { $ipObj.InterfaceAlias } else { '' }
$cat = 'Unknown'
$netName = ''
if ($ipObj) {
    $prof = Get-NetConnectionProfile -InterfaceIndex $ipObj.InterfaceIndex | Select-Object -First 1
    if ($prof) {
        $cat = $prof.NetworkCategory.ToString()
        $netName = [string]$prof.Name
    }
}
@{ ip = $ip; interface_alias = $alias; network_name = $netName; network_category = $cat; computer_name = $comp } | ConvertTo-Json -Compress
"#;

    if let Ok(out) = run_ps(script, &[]) {
        if let Ok(info) = serde_json::from_str::<NetInfo>(&out) {
            return info;
        }
    }

    NetInfo {
        ip: String::new(),
        interface_alias: String::new(),
        network_name: String::new(),
        network_category: "Unknown".to_string(),
        computer_name: std::env::var("COMPUTERNAME").unwrap_or_else(|_| "PC".to_string()),
    }
}

pub fn set_network_private(alias: &str) -> Result<(), String> {
    let script = r#"
$alias = $env:BZ_ALIAS
if ([string]::IsNullOrWhiteSpace($alias)) {
    Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Private
} else {
    Get-NetConnectionProfile -InterfaceAlias $alias | Set-NetConnectionProfile -NetworkCategory Private
}
"OK"
"#;
    run_ps(script, &[("BZ_ALIAS", alias)]).map(|_| ())
}

pub fn ensure_discovery_firewall_private() -> Result<(), String> {
    if !is_elevated() {
        return Ok(());
    }
    let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$port = [int]$env:BZ_DISC_PORT
$name = 'BZShare Discovery (Private)'
if (-not (Get-NetFirewallRule -DisplayName $name)) {
    New-NetFirewallRule -DisplayName $name -Direction Inbound -Protocol UDP -LocalPort $port -Action Allow -Profile Private | Out-Null
}
"OK"
"#;
    run_ps(script, &[("BZ_DISC_PORT", &DISCOVERY_PORT.to_string())]).map(|_| ())
}

pub fn start_host_system(
    share_dir: &str,
    pin: &str,
    enable_smb: bool,
    enable_web: bool,
) -> Result<SmbStartResult, String> {
    let script = r#"
$shareDir  = $env:BZ_DIR
$pin       = $env:BZ_PIN
$shareName = $env:BZ_SHARE
$userName  = $env:BZ_USER
$doSmb     = ($env:BZ_SMB -eq '1')
$doWeb     = ($env:BZ_WEB -eq '1')
$webPort   = [int]$env:BZ_WEB_PORT
$discPort  = [int]$env:BZ_DISC_PORT

New-Item -ItemType Directory -Path $shareDir -Force | Out-Null

$usedPass = $pin
$warn = $null

$fwNames = @("BZShare SMB (Private)", "BZShare Web (Private)", "BZShare Discovery (Private)")
foreach ($fn in $fwNames) {
    Get-NetFirewallRule -DisplayName $fn -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
}

New-NetFirewallRule -DisplayName "BZShare Discovery (Private)" -Direction Inbound -Protocol UDP -LocalPort $discPort -Action Allow -Profile Private | Out-Null

if ($doWeb) {
    New-NetFirewallRule -DisplayName "BZShare Web (Private)" -Direction Inbound -Protocol TCP -LocalPort $webPort -Action Allow -Profile Private | Out-Null
}

if ($doSmb) {
    foreach ($svc in @("LanmanServer", "FDResPub")) {
        $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
        if ($s -and $s.Status -ne 'Running') {
            Start-Service -Name $svc -ErrorAction SilentlyContinue
        }
    }

    New-NetFirewallRule -DisplayName "BZShare SMB (Private)" -Direction Inbound -Protocol TCP -LocalPort 445 -Action Allow -Profile Private | Out-Null

    function New-SecStr([string]$plain) {
        $s = New-Object System.Security.SecureString
        foreach ($ch in $plain.ToCharArray()) { $s.AppendChar($ch) }
        $s.MakeReadOnly()
        return $s
    }

    $sec = New-SecStr $usedPass
    $existingUser = Get-LocalUser -Name $userName -ErrorAction SilentlyContinue
    try {
        if (-not $existingUser) {
            New-LocalUser -Name $userName -Password $sec -FullName "BZShare Isolated" -Description "BZShare isolated folder account" -AccountNeverExpires -PasswordNeverExpires -UserMayNotChangePassword | Out-Null
        } else {
            Set-LocalUser -Name $userName -Password $sec -PasswordNeverExpires $true -UserMayChangePassword $false
            Enable-LocalUser -Name $userName
        }
    } catch {
        $usedPass = "BZ#" + $pin + "a"
        $warn = "Windows password policy required a stronger SMB password: $usedPass"
        $sec2 = New-SecStr $usedPass
        if (-not $existingUser) {
            New-LocalUser -Name $userName -Password $sec2 -FullName "BZShare Isolated" -Description "BZShare isolated folder account" -AccountNeverExpires -PasswordNeverExpires -UserMayNotChangePassword | Out-Null
        } else {
            Set-LocalUser -Name $userName -Password $sec2 -PasswordNeverExpires $true -UserMayChangePassword $false
            Enable-LocalUser -Name $userName
        }
    }

    $regHide = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList"
    if (-not (Test-Path $regHide)) { New-Item -Path $regHide -Force | Out-Null }
    New-ItemProperty -Path $regHide -Name $userName -Value 0 -PropertyType DWord -Force | Out-Null

    try {
        $usersGrp = (New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-545")).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
        Remove-LocalGroupMember -Group $usersGrp -Member $userName -ErrorAction SilentlyContinue
    } catch {}

    $acl = Get-Acl -LiteralPath $shareDir
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $userName, "Modify", "ContainerInherit,ObjectInherit", "None", "Allow"
    )
    $acl.SetAccessRule($rule)
    Set-Acl -LiteralPath $shareDir -AclObject $acl
    & icacls.exe $shareDir /grant "${userName}:(OI)(CI)M" /T /C /Q | Out-Null

    if (Get-SmbShare -Name $shareName -ErrorAction SilentlyContinue) {
        Remove-SmbShare -Name $shareName -Force
    }
    $adminsGrp = (New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")).Translate([System.Security.Principal.NTAccount]).Value
    New-SmbShare -Name $shareName -Path $shareDir -ChangeAccess $userName -FullAccess $adminsGrp -CachingMode None | Out-Null
    Revoke-SmbShareAccess -Name $shareName -AccountName "Everyone" -Force -ErrorAction SilentlyContinue | Out-Null
}

@{ smb_password = $usedPass; warning = $warn } | ConvertTo-Json -Compress
"#;

    let out = run_ps(
        script,
        &[
            ("BZ_DIR", share_dir),
            ("BZ_PIN", pin),
            ("BZ_SHARE", SMB_SHARE_NAME),
            ("BZ_USER", SMB_USER_NAME),
            ("BZ_SMB", if enable_smb { "1" } else { "0" }),
            ("BZ_WEB", if enable_web { "1" } else { "0" }),
            ("BZ_WEB_PORT", &WEB_PORT.to_string()),
            ("BZ_DISC_PORT", &DISCOVERY_PORT.to_string()),
        ],
    )?;

    serde_json::from_str::<SmbStartResult>(&out)
        .map_err(|e| format!("Failed to parse host start output: {e} ({out})"))
}

pub fn stop_host_system(share_dir: &str) -> Result<(), String> {
    let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$shareDir  = $env:BZ_DIR
$shareName = $env:BZ_SHARE
$userName  = $env:BZ_USER

Get-SmbSession | Where-Object { $_.ClientUserName -like "*$userName*" } | Close-SmbSession -Force
if (Get-SmbShare -Name $shareName) { Remove-SmbShare -Name $shareName -Force }
if (Get-LocalUser -Name $userName) { Disable-LocalUser -Name $userName }

if (Test-Path -LiteralPath $shareDir) {
    $acl = Get-Acl -LiteralPath $shareDir
    foreach ($ace in @($acl.Access)) {
        if (-not $ace.IsInherited -and $ace.IdentityReference.Value -like "*$userName") {
            [void]$acl.RemoveAccessRuleSpecific($ace)
        }
    }
    Set-Acl -LiteralPath $shareDir -AclObject $acl
}

foreach ($fn in @("BZShare SMB (Private)", "BZShare Web (Private)", "BZShare Discovery (Private)")) {
    Get-NetFirewallRule -DisplayName $fn | Remove-NetFirewallRule
}
"OK"
"#;

    run_ps(
        script,
        &[
            ("BZ_DIR", share_dir),
            ("BZ_SHARE", SMB_SHARE_NAME),
            ("BZ_USER", SMB_USER_NAME),
        ],
    )
    .map(|_| ())
}

pub fn sync_folder_acl(share_dir: &str) -> Result<(), String> {
    let grant = format!("{SMB_USER_NAME}:(OI)(CI)M");
    let _ = Command::new("icacls.exe")
        .args([share_dir, "/grant", &grant, "/T", "/C", "/Q"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    Ok(())
}

pub fn kick_smb_client(client_ip: &str) -> Result<(), String> {
    let script = r#"
$ip = $env:BZ_CLIENT_IP
Get-SmbSession | Where-Object { $_.ClientComputerName -eq $ip } | Close-SmbSession -Force
"OK"
"#;
    run_ps(script, &[("BZ_CLIENT_IP", client_ip)]).map(|_| ())
}

pub fn audit_system() -> SecurityAudit {
    let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$shareName = $env:BZ_SHARE
$userName  = $env:BZ_USER

$ghosts = @()
$bzShareActive = $false
foreach ($s in @(Get-SmbShare)) {
    if ($s.Name -eq $shareName) {
        $bzShareActive = $true
        continue
    }
    if ($s.Name -notlike '*$' -and $s.Name -ne 'IPC$' -and $s.Name -ne 'ADMIN$' -and $s.Name -ne 'print$') {
        $ghosts += @{ name = [string]$s.Name; path = [string]$s.Path }
    }
}

$u = Get-LocalUser -Name $userName
$bzUserEnabled = [bool]($u -and $u.Enabled)

$fwCount = @(Get-NetFirewallRule -DisplayName 'BZShare *').Count

$issues = @()
$lsa = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
if ($lsa.everyoneincludesanonymous -eq 1) { $issues += 'everyoneincludesanonymous is enabled' }
if ($lsa.NoLmHash -eq 0) { $issues += 'NoLmHash is disabled' }
$lanman = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
if ($lanman.AllowInsecureGuestAuth -eq 1) { $issues += 'AllowInsecureGuestAuth is enabled' }

$prof = Get-NetConnectionProfile | Select-Object -First 1
$cat = if ($prof) { $prof.NetworkCategory.ToString() } else { 'Unknown' }

@{
    ghost_shares = @($ghosts)
    bzshare_share_active = $bzShareActive
    bzshare_user_enabled = $bzUserEnabled
    firewall_rules_count = $fwCount
    registry_safe = ($issues.Count -eq 0)
    registry_issues = @($issues)
    network_category = $cat
} | ConvertTo-Json -Depth 4 -Compress
"#;

    if let Ok(out) = run_ps(
        script,
        &[("BZ_SHARE", SMB_SHARE_NAME), ("BZ_USER", SMB_USER_NAME)],
    ) {
        if let Ok(a) = serde_json::from_str::<SecurityAudit>(&out) {
            return a;
        }
    }

    SecurityAudit {
        ghost_shares: Vec::new(),
        bzshare_share_active: false,
        bzshare_user_enabled: false,
        firewall_rules_count: 0,
        registry_safe: true,
        registry_issues: Vec::new(),
        network_category: "Unknown".to_string(),
    }
}

pub fn remove_ghost_share(name: &str) -> Result<(), String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.ends_with('$') {
        return Err("System administrative shares cannot be removed here.".to_string());
    }
    let script = r#"
$n = $env:BZ_GHOST
Remove-SmbShare -Name $n -Force
"OK"
"#;
    run_ps(script, &[("BZ_GHOST", trimmed)]).map(|_| ())
}

fn probe_tcp_port(host: &str, port: u16, timeout_ms: u64) -> bool {
    use std::net::{TcpStream, ToSocketAddrs};
    use std::time::Duration;
    let Ok(addrs) = (host, port).to_socket_addrs() else {
        return false;
    };
    let timeout = Duration::from_millis(timeout_ms);
    for addr in addrs {
        if TcpStream::connect_timeout(&addr, timeout).is_ok() {
            return true;
        }
    }
    false
}

fn hostname_matches_ip(host_name: &str, expected_ip: &str) -> bool {
    use std::net::ToSocketAddrs;
    let Ok(addrs) = (host_name, 445u16).to_socket_addrs() else {
        return false;
    };
    addrs.into_iter().any(|a| a.ip().to_string() == expected_ip)
}

fn friendly_smb_error(raw: &str, target: &str) -> String {
    let lower = raw.to_lowercase();
    if lower.contains("error 86") || lower.contains("password is not correct") || lower.contains("logon failure") {
        return "Incorrect 4-digit PIN (Error 86). Check the active PIN on the Host PC.".to_string();
    }
    if lower.contains("error 1219") || lower.contains("multiple connections") {
        return format!(
            "Conflicting Windows network session to '{target}' (Error 1219). Eject any old drive to this PC and retry."
        );
    }
    if lower.contains("error 53") || lower.contains("network path was not found") {
        return format!(
            "Host '{target}' was not found on this Wi-Fi (Error 53). Verify both PCs are on the same network."
        );
    }
    if lower.contains("error 67") || lower.contains("network name cannot be found") {
        return format!(
            "Shared folder is not currently active on '{target}' (Error 67). Click Start Sharing on the Host PC."
        );
    }
    if lower.contains("error 85") || lower.contains("local device name is already in use") {
        return "Selected drive letter is already in use (Error 85). Choose a different drive letter.".to_string();
    }
    if lower.contains("error 5") || lower.contains("access is denied") {
        return format!(
            "Access denied by '{target}' (Error 5). Confirm Sharing is active and the PIN is up to date."
        );
    }
    if lower.contains("timed out") {
        return format!(
            "Connection to '{target}' timed out. Check Wi-Fi or disable VPN TUN mode / enable Bypass LAN."
        );
    }
    let clean = raw
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if clean.is_empty() {
        format!("Unable to connect to '{target}'. Verify same Wi-Fi and correct PIN.")
    } else {
        clean
    }
}

fn safe_arg(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, '"' | '&' | '|' | '<' | '>' | '^' | '\r' | '\n'))
        .collect()
}

fn try_net_use_target(
    drive_str: &str,
    target: &str,
    share_name: &str,
    username: &str,
    pin: &str,
    persistent: bool,
) -> Result<String, String> {
    let t = safe_arg(target);
    let sh = safe_arg(share_name);
    let u = safe_arg(username);
    let p = safe_arg(pin);
    let unc = format!(r"\\{t}\{sh}");
    let full_user = format!(r"{t}\{u}");
    let persist_flag = if persistent { "/persistent:yes" } else { "/persistent:no" };

    let _ = crate::win_native::run_cmd_as_desktop_user(&format!("net use {drive_str} /delete /y"), 3000);
    let _ = crate::win_native::run_cmd_as_desktop_user(&format!("net use \"\\\\{t}\\IPC$\" /delete /y"), 3000);
    let _ = crate::win_native::run_cmd_as_desktop_user(&format!("net use \"{unc}\" /delete /y"), 3000);

    if persistent {
        let _ = crate::win_native::run_cmd_as_desktop_user(
            &format!("cmdkey /add:\"{t}\" /user:\"{full_user}\" /pass:\"{p}\""),
            4000,
        );
    }

    let cmd = format!(
        "net use {drive_str} \"{unc}\" \"{p}\" /user:\"{full_user}\" {persist_flag}"
    );
    let res = crate::win_native::run_cmd_as_desktop_user(&cmd, 8000);

    if res.success {
        Ok(unc)
    } else {
        if persistent {
            let _ = crate::win_native::run_cmd_as_desktop_user(&format!("cmdkey /delete:\"{t}\""), 3000);
        }
        if res.timed_out {
            Err(friendly_smb_error("Timed out", &t))
        } else {
            Err(friendly_smb_error(&res.output, &t))
        }
    }
}

pub fn connect_client_smb(
    ip: &str,
    host_name: Option<&str>,
    share_name: &str,
    username: &str,
    pin: &str,
    drive_letter: &str,
    persistent: bool,
) -> Result<String, String> {
    let clean_drive = drive_letter
        .chars()
        .find(|c| c.is_ascii_alphabetic())
        .unwrap_or('S')
        .to_ascii_uppercase();
    let drive_str = format!("{clean_drive}:");
    let clean_ip = ip.trim();

    if !clean_ip.is_empty() && !probe_tcp_port(clean_ip, 445, 1500) {
        return Err(format!(
            "Cannot reach {clean_ip} on SMB port 445. Make sure Sharing is active on the Host PC, both devices are on the same Wi-Fi, and the Host Wi-Fi is set to Private."
        ));
    }

    let mut targets: Vec<&str> = Vec::new();
    if persistent {
        if let Some(hn) = host_name {
            let t = hn.trim();
            if !t.is_empty() && t != clean_ip && hostname_matches_ip(t, clean_ip) {
                targets.push(t);
            }
        }
    }
    if !clean_ip.is_empty() {
        targets.push(clean_ip);
    }

    let mut last_err = String::new();
    for target in targets {
        match try_net_use_target(&drive_str, target, share_name, username, pin, persistent) {
            Ok(unc) => {
                open_in_explorer(&format!("{drive_str}\\"));
                return Ok(if persistent {
                    format!("Connected {drive_str} to {unc} (Saved for auto-reconnect after restart)")
                } else {
                    format!("Connected {drive_str} to {unc}")
                });
            }
            Err(e) => last_err = e,
        }
    }

    Err(last_err)
}

pub fn disconnect_client_smb(drive_letter: &str, remote: Option<&str>) -> Result<String, String> {
    let clean_drive = drive_letter
        .chars()
        .find(|c| c.is_ascii_alphabetic())
        .unwrap_or('S')
        .to_ascii_uppercase();
    let drive_str = format!("{clean_drive}:");
    let res = crate::win_native::run_cmd_as_desktop_user(&format!("net use {drive_str} /delete /y"), 5000);

    if let Some(rem) = remote {
        if let Some(host) = rem.trim_start_matches('\\').split('\\').next() {
            let clean_h = safe_arg(host);
            if !clean_h.is_empty() {
                let _ = crate::win_native::run_cmd_as_desktop_user(&format!("cmdkey /delete:\"{clean_h}\""), 3000);
            }
        }
    }

    if res.success {
        Ok(format!("Disconnected drive {drive_str}"))
    } else if res.output.is_empty() {
        Err(format!("Drive {drive_str} is not connected."))
    } else {
        Err(res.output)
    }
}

pub fn list_mapped_drives() -> Vec<MappedDriveInfo> {
    let res = crate::win_native::run_cmd_as_desktop_user("net use", 4000);
    let mut result = Vec::new();
    for line in res.output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        for (idx, part) in parts.iter().enumerate() {
            if part.len() == 2
                && part.ends_with(':')
                && part.chars().next().unwrap().is_ascii_alphabetic()
            {
                if let Some(remote) = parts.get(idx + 1) {
                    if remote.starts_with(r"\\") {
                        result.push(MappedDriveInfo {
                            drive: part.to_string(),
                            remote: remote.to_string(),
                        });
                    }
                }
            }
        }
    }
    result
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WifiSpeedInfo {
    pub connected: bool,
    pub adapter_name: String,
    pub ssid: String,
    pub radio_type: String,
    pub band: String,
    pub channel: u32,
    pub rx_mbps: f64,
    pub tx_mbps: f64,
    pub signal_pct: u32,
    pub ac_max_perf: bool,
    pub adapter_optimized: bool,
    pub tunable_props: Vec<String>,
    pub slow_link: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WifiOptimizeResult {
    pub changed: Vec<String>,
    pub restarted_adapter: bool,
    pub info: WifiSpeedInfo,
}

pub fn get_wifi_speed_info() -> WifiSpeedInfo {
    let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$wifi = Get-NetAdapter | Where-Object {
    $_.Status -eq 'Up' -and (
        $_.PhysicalMediaType -match '802\.11|Wireless' -or
        $_.Name -match 'Wi-Fi|WiFi|WLAN' -or
        $_.InterfaceDescription -match 'Wireless|Wi-Fi|802\.11'
    )
} | Select-Object -First 1

$connected = $false
$adapterName = ''
$ssid = ''
$radio = ''
$band = ''
$channel = 0
$rx = 0.0
$tx = 0.0
$signal = 0

if ($wifi) {
    $connected = $true
    $adapterName = [string]$wifi.Name
    if ($wifi.LinkSpeed -match '([\d\.]+)\s*Gbps') {
        $rx = [double]$Matches[1] * 1000.0; $tx = $rx
    } elseif ($wifi.LinkSpeed -match '([\d\.]+)\s*Mbps') {
        $rx = [double]$Matches[1]; $tx = $rx
    }
}

$wlanLines = & netsh wlan show interfaces 2>$null
foreach ($line in @($wlanLines)) {
    $s = [string]$line
    if ($s -match '^\s*SSID\s*:\s*(.+)$' -and $s -notmatch 'BSSID') { $ssid = $Matches[1].Trim() }
    elseif ($s -match 'Radio type\s*:\s*(.+)$') { $radio = $Matches[1].Trim() }
    elseif ($s -match 'Band\s*:\s*(.+)$') { $band = $Matches[1].Trim() }
    elseif ($s -match 'Channel\s*:\s*(\d+)') { $channel = [int]$Matches[1] }
    elseif ($s -match 'Receive rate.*:\s*([\d\.]+)') { $rx = [double]$Matches[1] }
    elseif ($s -match 'Transmit rate.*:\s*([\d\.]+)') { $tx = [double]$Matches[1] }
    elseif ($s -match 'Signal\s*:\s*(\d+)%') { $signal = [int]$Matches[1] }
}

if ([string]::IsNullOrWhiteSpace($band)) {
    if ($channel -ge 36) { $band = '5 GHz' }
    elseif ($channel -ge 1 -and $channel -le 14) { $band = '2.4 GHz' }
    elseif ($radio -match '802\.11ac|802\.11a\b') { $band = '5 GHz' }
    elseif ($radio -match '802\.11n|802\.11g|802\.11b') { $band = '2.4 GHz' }
}

$acMaxPerf = $false
$pq = (& powercfg /q SCHEME_CURRENT 19cbb8fa-5279-450e-9fac-8a3d5fedd0c1 12bbebe6-58d6-4636-95bb-3217ef867c1a 2>$null) -join "`n"
if ($pq -match 'Current AC Power Setting Index:\s*0x([0-9a-fA-F]+)') {
    $acMaxPerf = ([Convert]::ToInt32($Matches[1], 16) -eq 0)
}

$tunable = @()
if ($wifi) {
    $rules = @(
        @{ Name = 'MIMO Power Save Mode'; Pattern = '*No SMPS*' },
        @{ Name = 'Preferred Band'; Pattern = '*5*GHz*' },
        @{ Name = 'Throughput Booster'; Pattern = '*Enabled*' }
    )
    foreach ($r in $rules) {
        $prop = Get-NetAdapterAdvancedProperty -Name $wifi.Name -DisplayName $r.Name -ErrorAction SilentlyContinue
        if ($prop) {
            $target = $prop.ValidDisplayValues | Where-Object { $_ -like $r.Pattern } | Select-Object -First 1
            if ($target -and $prop.DisplayValue -ne $target) {
                $tunable += $r.Name
            }
        }
    }
}

$slowLink = $connected -and (($rx -gt 0 -and $rx -lt 150) -or ($band -match '2\.4'))
@{
    connected = $connected
    adapter_name = $adapterName
    ssid = $ssid
    radio_type = $radio
    band = $band
    channel = $channel
    rx_mbps = [math]::Round($rx, 1)
    tx_mbps = [math]::Round($tx, 1)
    signal_pct = $signal
    ac_max_perf = $acMaxPerf
    adapter_optimized = ($tunable.Count -eq 0)
    tunable_props = @($tunable)
    slow_link = $slowLink
} | ConvertTo-Json -Depth 3 -Compress
"#;

    if let Ok(out) = run_ps(script, &[]) {
        if let Ok(info) = serde_json::from_str::<WifiSpeedInfo>(&out) {
            return info;
        }
    }
    WifiSpeedInfo::default()
}

pub fn optimize_wifi_for_lan() -> Result<WifiOptimizeResult, String> {
    let script = r#"
$ErrorActionPreference = 'Continue'
$changed = @()
$restarted = $false

# 1. Universal & safe (no disconnect): set AC Wireless Power Saving to Maximum Performance
$pq = (& powercfg /q SCHEME_CURRENT 19cbb8fa-5279-450e-9fac-8a3d5fedd0c1 12bbebe6-58d6-4636-95bb-3217ef867c1a 2>$null) -join "`n"
$alreadyMax = $false
if ($pq -match 'Current AC Power Setting Index:\s*0x([0-9a-fA-F]+)') {
    $alreadyMax = ([Convert]::ToInt32($Matches[1], 16) -eq 0)
}
if (-not $alreadyMax) {
    & powercfg /setacvalueindex SCHEME_CURRENT 19cbb8fa-5279-450e-9fac-8a3d5fedd0c1 12bbebe6-58d6-4636-95bb-3217ef867c1a 0 2>$null | Out-Null
    & powercfg /setactive SCHEME_CURRENT 2>$null | Out-Null
    $changed += 'AC Wireless Power -> Maximum Performance'
}

# 2. Safe adapter properties (only if supported by user's Wi-Fi driver)
$wifi = Get-NetAdapter | Where-Object {
    $_.Status -eq 'Up' -and (
        $_.PhysicalMediaType -match '802\.11|Wireless' -or
        $_.Name -match 'Wi-Fi|WiFi|WLAN' -or
        $_.InterfaceDescription -match 'Wireless|Wi-Fi|802\.11'
    )
} | Select-Object -First 1

$propChanged = $false
if ($wifi) {
    $rules = @(
        @{ Name = 'MIMO Power Save Mode'; Pattern = '*No SMPS*' },
        @{ Name = 'Preferred Band'; Pattern = '*5*GHz*' },
        @{ Name = 'Throughput Booster'; Pattern = '*Enabled*' }
    )
    foreach ($r in $rules) {
        $prop = Get-NetAdapterAdvancedProperty -Name $wifi.Name -DisplayName $r.Name -ErrorAction SilentlyContinue
        if ($prop) {
            $target = $prop.ValidDisplayValues | Where-Object { $_ -like $r.Pattern } | Select-Object -First 1
            if ($target -and $prop.DisplayValue -ne $target) {
                try {
                    Set-NetAdapterAdvancedProperty -Name $wifi.Name -DisplayName $r.Name -DisplayValue $target -NoRestart -ErrorAction Stop
                    $changed += "$($r.Name) -> $target"
                    $propChanged = $true
                } catch {}
            }
        }
    }

    if ($propChanged) {
        Restart-NetAdapter -Name $wifi.Name -Confirm:$false -ErrorAction SilentlyContinue
        $restarted = $true
        for ($i = 0; $i -lt 12; $i++) {
            Start-Sleep -Milliseconds 500
            $st = (Get-NetAdapter -Name $wifi.Name -ErrorAction SilentlyContinue).Status
            if ($st -eq 'Up') { Start-Sleep -Milliseconds 700; break }
        }
    }
}

@{ changed = @($changed); restarted_adapter = $restarted } | ConvertTo-Json -Depth 3 -Compress
"#;

    let out = run_ps(script, &[])?;
    #[derive(Deserialize)]
    struct OptOut {
        changed: Vec<String>,
        restarted_adapter: bool,
    }
    let parsed: OptOut = serde_json::from_str(&out)
        .map_err(|e| format!("Failed to parse Wi-Fi optimizer result: {e}"))?;

    let info = get_wifi_speed_info();
    Ok(WifiOptimizeResult {
        changed: parsed.changed,
        restarted_adapter: parsed.restarted_adapter,
        info,
    })
}
