use crate::sys_win::SmbSessionInfo;
use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::ptr;
use std::time::{Duration, Instant};

const ERROR_ALREADY_EXISTS: u32 = 183;
const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;
const SW_SHOW: i32 = 5;
const SW_RESTORE: i32 = 9;
const MAX_PREFERRED_LENGTH: u32 = 0xFFFF_FFFF;
const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
const TOKEN_DUPLICATE: u32 = 0x0002;
const TOKEN_QUERY: u32 = 0x0008;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const SECURITY_IMPERSONATION: u32 = 2;
const TOKEN_PRIMARY: u32 = 1;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const WAIT_OBJECT_0: u32 = 0;

#[repr(C)]
struct SessionInfo1 {
    sesi1_cname: *mut u16,
    sesi1_username: *mut u16,
    sesi1_num_opens: u32,
    sesi1_time: u32,
    sesi1_idle_time: u32,
    sesi1_user_flags: u32,
}

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: u32,
    dw_y: u32,
    dw_x_size: u32,
    dw_y_size: u32,
    dw_x_count_chars: u32,
    dw_y_count_chars: u32,
    dw_fill_attribute: u32,
    dw_flags: u32,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: *mut c_void,
    h_std_output: *mut c_void,
    h_std_error: *mut c_void,
}

#[repr(C)]
struct ProcessInformation {
    h_process: *mut c_void,
    h_thread: *mut c_void,
    dw_process_id: u32,
    dw_thread_id: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexW(lp_attrs: *const c_void, b_initial_owner: i32, lp_name: *const u16) -> *mut c_void;
    fn GetLastError() -> u32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
    fn SetThreadExecutionState(es_flags: u32) -> u32;
    fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> *mut c_void;
    fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
    fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
    fn TerminateProcess(h_process: *mut c_void, u_exit_code: u32) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn FindWindowW(lp_class: *const u16, lp_window: *const u16) -> *mut c_void;
    fn ShowWindow(hwnd: *mut c_void, n_cmd_show: i32) -> i32;
    fn SetForegroundWindow(hwnd: *mut c_void) -> i32;
    fn GetShellWindow() -> *mut c_void;
    fn GetWindowThreadProcessId(hwnd: *mut c_void, lpdw_process_id: *mut u32) -> u32;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(
        process_handle: *mut c_void,
        desired_access: u32,
        token_handle: *mut *mut c_void,
    ) -> i32;
    fn DuplicateTokenEx(
        h_existing_token: *mut c_void,
        dw_desired_access: u32,
        lp_token_attributes: *const c_void,
        impersonation_level: u32,
        token_type: u32,
        ph_new_token: *mut *mut c_void,
    ) -> i32;
    fn CreateProcessWithTokenW(
        h_token: *mut c_void,
        dw_logon_flags: u32,
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        dw_creation_flags: u32,
        lp_environment: *const c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *const StartupInfoW,
        lp_process_information: *mut ProcessInformation,
    ) -> i32;
}

#[link(name = "netapi32")]
extern "system" {
    fn NetSessionEnum(
        servername: *const u16,
        unc_client_name: *const u16,
        username: *const u16,
        level: u32,
        bufptr: *mut *mut u8,
        prefmaxlen: u32,
        entriesread: *mut u32,
        totalentries: *mut u32,
        resume_handle: *mut u32,
    ) -> u32;
    fn NetApiBufferFree(buffer: *mut c_void) -> u32;
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

unsafe fn wide_ptr_to_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *p.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
}

pub struct SingleInstanceGuard {
    handle: *mut c_void,
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
    let name = to_wide("Local\\BZShare_SingleInstance_v1");
    unsafe {
        let handle = CreateMutexW(ptr::null(), 1, name.as_ptr());
        if handle.is_null() {
            return Some(SingleInstanceGuard { handle: ptr::null_mut() });
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let title = to_wide("BZShare");
            let hwnd = FindWindowW(ptr::null(), title.as_ptr());
            if !hwnd.is_null() {
                ShowWindow(hwnd, SW_SHOW);
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
            CloseHandle(handle);
            return None;
        }
        Some(SingleInstanceGuard { handle })
    }
}

pub fn pulse_keep_awake() {
    unsafe {
        SetThreadExecutionState(ES_SYSTEM_REQUIRED);
    }
}

pub struct CmdOutput {
    pub success: bool,
    pub timed_out: bool,
    pub output: String,
}

/// Runs a Windows command inside the interactive desktop user's NON-ELEVATED logon session
/// (via explorer.exe's token), so mapped SMB drives (S:) immediately appear in File Explorer
/// and normal apps even without EnableLinkedConnections. Enforces < NUL and a strict timeout.
pub fn run_cmd_as_desktop_user(inner_cmd: &str, timeout_ms: u32) -> CmdOutput {
    let temp_dir = crate::sys_win::get_local_app_data();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let out_file = temp_dir.join(format!("cmd_{}_{}.tmp", std::process::id(), stamp));
    let out_str = out_file.to_string_lossy().to_string();

    let full_cmdline = format!(
        "C:\\Windows\\System32\\cmd.exe /S /C \"{} < NUL > \"{}\" 2>&1\"",
        inner_cmd, out_str
    );

    if let Some(res) = try_exec_via_shell_token(&full_cmdline, &out_file, timeout_ms) {
        return res;
    }

    let res = fallback_exec_with_timeout(inner_cmd, &out_file, timeout_ms);
    let _ = std::fs::remove_file(&out_file);
    res
}

fn try_exec_via_shell_token(full_cmdline: &str, out_file: &Path, timeout_ms: u32) -> Option<CmdOutput> {
    unsafe {
        let shell_hwnd = GetShellWindow();
        if shell_hwnd.is_null() {
            return None;
        }
        let mut shell_pid: u32 = 0;
        GetWindowThreadProcessId(shell_hwnd, &mut shell_pid);
        if shell_pid == 0 {
            return None;
        }

        let h_shell_proc = OpenProcess(PROCESS_QUERY_INFORMATION, 0, shell_pid);
        if h_shell_proc.is_null() {
            return None;
        }

        let mut h_shell_tok: *mut c_void = ptr::null_mut();
        let ok_tok = OpenProcessToken(h_shell_proc, TOKEN_DUPLICATE | TOKEN_QUERY, &mut h_shell_tok);
        CloseHandle(h_shell_proc);
        if ok_tok == 0 || h_shell_tok.is_null() {
            return None;
        }

        let mut h_primary: *mut c_void = ptr::null_mut();
        let ok_dup = DuplicateTokenEx(
            h_shell_tok,
            MAXIMUM_ALLOWED,
            ptr::null(),
            SECURITY_IMPERSONATION,
            TOKEN_PRIMARY,
            &mut h_primary,
        );
        CloseHandle(h_shell_tok);
        if ok_dup == 0 || h_primary.is_null() {
            return None;
        }

        let mut cmd_wide = to_wide(full_cmdline);
        let mut si: StartupInfoW = std::mem::zeroed();
        si.cb = std::mem::size_of::<StartupInfoW>() as u32;
        let mut pi: ProcessInformation = std::mem::zeroed();

        let ok_cp = CreateProcessWithTokenW(
            h_primary,
            0,
            ptr::null(),
            cmd_wide.as_mut_ptr(),
            CREATE_NO_WINDOW,
            ptr::null(),
            ptr::null(),
            &si,
            &mut pi,
        );
        CloseHandle(h_primary);

        if ok_cp == 0 {
            return None;
        }

        let wait_res = WaitForSingleObject(pi.h_process, timeout_ms);
        let (success, timed_out) = if wait_res == WAIT_OBJECT_0 {
            let mut code: u32 = 1;
            GetExitCodeProcess(pi.h_process, &mut code);
            (code == 0, false)
        } else {
            TerminateProcess(pi.h_process, 1);
            (false, true)
        };

        CloseHandle(pi.h_thread);
        CloseHandle(pi.h_process);

        let output = std::fs::read(out_file)
            .map(|b| String::from_utf8_lossy(&b).trim().to_string())
            .unwrap_or_default();
        let _ = std::fs::remove_file(out_file);

        Some(CmdOutput {
            success,
            timed_out,
            output,
        })
    }
}

fn fallback_exec_with_timeout(inner_cmd: &str, out_file: &Path, timeout_ms: u32) -> CmdOutput {
    let wrapped = format!("{} < NUL > \"{}\" 2>&1", inner_cmd, out_file.to_string_lossy());
    let mut child = match Command::new("C:\\Windows\\System32\\cmd.exe")
        .args(["/S", "/C", &wrapped])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            return CmdOutput {
                success: false,
                timed_out: false,
                output: format!("Failed to spawn cmd.exe: {e}"),
            }
        }
    };

    let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
    let mut timed_out = false;
    let mut success = false;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                success = status.success();
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => break,
        }
    }

    let output = std::fs::read(out_file)
        .map(|b| String::from_utf8_lossy(&b).trim().to_string())
        .unwrap_or_default();

    CmdOutput {
        success,
        timed_out,
        output,
    }
}

pub fn get_smb_sessions_native(filter_user: &str) -> Vec<SmbSessionInfo> {
    let target = filter_user.to_lowercase();
    let mut results = Vec::new();
    let mut buf: *mut u8 = ptr::null_mut();
    let mut entries_read: u32 = 0;
    let mut total_entries: u32 = 0;

    unsafe {
        let status = NetSessionEnum(
            ptr::null(),
            ptr::null(),
            ptr::null(),
            1,
            &mut buf,
            MAX_PREFERRED_LENGTH,
            &mut entries_read,
            &mut total_entries,
            ptr::null_mut(),
        );

        if (status == 0 || status == 234) && !buf.is_null() {
            let slice = std::slice::from_raw_parts(buf as *const SessionInfo1, entries_read as usize);
            for item in slice {
                let user = wide_ptr_to_string(item.sesi1_username);
                if user.to_lowercase().contains(&target) {
                    let raw_cname = wide_ptr_to_string(item.sesi1_cname);
                    let client_ip = raw_cname.trim_start_matches('\\').to_string();
                    results.push(SmbSessionInfo {
                        client_ip,
                        user_name: user,
                        num_opens: item.sesi1_num_opens as u64,
                        seconds_idle: item.sesi1_idle_time as u64,
                    });
                }
            }
        }

        if !buf.is_null() {
            NetApiBufferFree(buf as *mut c_void);
        }
    }

    results
}


