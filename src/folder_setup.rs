use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x08000000;

fn to_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn build_folder_ico_bytes() -> Vec<u8> {
    let w: usize = 48;
    let h: usize = 48;
    let mut bgra = vec![0u8; w * h * 4];

    let set_px = |buf: &mut [u8], x: usize, y: usize, r: u8, g: u8, b: u8, a: u8| {
        let row = h - 1 - y;
        let idx = (row * w + x) * 4;
        buf[idx] = b;
        buf[idx + 1] = g;
        buf[idx + 2] = r;
        buf[idx + 3] = a;
    };

    for y in 0..h {
        for x in 0..w {
            let in_tab = x >= 4 && x <= 21 && y >= 7 && y <= 14
                && !((x == 4 && y == 7) || (x == 21 && y == 7));
            let in_back = x >= 4 && x <= 43 && y >= 11 && y <= 17
                && !(x == 43 && y == 11);
            let in_body = x >= 3 && x <= 44 && y >= 15 && y <= 41
                && !((x <= 4 && y <= 16)
                    || (x >= 43 && y <= 16)
                    || (x <= 4 && y >= 40)
                    || (x >= 43 && y >= 40));

            if in_body {
                let t = (y - 15) as f32 / 26.0;
                let r = (18.0 * (1.0 - t) + 0.0 * t) as u8;
                let g = (148.0 * (1.0 - t) + 113.0 * t) as u8;
                let b = (248.0 * (1.0 - t) + 227.0 * t) as u8;
                set_px(&mut bgra, x, y, r, g, b, 255);
            } else if in_tab || in_back {
                set_px(&mut bgra, x, y, 0, 96, 198, 255);
            }

            let in_lock_body = x >= 18 && x <= 29 && y >= 27 && y <= 35;
            let dx = x as i32 - 23;
            let dy = y as i32 - 26;
            let dist2 = dx * dx + dy * dy;
            let in_shackle = y >= 21 && y <= 27 && dist2 >= 9 && dist2 <= 25 && x >= 19 && x <= 28;
            let in_keyhole = x >= 23 && x <= 24 && y >= 30 && y <= 32;

            if (in_lock_body || in_shackle) && !in_keyhole {
                set_px(&mut bgra, x, y, 255, 255, 255, 255);
            }
        }
    }

    let and_row_bytes = ((w + 31) / 32) * 4;
    let and_mask = vec![0u8; and_row_bytes * h];
    let dib_size = 40 + bgra.len() + and_mask.len();

    let mut out = Vec::with_capacity(22 + dib_size);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.push(w as u8);
    out.push(h as u8);
    out.push(0);
    out.push(0);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&(dib_size as u32).to_le_bytes());
    out.extend_from_slice(&22u32.to_le_bytes());
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(w as i32).to_le_bytes());
    out.extend_from_slice(&((h * 2) as i32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&((bgra.len() + and_mask.len()) as u32).to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    out.extend_from_slice(&bgra);
    out.extend_from_slice(&and_mask);
    out
}

pub fn ensure_folder_branding(share_dir: &Path, data_dir: &Path) {
    let _ = std::fs::create_dir_all(share_dir);
    let _ = std::fs::create_dir_all(data_dir);

    let ico_path = data_dir.join("folder.ico");
    let _ = std::fs::write(&ico_path, build_folder_ico_bytes());

    let ini_path = share_dir.join("desktop.ini");
    if ini_path.exists() {
        let _ = Command::new("attrib")
            .args(["-h", "-s", &ini_path.to_string_lossy()])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }

    let ini_content = format!(
        "[.ShellClassInfo]\r\nIconResource={},0\r\nInfoTip=BZShare Isolated Shared Folder\r\n",
        ico_path.to_string_lossy()
    );
    if std::fs::write(&ini_path, ini_content).is_ok() {
        let _ = Command::new("attrib")
            .args(["+h", "+s", &ini_path.to_string_lossy()])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let _ = Command::new("attrib")
            .args(["+r", &share_dir.to_string_lossy()])
            .creation_flags(CREATE_NO_WINDOW)
            .output();

        let wide_dir = to_wide(share_dir.as_os_str());
        unsafe {
            windows_sys::Win32::UI::Shell::SHChangeNotify(
                0x00001000 as _,
                0x0005 as _,
                wide_dir.as_ptr() as *const c_void,
                std::ptr::null(),
            );
        }
    }
}

pub fn folder_fingerprint(share_dir: &Path) -> u64 {
    let mut acc: u64 = 1469598103934665603;
    if let Ok(rd) = std::fs::read_dir(share_dir) {
        for entry in rd.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            for b in name.to_string_lossy().as_bytes() {
                acc ^= *b as u64;
                acc = acc.wrapping_mul(1099511628211);
            }
            if let Ok(m) = entry.metadata() {
                acc ^= m.len();
                acc = acc.wrapping_mul(1099511628211);
            }
        }
    }
    acc
}

