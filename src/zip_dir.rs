use chrono::{Datelike, Local, Timelike};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

struct WalkEntry {
    zip_path: String,
    disk_path: PathBuf,
    is_dir: bool,
    est_size: u64,
}

struct CdRecord {
    name: Vec<u8>,
    crc: u32,
    size: u32,
    offset: u32,
    is_dir: bool,
    gpbf: u16,
}

fn crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            c = if (c & 1) != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            j += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

fn dos_now() -> (u16, u16) {
    let dt = Local::now();
    let time = ((dt.hour() as u16) << 11) | ((dt.minute() as u16) << 5) | ((dt.second() as u16) / 2);
    let year = (dt.year().clamp(1980, 2107) - 1980) as u16;
    let date = (year << 9) | ((dt.month() as u16) << 5) | (dt.day() as u16);
    (time, date)
}

fn collect_entries(dir: &Path, prefix: &str, out: &mut Vec<WalkEntry>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut items: Vec<_> = rd.flatten().collect();
    items.sort_by_key(|e| e.file_name().to_string_lossy().to_lowercase());

    for entry in items {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        let path = entry.path();
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };

        if ft.is_dir() {
            out.push(WalkEntry {
                zip_path: format!("{rel}/"),
                disk_path: path.clone(),
                is_dir: true,
                est_size: 0,
            });
            collect_entries(&path, &rel, out);
        } else if ft.is_file() {
            let est_size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            out.push(WalkEntry {
                zip_path: rel,
                disk_path: path,
                is_dir: false,
                est_size,
            });
        }
    }
}

/// True single-pass streaming ZIP (reads each file from disk ONCE using Data Descriptors).
/// Instant start, half the disk I/O, zero temp files, full UTF-8 filename support.
pub fn stream_folder_zip(folder_path: PathBuf) -> DuplexStream {
    let (mut writer, reader) = tokio::io::duplex(512 * 1024);

    tokio::spawn(async move {
        let entries = tokio::task::spawn_blocking(move || {
            let mut list = Vec::new();
            collect_entries(&folder_path, "", &mut list);
            list
        })
        .await
        .unwrap_or_default();

        let table = crc32_table();
        let (dos_time, dos_date) = dos_now();
        let mut records: Vec<CdRecord> = Vec::with_capacity(entries.len());
        let mut offset: u64 = 0;
        let mut buf = vec![0u8; 512 * 1024];

        for ent in entries {
            // Standard 32-bit ZIP limit guard (< 4 GB total)
            if ent.est_size > (u32::MAX as u64)
                || offset + 64 + ent.zip_path.len() as u64 + ent.est_size >= (u32::MAX as u64) - 65536
            {
                continue;
            }

            let name_bytes = ent.zip_path.into_bytes();
            let local_offset = offset as u32;

            if ent.is_dir {
                let gpbf: u16 = 0x0800; // UTF-8
                let mut hdr = Vec::with_capacity(30 + name_bytes.len());
                hdr.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
                hdr.extend_from_slice(&20u16.to_le_bytes());
                hdr.extend_from_slice(&gpbf.to_le_bytes());
                hdr.extend_from_slice(&0u16.to_le_bytes());
                hdr.extend_from_slice(&dos_time.to_le_bytes());
                hdr.extend_from_slice(&dos_date.to_le_bytes());
                hdr.extend_from_slice(&0u32.to_le_bytes());
                hdr.extend_from_slice(&0u32.to_le_bytes());
                hdr.extend_from_slice(&0u32.to_le_bytes());
                hdr.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
                hdr.extend_from_slice(&0u16.to_le_bytes());
                hdr.extend_from_slice(&name_bytes);

                if writer.write_all(&hdr).await.is_err() {
                    return;
                }
                offset += hdr.len() as u64;
                records.push(CdRecord {
                    name: name_bytes,
                    crc: 0,
                    size: 0,
                    offset: local_offset,
                    is_dir: true,
                    gpbf,
                });
                continue;
            }

            let Ok(mut f) = tokio::fs::File::open(&ent.disk_path).await else {
                continue;
            };

            let gpbf: u16 = 0x0808; // Bit 3 (Data Descriptor) + Bit 11 (UTF-8)
            let mut hdr = Vec::with_capacity(30 + name_bytes.len());
            hdr.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            hdr.extend_from_slice(&20u16.to_le_bytes());
            hdr.extend_from_slice(&gpbf.to_le_bytes());
            hdr.extend_from_slice(&0u16.to_le_bytes()); // Stored
            hdr.extend_from_slice(&dos_time.to_le_bytes());
            hdr.extend_from_slice(&dos_date.to_le_bytes());
            hdr.extend_from_slice(&0u32.to_le_bytes()); // CRC in Data Descriptor
            hdr.extend_from_slice(&0u32.to_le_bytes()); // Comp size in Data Descriptor
            hdr.extend_from_slice(&0u32.to_le_bytes()); // Uncomp size in Data Descriptor
            hdr.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            hdr.extend_from_slice(&0u16.to_le_bytes());
            hdr.extend_from_slice(&name_bytes);

            if writer.write_all(&hdr).await.is_err() {
                return;
            }
            offset += hdr.len() as u64;

            let mut crc: u32 = 0xFFFF_FFFF;
            let mut written: u64 = 0;

            loop {
                match f.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        for &b in &buf[..n] {
                            crc = table[((crc ^ (b as u32)) & 0xFF) as usize] ^ (crc >> 8);
                        }
                        if writer.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                        written += n as u64;
                        offset += n as u64;
                    }
                    Err(_) => return,
                }
            }

            let final_crc = !crc;
            let size32 = written as u32;

            // 16-byte Data Descriptor
            let mut dd = [0u8; 16];
            dd[0..4].copy_from_slice(&0x0807_4b50u32.to_le_bytes());
            dd[4..8].copy_from_slice(&final_crc.to_le_bytes());
            dd[8..12].copy_from_slice(&size32.to_le_bytes());
            dd[12..16].copy_from_slice(&size32.to_le_bytes());
            if writer.write_all(&dd).await.is_err() {
                return;
            }
            offset += 16;

            records.push(CdRecord {
                name: name_bytes,
                crc: final_crc,
                size: size32,
                offset: local_offset,
                is_dir: false,
                gpbf,
            });
        }

        let cd_offset = offset as u32;
        let mut cd_size: u32 = 0;

        for rec in &records {
            let mut cd = Vec::with_capacity(46 + rec.name.len());
            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&rec.gpbf.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&dos_time.to_le_bytes());
            cd.extend_from_slice(&dos_date.to_le_bytes());
            cd.extend_from_slice(&rec.crc.to_le_bytes());
            cd.extend_from_slice(&rec.size.to_le_bytes());
            cd.extend_from_slice(&rec.size.to_le_bytes());
            cd.extend_from_slice(&(rec.name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            let ext_attr: u32 = if rec.is_dir { 0x10 } else { 0x20 };
            cd.extend_from_slice(&ext_attr.to_le_bytes());
            cd.extend_from_slice(&rec.offset.to_le_bytes());
            cd.extend_from_slice(&rec.name);

            if writer.write_all(&cd).await.is_err() {
                return;
            }
            cd_size += cd.len() as u32;
        }

        let count = records.len().min(u16::MAX as usize) as u16;
        let mut eocd = Vec::with_capacity(22);
        eocd.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&count.to_le_bytes());
        eocd.extend_from_slice(&count.to_le_bytes());
        eocd.extend_from_slice(&cd_size.to_le_bytes());
        eocd.extend_from_slice(&cd_offset.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());

        let _ = writer.write_all(&eocd).await;
        let _ = writer.shutdown().await;
    });

    reader
}

