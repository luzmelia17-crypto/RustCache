use std::ffi::c_void;
use std::mem::size_of;
use std::path::PathBuf;
use windows::core::HSTRING;
use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Ioctl::{
    DEVICE_SEEK_PENALTY_DESCRIPTOR, IOCTL_STORAGE_QUERY_PROPERTY,
    PropertyStandardQuery, STORAGE_DEVICE_DESCRIPTOR,
    STORAGE_PROPERTY_QUERY, STORAGE_TEMPERATURE_DATA_DESCRIPTOR, StorageDeviceProperty,
    StorageDeviceSeekPenaltyProperty, StorageDeviceTemperatureProperty, VOLUME_DISK_EXTENTS,
};
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows::Win32::System::IO::DeviceIoControl;

const DRIVE_FIXED: u32 = 3;
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;

#[derive(Debug, Clone)]
pub struct VolumeDiskInfo {
    pub letter: char,
    pub physical_disk_index: u32,
    pub model: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub is_hdd: bool,
}

impl VolumeDiskInfo {
    pub fn total_gb(&self) -> f64 {
        self.total_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
    }

    pub fn free_gb(&self) -> f64 {
        self.free_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
    }

    /// Calcula automáticamente un archivo de caché seguro dejando 20% del disco libre (tope 128 GB).
    pub fn recommended_cache_bytes(&self) -> u64 {
        let min_free_reserve = (self.total_bytes as f64 * 0.20) as u64;
        let usable = self.free_bytes.saturating_sub(min_free_reserve);
        let cap = 128 * 1024 * 1024 * 1024u64;
        let target = usable.min(cap);
        let align = 256 * 1024 * 1024u64;
        (target / align) * align
    }

    pub fn max_safe_cache_bytes(&self) -> u64 {
        let min_free = (self.total_bytes as f64 * 0.15) as u64;
        let usable = self.free_bytes.saturating_sub(min_free);
        let align = 256 * 1024 * 1024u64;
        (usable / align) * align
    }
}

fn read_cstr_at(buf: &[u8], offset: u32) -> String {
    let start = offset as usize;
    if start == 0 || start >= buf.len() {
        return String::new();
    }
    let end = buf[start..]
        .iter()
        .position(|&b| b == 0)
        .map(|p| start + p)
        .unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[start..end]).trim().to_string()
}

fn open_device_metadata(path: &str) -> Option<HANDLE> {
    let h = unsafe {
        CreateFileW(
            &HSTRING::from(path),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            HANDLE::default(),
        )
    }
    .ok()?;
    (h != INVALID_HANDLE_VALUE).then_some(h)
}

fn query_physical_index(letter: char) -> Option<u32> {
    let handle = open_device_metadata(&format!(r"\\.\{}:", letter))?;
    let mut extents = VOLUME_DISK_EXTENTS::default();
    let mut bytes = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            None,
            0,
            Some(&mut extents as *mut _ as *mut c_void),
            size_of::<VOLUME_DISK_EXTENTS>() as u32,
            Some(&mut bytes),
            None,
        )
        .is_ok()
    };
    unsafe { let _ = CloseHandle(handle); }
    (ok && extents.NumberOfDiskExtents >= 1).then_some(extents.Extents[0].DiskNumber)
}

fn query_disk_model_and_type(disk_index: u32) -> Option<(String, bool)> {
    let handle = open_device_metadata(&format!(r"\\.\PhysicalDrive{}", disk_index))?;

    let q_pen = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceSeekPenaltyProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut pen = DEVICE_SEEK_PENALTY_DESCRIPTOR::default();
    let mut bytes = 0u32;
    let ok_pen = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(&q_pen as *const _ as *const c_void),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(&mut pen as *mut _ as *mut c_void),
            size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32,
            Some(&mut bytes),
            None,
        )
        .is_ok()
    };

    let q_desc = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut buf = vec![0u8; 1024];
    let _ = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(&q_desc as *const _ as *const c_void),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(buf.as_mut_ptr() as *mut c_void),
            buf.len() as u32,
            Some(&mut bytes),
            None,
        )
    };
    unsafe { let _ = CloseHandle(handle); }

    if !ok_pen {
        return None;
    }

    let desc = unsafe { &*(buf.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
    let vendor = read_cstr_at(&buf, desc.VendorIdOffset);
    let product = read_cstr_at(&buf, desc.ProductIdOffset);
    let model = format!("{} {}", vendor, product).trim().to_string();
    let final_name = if model.is_empty() {
        format!("Disco #{}", disk_index)
    } else {
        model
    };
    Some((final_name, pen.IncursSeekPenalty.as_bool()))
}

pub fn scan_volumes() -> (Vec<VolumeDiskInfo>, Vec<char>) {
    let mask = unsafe { GetLogicalDrives() };
    let mut volumes = Vec::new();
    let mut free_letters = Vec::new();

    for i in 0..26u32 {
        let letter = (b'A' + i as u8) as char;
        if (mask & (1 << i)) == 0 {
            if letter >= 'D' {
                free_letters.push(letter);
            }
            continue;
        }

        let root = HSTRING::from(format!("{}:\\", letter));
        if unsafe { GetDriveTypeW(&root) } != DRIVE_FIXED {
            continue;
        }

        let mut free_avail = 0u64;
        let mut total = 0u64;
        let mut total_free = 0u64;
        let space_ok = unsafe {
            GetDiskFreeSpaceExW(
                &root,
                Some(&mut free_avail),
                Some(&mut total),
                Some(&mut total_free),
            )
            .is_ok()
        };
        if !space_ok || total == 0 {
            continue;
        }

        if let Some(disk_idx) = query_physical_index(letter) {
            if let Some((model, is_hdd)) = query_disk_model_and_type(disk_idx) {
                volumes.push(VolumeDiskInfo {
                    letter,
                    physical_disk_index: disk_idx,
                    model,
                    total_bytes: total,
                    free_bytes: free_avail,
                    is_hdd,
                });
            }
        }
    }

    (volumes, free_letters)
}

pub fn discover_game_libraries(hdd_letter: char) -> Vec<String> {
    const CANDIDATES: &[&str] = &[
        "SteamLibrary",
        "SteamLibrary\\steamapps\\common",
        "Steam\\steamapps\\common",
        "Games",
        "Juegos",
        "Epic Games",
        "XboxGames",
        "GOG Games",
        "Origin Games",
        "EA Games",
        "Ubisoft Game Launcher\\games",
    ];
    let mut found = Vec::new();
    for rel in CANDIDATES {
        let p = PathBuf::from(format!("{}:\\{}", hdd_letter, rel));
        if p.is_dir() {
            found.push((*rel).to_string());
        }
    }
    found
}

pub fn read_ssd_temperature_c(disk_index: u32) -> Option<i16> {
    let handle = open_device_metadata(&format!(r"\\.\PhysicalDrive{}", disk_index))?;
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceTemperatureProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut out = STORAGE_TEMPERATURE_DATA_DESCRIPTOR::default();
    let mut bytes = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(&query as *const _ as *const c_void),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(&mut out as *mut _ as *mut c_void),
            size_of::<STORAGE_TEMPERATURE_DATA_DESCRIPTOR>() as u32,
            Some(&mut bytes),
            None,
        )
        .is_ok()
    };
    unsafe { let _ = CloseHandle(handle); }
    (ok && out.InfoCount > 0).then_some(out.TemperatureInfo[0].Temperature)
}

pub fn query_system_ram() -> (f32, u64) {
    let mut mem = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    if unsafe { GlobalMemoryStatusEx(&mut mem) }.is_ok() && mem.ullTotalPhys > 0 {
        let pct = (mem.ullAvailPhys as f64 / mem.ullTotalPhys as f64 * 100.0) as f32;
        return (pct, mem.ullAvailPhys);
    }
    (50.0, 4 * 1024 * 1024 * 1024)
}
