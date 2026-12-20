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
    DEVICE_SEEK_PENALTY_DESCRIPTOR, IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery,
    STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_ID, STORAGE_PROPERTY_QUERY,
    STORAGE_TEMPERATURE_DATA_DESCRIPTOR, StorageDeviceProperty, StorageDeviceSeekPenaltyProperty,
    StorageDeviceTemperatureProperty, VOLUME_DISK_EXTENTS,
};
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows::Win32::System::IO::DeviceIoControl;

const DRIVE_FIXED: u32 = 3;
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;
const STORAGE_DEVICE_TRIM_PROPERTY_ID: i32 = 8;
const BUS_TYPE_NVME: i32 = 17;

#[repr(C)]
#[derive(Default)]
struct DeviceTrimDescriptorRaw {
    version: u32,
    size: u32,
    trim_enabled: u8,
}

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

    pub fn is_physical(&self) -> bool {
        self.physical_disk_index != u32::MAX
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

/// Usa un buffer de 4 KB para soportar volúmenes con múltiples extensiones (discos dinámicos/extendidos).
fn query_physical_index(letter: char) -> Option<u32> {
    let handle = open_device_metadata(&format!(r"\\.\{}:", letter))?;
    let mut buf = vec![0u8; 4096];
    let mut bytes = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            None,
            0,
            Some(buf.as_mut_ptr() as *mut c_void),
            buf.len() as u32,
            Some(&mut bytes),
            None,
        )
        .is_ok()
    };
    unsafe { let _ = CloseHandle(handle); }
    if !ok || (bytes as usize) < size_of::<VOLUME_DISK_EXTENTS>() {
        return None;
    }
    let extents = unsafe { &*(buf.as_ptr() as *const VOLUME_DISK_EXTENTS) };
    (extents.NumberOfDiskExtents >= 1).then_some(extents.Extents[0].DiskNumber)
}

fn model_looks_like_ssd(model: &str) -> bool {
    let up = model.to_ascii_uppercase();
    const SSD_PATTERNS: &[&str] = &[
        "WDS", "WD_BLACK SN", "WD BLUE SN", "WD GREEN", "SSD", "NVME",
        "KINGSTON SA", "KINGSTON SNV", "KC3000", "A400", "A2000",
        "SAMSUNG 8", "SAMSUNG 9", "EVO", "QVO", "MZ-",
        "CRUCIAL", "CT120", "CT240", "CT250", "CT480", "CT500", "CT1000", "CT2000", "BX500", "MX500",
        "ADATA SU", "XPG", "SANDISK", "LEXAR", "SABRENT", "KIOXIA",
        "PATRIOT", "TEAM T253", "GIGABYTE GP", "SOLIDIGM", "PNY CS", "NETAC", "HIKVISION", "EMTEC",
    ];
    SSD_PATTERNS.iter().any(|p| up.contains(p))
}

fn model_looks_like_hdd(model: &str) -> bool {
    let up = model.to_ascii_uppercase();
    const HDD_PATTERNS: &[&str] = &[
        "DT01ACA", "HDWD", "MQ01", "MQ04", "MG0",
        "ST1000", "ST2000", "ST3000", "ST4000", "ST5000", "ST6000", "ST8000", "ST500DM",
        "BARRACUDA", "IRONWOLF", "SKYHAWK",
        "WDC WD1", "WDC WD2", "WDC WD3", "WDC WD4", "WDC WD5", "WDC WD6", "WDC WD8",
        "WD10EZ", "WD20EZ", "WD30EZ", "WD40EZ", "WD10SPZX", "WD20SPZX", "WD10JPVX",
        "HGST", "HITACHI", "HUS72", "HTS54", "HTS72", "HDD",
    ];
    HDD_PATTERNS.iter().any(|p| up.contains(p))
}

fn query_disk_model_and_type(disk_index: u32) -> (String, bool) {
    let Some(handle) = open_device_metadata(&format!(r"\\.\PhysicalDrive{}", disk_index)) else {
        return (format!("Disco #{}", disk_index), false);
    };

    // 1. Seek Penalty
    let q_pen = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceSeekPenaltyProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut pen = DEVICE_SEEK_PENALTY_DESCRIPTOR::default();
    let mut bytes_pen = 0u32;
    let ok_pen = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(&q_pen as *const _ as *const c_void),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(&mut pen as *mut _ as *mut c_void),
            size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32,
            Some(&mut bytes_pen),
            None,
        )
        .is_ok()
    };

    // 2. TRIM descriptor
    let q_trim = STORAGE_PROPERTY_QUERY {
        PropertyId: STORAGE_PROPERTY_ID(STORAGE_DEVICE_TRIM_PROPERTY_ID),
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut trim = DeviceTrimDescriptorRaw::default();
    let mut bytes_trim = 0u32;
    let ok_trim = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(&q_trim as *const _ as *const c_void),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(&mut trim as *mut _ as *mut c_void),
            size_of::<DeviceTrimDescriptorRaw>() as u32,
            Some(&mut bytes_trim),
            None,
        )
        .is_ok()
    };

    // 3. Descriptor del dispositivo (modelo + BusType)
    let q_desc = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut buf = vec![0u8; 1024];
    let mut bytes_desc = 0u32;
    let ok_desc = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(&q_desc as *const _ as *const c_void),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(buf.as_mut_ptr() as *mut c_void),
            buf.len() as u32,
            Some(&mut bytes_desc),
            None,
        )
        .is_ok()
    };
    unsafe { let _ = CloseHandle(handle); }

    let (final_name, bus_type) = if ok_desc && (bytes_desc as usize) >= size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        let desc = unsafe { &*(buf.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
        let vendor = read_cstr_at(&buf, desc.VendorIdOffset);
        let product = read_cstr_at(&buf, desc.ProductIdOffset);
        let model = format!("{} {}", vendor, product).trim().to_string();
        let name = if model.is_empty() {
            format!("Disco #{}", disk_index)
        } else {
            model
        };
        (name, desc.BusType.0)
    } else {
        (format!("Disco #{}", disk_index), 0)
    };

    let valid_pen = ok_pen && (bytes_pen as usize) >= size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>();
    let valid_trim = ok_trim
        && (bytes_trim as usize) >= size_of::<DeviceTrimDescriptorRaw>()
        && (trim.size as usize) >= size_of::<DeviceTrimDescriptorRaw>();

    // Orden de prioridad estricto:
    // 1. NVMe o modelo SSD conocido (ej. WDC WDS120G2G0B) -> siempre SSD
    // 2. Modelo HDD conocido (ej. TOSHIBA DT01ACA1) -> siempre HDD
    // 3. SeekPenalty de Windows -> HDD si true
    // 4. TRIM deshabilitado en descriptor válido -> HDD
    let is_hdd = if bus_type == BUS_TYPE_NVME || model_looks_like_ssd(&final_name) {
        false
    } else if model_looks_like_hdd(&final_name) {
        true
    } else if valid_pen && pen.IncursSeekPenalty.as_bool() {
        true
    } else {
        valid_trim && trim.trim_enabled == 0
    };

    (final_name, is_hdd)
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

        let (disk_idx, model, is_hdd) = match query_physical_index(letter) {
            Some(idx) => {
                let (m, hdd) = query_disk_model_and_type(idx);
                (idx, m, hdd)
            }
            None => (u32::MAX, format!("Volumen {}:", letter), true),
        };

        volumes.push(VolumeDiskInfo {
            letter,
            physical_disk_index: disk_idx,
            model,
            total_bytes: total,
            free_bytes: free_avail,
            is_hdd,
        });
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
    if disk_index == u32::MAX {
        return None;
    }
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
