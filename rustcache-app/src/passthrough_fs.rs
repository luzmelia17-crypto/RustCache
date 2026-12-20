use crate::config::{get_foreground_process_path, is_running_on_battery};
use crate::disks::{query_system_ram, read_ssd_temperature_c};
use cache_core::ssd_store::SsdBackingStore;
use cache_core::{
    compute_file_fingerprint, fnv1a_64, BlockKey, CacheTelemetry, GameCacheStat, LookupOutcome,
    PromotionReservation, ShardedCache, CACHE_BLOCK_SIZE,
};
use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender, SyncSender};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use windows::core::HSTRING;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_DIR_NOT_EMPTY, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
    ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED,
};
use windows::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, FILE_ATTRIBUTE_DIRECTORY, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use winfsp::filesystem::{
    DirBuffer, DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo,
    WideNameInfo,
};
use winfsp::host::{FileSystemHost, VolumeParams};
use winfsp::{FspError, Result as FspResult, U16CStr, U16CString};

const MAX_SEQ_CACHE_BYTES: usize = 512 * 1024;
const INSTALLER_GUARD_WRITE_THRESHOLD: u64 = 32 * 1024 * 1024;
const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(300);

// Permisos Win32 exactos para `OpenOptionsExt::access_mode`
const ACCESS_FILE_READ_DATA: u32 = 0x0000_0001;
const ACCESS_FILE_WRITE_DATA: u32 = 0x0000_0002;
const ACCESS_FILE_APPEND_DATA: u32 = 0x0000_0004;
const ACCESS_FILE_READ_EA: u32 = 0x0000_0008;
const ACCESS_FILE_WRITE_EA: u32 = 0x0000_0010;
const ACCESS_FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
const ACCESS_FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
const ACCESS_DELETE: u32 = 0x0001_0000;
const ACCESS_READ_CONTROL: u32 = 0x0002_0000;
const ACCESS_SYNCHRONIZE: u32 = 0x0010_0000;

const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;

const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
const GROUP_SECURITY_INFORMATION: u32 = 0x0000_0002;
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;

const FILE_RENAME_INFO_CLASS: u32 = 3;
const FILE_DISPOSITION_INFO_CLASS: u32 = 4;
const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
const STATUS_BUFFER_OVERFLOW_NT: i32 = 0x8000_0005u32 as i32;

// Atributos válidos que se pueden pasar en CreateFileW / SetFileAttributesW
const VALID_CREATE_ATTRS_MASK: u32 = 0x0000_0001 // READONLY
    | 0x0000_0002 // HIDDEN
    | 0x0000_0004 // SYSTEM
    | 0x0000_0020 // ARCHIVE
    | 0x0000_0080 // NORMAL
    | 0x0000_0100; // TEMPORARY

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct FileTimeRaw {
    low: u32,
    high: u32,
}

#[repr(C)]
#[derive(Default)]
struct ByHandleFileInformation {
    file_attributes: u32,
    creation_time: FileTimeRaw,
    last_access_time: FileTimeRaw,
    last_write_time: FileTimeRaw,
    volume_serial_number: u32,
    file_size_high: u32,
    file_size_low: u32,
    number_of_links: u32,
    file_index_high: u32,
    file_index_low: u32,
}

#[repr(C)]
struct FileDispositionInfoRaw {
    delete_file: u8,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLastError() -> u32;
    fn GetFileInformationByHandle(hfile: *mut c_void, info: *mut ByHandleFileInformation) -> i32;
    fn SetFileAttributesW(filename: *const u16, attributes: u32) -> i32;
    fn SetFileTime(
        hfile: *mut c_void,
        creation: *const FileTimeRaw,
        last_access: *const FileTimeRaw,
        last_write: *const FileTimeRaw,
    ) -> i32;
    fn SetFileInformationByHandle(
        hfile: *mut c_void,
        info_class: u32,
        info: *const c_void,
        buffer_size: u32,
    ) -> i32;
    fn MoveFileExW(existing: *const u16, new_name: *const u16, flags: u32) -> i32;
    fn GetVolumeInformationW(
        root_path_name: *const u16,
        volume_name_buffer: *mut u16,
        volume_name_size: u32,
        volume_serial_number: *mut u32,
        max_component_length: *mut u32,
        file_system_flags: *mut u32,
        file_system_name_buffer: *mut u16,
        file_system_name_size: u32,
    ) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn GetFileSecurityW(
        filename: *const u16,
        requested_info: u32,
        sd: *mut c_void,
        length: u32,
        length_needed: *mut u32,
    ) -> i32;
}

const FILE_PERSISTENT_ACLS_FLAG: u32 = 0x0000_0008;

fn to_wide_null_path(p: &Path) -> Vec<u16> {
    p.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn u64_to_filetime(v: u64) -> FileTimeRaw {
    FileTimeRaw {
        low: v as u32,
        high: (v >> 32) as u32,
    }
}

/// Detecta si el volumen HDD subyacente soporta ACLs persistentes (NTFS sí, exFAT/FAT32 no).
fn volume_supports_acls(hdd_root: &Path) -> bool {
    let s = hdd_root.to_string_lossy();
    let root = if s.len() >= 2 && s.as_bytes()[1] == b':' {
        format!("{}:\\", &s[..1])
    } else {
        return true;
    };
    let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
    let mut fs_flags = 0u32;
    let ok = unsafe {
        GetVolumeInformationW(
            wide.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut fs_flags,
            std::ptr::null_mut(),
            0,
        )
    };
    ok != 0 && (fs_flags & FILE_PERSISTENT_ACLS_FLAG) != 0
}

/// Consulta el descriptor de seguridad real devolviendo STATUS_BUFFER_OVERFLOW si el buffer es chico
/// y tolerando volúmenes sin ACL (exFAT).
fn query_file_security_descriptor(path: &Path, out_sd: Option<&mut [c_void]>) -> FspResult<u64> {
    let wide = to_wide_null_path(path);
    let req = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut needed = 0u32;

    match out_sd {
        Some(buf) => {
            let ok = unsafe {
                GetFileSecurityW(
                    wide.as_ptr(),
                    req,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut needed,
                )
            };
            if ok != 0 {
                Ok(needed as u64)
            } else {
                let err = unsafe { GetLastError() };
                if err == ERROR_INSUFFICIENT_BUFFER.0 || needed as usize > buf.len() {
                    Err(FspError::NTSTATUS(STATUS_BUFFER_OVERFLOW_NT))
                } else if err == ERROR_NOT_SUPPORTED.0 || err == ERROR_INVALID_FUNCTION.0 {
                    Ok(0) // Volúmenes exFAT/FAT32 sin ACL
                } else {
                    Err(FspError::WIN32(err))
                }
            }
        }
        None => {
            let ok = unsafe {
                GetFileSecurityW(wide.as_ptr(), req, std::ptr::null_mut(), 0, &mut needed)
            };
            if ok != 0 || needed > 0 {
                Ok(needed as u64)
            } else {
                let err = unsafe { GetLastError() };
                if err == ERROR_INSUFFICIENT_BUFFER.0
                    || err == ERROR_NOT_SUPPORTED.0
                    || err == ERROR_INVALID_FUNCTION.0
                {
                    Ok(needed as u64)
                } else {
                    Err(FspError::WIN32(err))
                }
            }
        }
    }
}

/// Renombra un archivo abierto usando `SetFileInformationByHandle(FileRenameInfo)` (sin SHARING_VIOLATION).
/// Layout exacto de `FILE_RENAME_INFO` en x64:
///   0..1: ReplaceIfExists (u8)
///   1..8: padding
///   8..16: RootDirectory (HANDLE = 0)
///   16..20: FileNameLength (u32, bytes sin terminador nulo)
///   20.. : FileName (WCHAR[..])
fn rename_open_handle(file: &File, new_full_path: &Path, replace_if_exists: bool) -> Result<(), u32> {
    let wide_name: Vec<u16> = new_full_path.as_os_str().encode_wide().collect();
    let name_bytes = wide_name.len() * 2;
    let total_size = 20 + name_bytes + 2; // +2 para nulo final
    let mut buf = vec![0u8; total_size];

    buf[0] = u8::from(replace_if_exists);
    // bytes 8..16 = RootDirectory (0)
    buf[16..20].copy_from_slice(&(name_bytes as u32).to_le_bytes());
    for (i, ch) in wide_name.iter().enumerate() {
        let off = 20 + i * 2;
        buf[off..off + 2].copy_from_slice(&ch.to_le_bytes());
    }

    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle() as *mut c_void,
            FILE_RENAME_INFO_CLASS,
            buf.as_ptr() as *const c_void,
            buf.len() as u32,
        )
    };
    if ok != 0 {
        Ok(())
    } else {
        Err(unsafe { GetLastError() })
    }
}

/// Extrae el nombre de juego o carpeta principal de una ruta relativa del HDD.
pub fn extract_game_bucket(rel_path: &str) -> String {
    let cleaned = rel_path.trim_matches('\\');
    if cleaned.is_empty() {
        return "Raíz".into();
    }
    let parts: Vec<&str> = cleaned.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.len() >= 3
        && parts[0].eq_ignore_ascii_case("steamapps")
        && parts[1].eq_ignore_ascii_case("common")
    {
        return parts[2].to_string();
    }
    if parts.len() >= 4
        && parts[1].eq_ignore_ascii_case("steamapps")
        && parts[2].eq_ignore_ascii_case("common")
    {
        return parts[3].to_string();
    }
    if parts.len() >= 2
        && (parts[0].eq_ignore_ascii_case("common")
            || parts[0].eq_ignore_ascii_case("games")
            || parts[0].eq_ignore_ascii_case("juegos")
            || parts[0].eq_ignore_ascii_case("epic games"))
    {
        return parts[1].to_string();
    }
    parts[0].to_string()
}

// ============================================================================
// Estado compartido por archivo y contadores atómicos lock-free por juego
// ============================================================================

pub struct SharedFileState {
    pub file_hash: AtomicU64,
    pub size: AtomicU64,
    pub dirty_written: AtomicBool,
}

#[derive(Default)]
pub struct GameCounterAtomics {
    pub blocks_promoted: AtomicU64,
    pub hits: AtomicU64,
    pub misses: AtomicU64,
}

pub struct MountRequest {
    pub ssd_cache_file: PathBuf,
    pub ssd_disk_index: u32,
    pub cache_bytes: u64,
    pub hdd_root: PathBuf,
    pub mount_target: String,
    pub enable_read_ahead: bool,
    pub enable_installer_guard: bool,
    pub enable_lz4: bool,
    pub enable_game_mode: bool,
    pub silent_battery_mode: bool,
    pub pinned_games: Vec<String>,
}

struct PromoteJob {
    reservation: PromotionReservation,
    key: BlockKey,
    game_counter: Arc<GameCounterAtomics>,
    data: Box<[u8; CACHE_BLOCK_SIZE as usize]>,
}

struct ReadAheadJob {
    file: Arc<File>,
    file_hash: u64,
    file_size: u64,
    start_block: u64,
}

struct WriteBurstTracker {
    window_start: Instant,
    bytes_in_window: u64,
    guard_until: Option<Instant>,
}

impl WriteBurstTracker {
    fn new() -> Self {
        Self {
            window_start: Instant::now(),
            bytes_in_window: 0,
            guard_until: None,
        }
    }

    fn record_write(&mut self, bytes: u64) {
        let now = Instant::now();
        if now.duration_since(self.window_start) >= Duration::from_secs(5) {
            self.window_start = now;
            self.bytes_in_window = 0;
        }
        self.bytes_in_window = self.bytes_in_window.saturating_add(bytes);
        if self.bytes_in_window >= INSTALLER_GUARD_WRITE_THRESHOLD {
            self.guard_until = Some(now + Duration::from_secs(15));
        }
    }

    fn is_guard_active(&self) -> bool {
        self.guard_until
            .map(|until| Instant::now() < until)
            .unwrap_or(false)
    }
}

struct ThroughputTracker {
    last_sample: Instant,
    last_fast_bytes: u64,
    last_hdd_bytes: u64,
    fast_mb_s: f32,
    hdd_mb_s: f32,
}

impl ThroughputTracker {
    fn new() -> Self {
        Self {
            last_sample: Instant::now(),
            last_fast_bytes: 0,
            last_hdd_bytes: 0,
            fast_mb_s: 0.0,
            hdd_mb_s: 0.0,
        }
    }

    fn update(&mut self, cur_fast: u64, cur_hdd: u64) -> (f32, f32) {
        let now = Instant::now();
        let dt = now.duration_since(self.last_sample).as_secs_f32();
        if dt >= 0.5 {
            let dfast = cur_fast.saturating_sub(self.last_fast_bytes) as f32;
            let dhdd = cur_hdd.saturating_sub(self.last_hdd_bytes) as f32;
            self.fast_mb_s = dfast / (1024.0 * 1024.0) / dt;
            self.hdd_mb_s = dhdd / (1024.0 * 1024.0) / dt;
            self.last_fast_bytes = cur_fast;
            self.last_hdd_bytes = cur_hdd;
            self.last_sample = now;
        }
        (self.fast_mb_s, self.hdd_mb_s)
    }
}

#[derive(Clone, Debug, Default)]
pub struct PreWarmProgress {
    pub running: bool,
    pub game_name: String,
    pub blocks_loaded: u64,
    pub blocks_target: u64,
    pub status_text: String,
}

pub struct CacheRuntime {
    pub engine: Arc<ShardedCache>,
    pub ssd_store: Arc<SsdBackingStore>,
    pub hdd_root: PathBuf,
    pub mount_target_lower: String,
    pub promotions_enabled: AtomicBool,
    pub clearing_in_progress: AtomicBool,
    pub read_ahead_enabled: AtomicBool,
    pub installer_guard_enabled: AtomicBool,
    pub lz4_enabled: AtomicBool,
    pub game_mode_enabled: AtomicBool,
    pub silent_battery_manual: AtomicBool,
    pub on_battery_detected: AtomicBool,
    pub stop_flag: AtomicBool,
    pub ssd_disk_index: u32,
    pub ssd_temp_c: Mutex<Option<i16>>,
    pub ram_free_pct: Mutex<f32>,
    pub pinned_games: RwLock<Vec<String>>,
    pub auto_active_game: RwLock<Option<String>>,
    pub bytes_served_fast: AtomicU64,
    pub bytes_served_hdd: AtomicU64,
    pub read_ahead_prefetched: AtomicU64,
    pub checkpoint_count: AtomicU64,
    pub prewarm_progress: Mutex<PreWarmProgress>,
    /// Exclusión mutua entre checkpointing A/B, vaciado manual y cierre limpio.
    persist_lock: Mutex<()>,
    /// Contadores atómicos lock-free por carpeta de juego (solo se consulta al abrir el archivo).
    game_stats: RwLock<HashMap<String, Arc<GameCounterAtomics>>>,
    /// Estado compartido (hash, tamaño, dirty) entre todos los handles abiertos del mismo archivo.
    open_file_states: Mutex<HashMap<String, Weak<SharedFileState>>>,
    write_burst: Mutex<WriteBurstTracker>,
    throughput: Mutex<ThroughputTracker>,
    promoter_tx: Mutex<Option<SyncSender<PromoteJob>>>,
    read_ahead_tx: Mutex<Option<SyncSender<ReadAheadJob>>>,
}

impl CacheRuntime {
    fn get_or_create_game_counter(&self, bucket: &str) -> Arc<GameCounterAtomics> {
        if let Ok(map) = self.game_stats.read() {
            if let Some(existing) = map.get(bucket) {
                return Arc::clone(existing);
            }
        }
        let mut map = self.game_stats.write().unwrap();
        Arc::clone(
            map.entry(bucket.to_string())
                .or_insert_with(|| Arc::new(GameCounterAtomics::default())),
        )
    }

    fn get_or_create_file_state(
        &self,
        rel_lower: &str,
        initial_hash: u64,
        current_size: u64,
        mark_dirty: bool,
    ) -> Arc<SharedFileState> {
        let mut map = self.open_file_states.lock().unwrap();
        if let Some(weak) = map.get(rel_lower) {
            if let Some(existing) = weak.upgrade() {
                existing.size.store(current_size, Ordering::Release);
                if mark_dirty {
                    existing.dirty_written.store(true, Ordering::Release);
                }
                return existing;
            }
        }
        let arc = Arc::new(SharedFileState {
            file_hash: AtomicU64::new(initial_hash),
            size: AtomicU64::new(current_size),
            dirty_written: AtomicBool::new(mark_dirty),
        });
        map.insert(rel_lower.to_string(), Arc::downgrade(&arc));
        if map.len() > 4096 {
            map.retain(|_, w| w.strong_count() > 0);
        }
        arc
    }

    fn move_file_state_key(&self, old_rel_lower: &str, new_rel_lower: &str, is_dir: bool) {
        let mut map = self.open_file_states.lock().unwrap();
        if let Some(weak) = map.remove(old_rel_lower) {
            if let Some(st) = weak.upgrade() {
                let old_h = st.file_hash.load(Ordering::Acquire);
                self.engine.invalidate_entire_file(old_h);
                let new_h = fnv1a_64(new_rel_lower.as_bytes());
                st.file_hash.store(new_h, Ordering::Release);
                st.dirty_written.store(true, Ordering::Release);
                map.insert(new_rel_lower.to_string(), Arc::downgrade(&st));
            }
        }
        // Si se renombró una carpeta, invalidar todos los hijos abiertos bajo ese prefijo
        if is_dir {
            let prefix = format!("{}\\", old_rel_lower.trim_end_matches('\\'));
            let affected: Vec<String> = map
                .keys()
                .filter(|k| k.starts_with(&prefix))
                .cloned()
                .collect();
            for k in affected {
                if let Some(weak) = map.remove(&k) {
                    if let Some(st) = weak.upgrade() {
                        let old_h = st.file_hash.load(Ordering::Acquire);
                        self.engine.invalidate_entire_file(old_h);
                        st.dirty_written.store(true, Ordering::Release);
                    }
                }
            }
        }
    }

    pub fn is_silent_battery_active(&self) -> bool {
        self.silent_battery_manual.load(Ordering::Relaxed)
            || self.on_battery_detected.load(Ordering::Relaxed)
    }

    pub fn is_path_prioritized(&self, rel_lower: &str) -> bool {
        if let Ok(guard) = self.pinned_games.read() {
            if guard.iter().any(|p| rel_lower.contains(p)) {
                return true;
            }
        }
        if self.game_mode_enabled.load(Ordering::Relaxed) {
            if let Ok(active) = self.auto_active_game.read() {
                if let Some(ref game) = *active {
                    if rel_lower.contains(game) {
                        return true;
                    }
                }
            }
        }
        false
    }

    pub fn update_pinned_games(&self, list: Vec<String>) {
        if let Ok(mut guard) = self.pinned_games.write() {
            *guard = list
                .into_iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
        }
    }

    /// Vaciado seguro con exclusión mutua frente al checkpoint A/B del hilo monitor.
    pub fn clear_cache_safely(&self) {
        let _persist_guard = self.persist_lock.lock().unwrap();
        self.clearing_in_progress.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_millis(600);
        while self.engine.active_pins_total() > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        self.engine.clear_all();
        if let Ok(mut g) = self.game_stats.write() {
            g.clear();
        }
        let _ = self.ssd_store.reset_both_superblocks();
        self.clearing_in_progress.store(false, Ordering::SeqCst);
    }

    pub fn snapshot_telemetry(&self) -> CacheTelemetry {
        let st = self.engine.aggregate_stats();
        let fast_b = self.bytes_served_fast.load(Ordering::Relaxed);
        let hdd_b = self.bytes_served_hdd.load(Ordering::Relaxed);
        let (fast_mb_s, hdd_mb_s) = self.throughput.lock().unwrap().update(fast_b, hdd_b);
        let guard_active = self.installer_guard_enabled.load(Ordering::Relaxed)
            && self.write_burst.lock().unwrap().is_guard_active();
        let active_game = self.auto_active_game.read().unwrap().clone();
        let pins = self.pinned_games.read().unwrap().clone();

        let mut top_games: Vec<GameCacheStat> = self
            .game_stats
            .read()
            .unwrap()
            .iter()
            .map(|(name, c)| {
                let lower = name.to_ascii_lowercase();
                let promoted = c.blocks_promoted.load(Ordering::Relaxed);
                let hits = c.hits.load(Ordering::Relaxed);
                let misses = c.misses.load(Ordering::Relaxed);
                GameCacheStat {
                    game_name: name.clone(),
                    cached_mb: (promoted as f32 * 64.0) / 1024.0,
                    hits,
                    misses,
                    is_pinned: pins.iter().any(|p| lower.contains(p)),
                    is_active_game: active_game
                        .as_deref()
                        .map(|g| lower.contains(g))
                        .unwrap_or(false),
                }
            })
            .collect();
        top_games.sort_by(|a, b| {
            let sa = a.hits + (a.cached_mb as u64);
            let sb = b.hits + (b.cached_mb as u64);
            sb.cmp(&sa)
        });
        top_games.truncate(6);

        CacheTelemetry {
            active: !self.stop_flag.load(Ordering::Acquire),
            auto_evicting: st.total_slots > 0 && st.used_slots >= st.total_slots.saturating_sub(128),
            promotions_enabled: self.promotions_enabled.load(Ordering::Acquire),
            installer_guard_active: guard_active,
            silent_battery_active: self.is_silent_battery_active(),
            lz4_enabled: self.lz4_enabled.load(Ordering::Relaxed),
            active_game_name: active_game,
            ssd_temp_c: *self.ssd_temp_c.lock().unwrap(),
            ram_free_pct: *self.ram_free_pct.lock().unwrap(),
            l1_used_mb: st.l1_used_bytes as f32 / (1024.0 * 1024.0),
            l1_max_mb: st.l1_max_bytes as f32 / (1024.0 * 1024.0),
            total_slots: st.total_slots,
            used_slots: st.used_slots,
            l1_hits: st.l1_hits,
            l2_hits: st.l2_hits,
            cache_misses: st.misses,
            rejected_one_hit: st.rejected_one_hit,
            evictions_count: st.evictions,
            read_ahead_prefetched: self.read_ahead_prefetched.load(Ordering::Relaxed),
            bytes_logical_promoted: st.bytes_logical_promoted,
            bytes_physical_written_ssd: st.bytes_physical_written_ssd,
            bytes_saved_from_hdd: fast_b,
            fast_mb_per_sec: fast_mb_s,
            hdd_mb_per_sec: hdd_mb_s,
            checkpoint_count: self.checkpoint_count.load(Ordering::Relaxed),
            recovered_warm: self.ssd_store.recovered_warm,
            top_games,
        }
    }

    fn is_installer_guard_active(&self) -> bool {
        self.installer_guard_enabled.load(Ordering::Relaxed)
            && self.write_burst.lock().unwrap().is_guard_active()
    }

    fn try_enqueue_promote(&self, job: PromoteJob) -> bool {
        if let Ok(guard) = self.promoter_tx.lock() {
            if let Some(tx) = guard.as_ref() {
                return tx.try_send(job).is_ok();
            }
        }
        false
    }

    fn try_enqueue_read_ahead(&self, job: ReadAheadJob) {
        if let Ok(guard) = self.read_ahead_tx.lock() {
            if let Some(tx) = guard.as_ref() {
                let _ = tx.try_send(job);
            }
        }
    }

    pub fn start_prewarm_folder(self: &Arc<Self>, folder: PathBuf, budget_mb: u64) -> Result<(), String> {
        if !folder.starts_with(&self.hdd_root) {
            return Err(format!(
                "La carpeta a calentar debe estar dentro de '{}'.",
                self.hdd_root.display()
            ));
        }
        {
            let mut prog = self.prewarm_progress.lock().unwrap();
            if prog.running {
                return Err("Ya hay un calentamiento en progreso.".into());
            }
            let game_name = folder
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "Juego".into());
            *prog = PreWarmProgress {
                running: true,
                game_name,
                blocks_loaded: 0,
                blocks_target: (budget_mb * 1024 * 1024) / CACHE_BLOCK_SIZE,
                status_text: "Escaneando archivos críticos...".into(),
            };
        }

        let rt = Arc::clone(self);
        thread::spawn(move || {
            let max_blocks = (budget_mb * 1024 * 1024) / CACHE_BLOCK_SIZE;
            let mut priority_files: Vec<(u8, PathBuf, u64)> = Vec::new();
            let mut stack = vec![folder.clone()];

            while let Some(dir) = stack.pop() {
                if rt.stop_flag.load(Ordering::Acquire) {
                    break;
                }
                if let Ok(entries) = std::fs::read_dir(&dir) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if let Ok(meta) = entry.metadata() {
                            if meta.is_dir() {
                                stack.push(p);
                            } else if meta.file_size() >= CACHE_BLOCK_SIZE {
                                let ext = p
                                    .extension()
                                    .map(|e| e.to_string_lossy().to_ascii_lowercase())
                                    .unwrap_or_default();
                                let prio = match ext.as_str() {
                                    "exe" | "dll" | "cso" | "spv" | "bin" | "toc" | "idx" => 0,
                                    "pak" | "ba2" | "rpf" | "vpk" | "arc" | "forge" | "wad" => 1,
                                    _ => 2,
                                };
                                priority_files.push((prio, p, meta.file_size()));
                            }
                        }
                    }
                }
            }

            priority_files.sort_by_key(|(prio, _, sz)| (*prio, *sz));

            let mut loaded_blocks = 0u64;
            for (prio, path, size) in priority_files {
                if loaded_blocks >= max_blocks
                    || rt.stop_flag.load(Ordering::Acquire)
                    || rt.clearing_in_progress.load(Ordering::Acquire)
                {
                    break;
                }
                let Ok(rel) = path.strip_prefix(&rt.hdd_root) else {
                    continue;
                };
                let rel_str = rel.to_string_lossy().to_string();
                let rel_lower = rel_str.to_ascii_lowercase();
                let game_bucket = extract_game_bucket(&rel_str);
                let game_counter = rt.get_or_create_game_counter(&game_bucket);

                let Ok(file) = File::open(&path) else { continue };
                let Ok(meta) = file.metadata() else { continue };
                let file_hash = compute_file_fingerprint(&rel_lower, meta.file_size(), meta.last_write_time());

                let max_bytes_this_file = if prio == 0 { size } else { size.min(32 * 1024 * 1024) };
                let blocks_this_file = max_bytes_this_file / CACHE_BLOCK_SIZE;

                for blk in 0..blocks_this_file {
                    if loaded_blocks >= max_blocks || rt.stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let key = BlockKey {
                        file_hash,
                        block_idx: blk,
                    };
                    let Some(res) = rt.engine.try_acquire_promotion(key, true) else {
                        continue;
                    };

                    let mut buf: Box<[u8; CACHE_BLOCK_SIZE as usize]> =
                        vec![0u8; CACHE_BLOCK_SIZE as usize]
                            .into_boxed_slice()
                            .try_into()
                            .expect("tamaño exacto");

                    let off = blk * CACHE_BLOCK_SIZE;
                    if file
                        .seek_read(buf.as_mut_slice(), off)
                        .map(|n| n == CACHE_BLOCK_SIZE as usize)
                        .unwrap_or(false)
                    {
                        let use_lz4 = rt.lz4_enabled.load(Ordering::Relaxed);
                        let written = rt
                            .ssd_store
                            .write_slot_block(res.global_slot_idx, key, &buf, use_lz4)
                            .ok();
                        let ok = written.is_some();
                        rt.engine.commit_promotion(res, key, written, None);
                        if ok {
                            loaded_blocks += 1;
                            game_counter.blocks_promoted.fetch_add(1, Ordering::Relaxed);
                            if loaded_blocks % 32 == 0 {
                                let mut p = rt.prewarm_progress.lock().unwrap();
                                p.blocks_loaded = loaded_blocks;
                                p.status_text = format!(
                                    "Calentando {} ({:.0} MB cargados al SSD)...",
                                    p.game_name,
                                    (loaded_blocks as f64 * 64.0) / 1024.0
                                );
                            }
                        }
                    } else {
                        rt.engine.commit_promotion(res, key, None, None);
                        break;
                    }
                }
            }

            let mut p = rt.prewarm_progress.lock().unwrap();
            p.blocks_loaded = loaded_blocks;
            p.running = false;
            p.status_text = format!(
                "Pre-Warm completado: {:.0} MB de {} listos en tu SSD.",
                (loaded_blocks as f64 * 64.0) / 1024.0,
                p.game_name
            );
        });
        Ok(())
    }
}

struct ReadAheadState {
    last_block: u64,
    streak: u32,
}

pub struct OpenHandle {
    file: Arc<File>,
    full_path: RwLock<PathBuf>,
    rel_lower: RwLock<String>,
    game_bucket_lower: String,
    game_counter: Arc<GameCounterAtomics>,
    shared_state: Arc<SharedFileState>,
    is_dir: bool,
    is_pinned_game: bool,
    delete_on_close: AtomicBool,
    dir_buffer: DirBuffer,
    ra_state: Mutex<ReadAheadState>,
}

pub struct CachedPassthroughFs {
    hdd_root: PathBuf,
    runtime: Arc<CacheRuntime>,
}

impl CachedPassthroughFs {
    fn resolve_hdd_path(&self, winfsp_name: &U16CStr) -> (PathBuf, String) {
        let raw = winfsp_name.to_string_lossy();
        let trimmed = raw.trim_start_matches('\\');
        let full = if trimmed.is_empty() {
            self.hdd_root.clone()
        } else {
            self.hdd_root.join(trimmed)
        };
        (full, trimmed.to_ascii_lowercase())
    }

    fn fill_file_info_from_meta(meta: &std::fs::Metadata, index_number: u64, info: &mut FileInfo) {
        info.file_attributes = meta.file_attributes();
        info.file_size = meta.file_size();
        info.allocation_size = meta.file_size().div_ceil(4096) * 4096;
        info.creation_time = meta.creation_time();
        info.last_access_time = meta.last_access_time();
        info.last_write_time = meta.last_write_time();
        info.change_time = meta.last_write_time();
        info.index_number = index_number;
    }

    fn query_index_number(file: &File) -> u64 {
        let mut by_handle = ByHandleFileInformation::default();
        let ok = unsafe {
            GetFileInformationByHandle(file.as_raw_handle() as *mut c_void, &mut by_handle)
        };
        if ok != 0 {
            ((by_handle.file_index_high as u64) << 32) | (by_handle.file_index_low as u64)
        } else {
            0
        }
    }

    fn map_io_err(e: std::io::Error) -> FspError {
        if let Some(code) = e.raw_os_error() {
            return FspError::WIN32(code as u32);
        }
        match e.kind() {
            std::io::ErrorKind::NotFound => FspError::WIN32(ERROR_FILE_NOT_FOUND.0),
            std::io::ErrorKind::PermissionDenied => FspError::WIN32(ERROR_ACCESS_DENIED.0),
            _ => FspError::IO(e.kind()),
        }
    }
}

impl FileSystemContext for CachedPassthroughFs {
    type FileContext = OpenHandle;

    fn get_security_by_name(
        &self,
        file_name: &U16CStr,
        security_descriptor: Option<&mut [c_void]>,
        _resolve_reparse_points: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> FspResult<FileSecurity> {
        let (full, _) = self.resolve_hdd_path(file_name);
        let meta = std::fs::metadata(&full).map_err(Self::map_io_err)?;
        let sz = query_file_security_descriptor(&full, security_descriptor)?;

        Ok(FileSecurity {
            reparse: false,
            sz_security_descriptor: sz,
            attributes: meta.file_attributes(),
        })
    }

    fn get_security(
        &self,
        context: &Self::FileContext,
        security_descriptor: Option<&mut [c_void]>,
    ) -> FspResult<u64> {
        let path = context.full_path.read().unwrap().clone();
        query_file_security_descriptor(&path, security_descriptor)
    }

    fn open(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        granted_access: u32,
        file_info: &mut OpenFileInfo,
    ) -> FspResult<Self::FileContext> {
        let (full, rel_lower) = self.resolve_hdd_path(file_name);
        let meta = std::fs::metadata(&full).map_err(Self::map_io_err)?;
        let is_dir = meta.is_dir();
        let del_on_close = (create_options & FILE_DELETE_ON_CLOSE) != 0;

        let allowed = ACCESS_FILE_READ_DATA
            | ACCESS_FILE_WRITE_DATA
            | ACCESS_FILE_APPEND_DATA
            | ACCESS_FILE_READ_EA
            | ACCESS_FILE_WRITE_EA
            | ACCESS_FILE_READ_ATTRIBUTES
            | ACCESS_FILE_WRITE_ATTRIBUTES
            | ACCESS_DELETE
            | ACCESS_READ_CONTROL
            | ACCESS_SYNCHRONIZE;

        let mut desired = (granted_access & allowed) | ACCESS_FILE_READ_ATTRIBUTES | ACCESS_SYNCHRONIZE;
        if del_on_close {
            desired |= ACCESS_DELETE;
        }
        if is_dir {
            desired &= !(ACCESS_FILE_WRITE_DATA | ACCESS_FILE_APPEND_DATA);
        } else if (desired
            & (ACCESS_FILE_READ_DATA
                | ACCESS_FILE_WRITE_DATA
                | ACCESS_FILE_APPEND_DATA
                | ACCESS_DELETE
                | ACCESS_FILE_WRITE_ATTRIBUTES))
            == 0
        {
            desired |= ACCESS_FILE_READ_DATA;
        }

        let mut opts = OpenOptions::new();
        opts.access_mode(desired)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0);

        let file = opts.open(&full).map_err(Self::map_io_err)?;
        let idx = Self::query_index_number(&file);
        Self::fill_file_info_from_meta(&meta, idx, file_info.as_mut());

        let initial_hash = compute_file_fingerprint(&rel_lower, meta.file_size(), meta.last_write_time());
        let shared_state = self
            .runtime
            .get_or_create_file_state(&rel_lower, initial_hash, meta.file_size(), false);
        let is_pinned_game = self.runtime.is_path_prioritized(&rel_lower);
        let game_bucket = extract_game_bucket(&rel_lower);
        let game_counter = self.runtime.get_or_create_game_counter(&game_bucket);

        Ok(OpenHandle {
            file: Arc::new(file),
            full_path: RwLock::new(full),
            rel_lower: RwLock::new(rel_lower),
            game_bucket_lower: game_bucket.to_ascii_lowercase(),
            game_counter,
            shared_state,
            is_dir,
            is_pinned_game,
            delete_on_close: AtomicBool::new(del_on_close),
            dir_buffer: DirBuffer::new(),
            ra_state: Mutex::new(ReadAheadState {
                last_block: u64::MAX,
                streak: 0,
            }),
        })
    }

    fn create(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: u32,
        file_attributes: u32,
        _security_descriptor: Option<&[c_void]>,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        _extra_buffer_is_reparse_point: bool,
        file_info: &mut OpenFileInfo,
    ) -> FspResult<Self::FileContext> {
        let (full, rel_lower) = self.resolve_hdd_path(file_name);
        let is_dir = (file_attributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0
            || (create_options & FILE_DIRECTORY_FILE) != 0;
        let del_on_close = (create_options & FILE_DELETE_ON_CLOSE) != 0;

        if is_dir {
            std::fs::create_dir(&full).map_err(Self::map_io_err)?;
        }

        let desired = if is_dir {
            ACCESS_FILE_READ_ATTRIBUTES | ACCESS_FILE_WRITE_ATTRIBUTES | ACCESS_DELETE | ACCESS_SYNCHRONIZE
        } else {
            ACCESS_FILE_READ_DATA
                | ACCESS_FILE_WRITE_DATA
                | ACCESS_FILE_READ_ATTRIBUTES
                | ACCESS_FILE_WRITE_ATTRIBUTES
                | ACCESS_DELETE
                | ACCESS_SYNCHRONIZE
        };

        let safe_attrs = file_attributes & VALID_CREATE_ATTRS_MASK;
        let mut opts = OpenOptions::new();
        opts.access_mode(desired)
            .create_new(!is_dir)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | safe_attrs);

        let file = opts.open(&full).map_err(Self::map_io_err)?;
        if is_dir && safe_attrs != 0 {
            let wide = to_wide_null_path(&full);
            unsafe { SetFileAttributesW(wide.as_ptr(), safe_attrs) };
        }

        let meta = file.metadata().map_err(Self::map_io_err)?;
        let idx = Self::query_index_number(&file);
        Self::fill_file_info_from_meta(&meta, idx, file_info.as_mut());

        let initial_hash = compute_file_fingerprint(&rel_lower, meta.file_size(), meta.last_write_time());
        let shared_state = self
            .runtime
            .get_or_create_file_state(&rel_lower, initial_hash, meta.file_size(), true);
        let is_pinned_game = self.runtime.is_path_prioritized(&rel_lower);
        let game_bucket = extract_game_bucket(&rel_lower);
        let game_counter = self.runtime.get_or_create_game_counter(&game_bucket);

        Ok(OpenHandle {
            file: Arc::new(file),
            full_path: RwLock::new(full),
            rel_lower: RwLock::new(rel_lower),
            game_bucket_lower: game_bucket.to_ascii_lowercase(),
            game_counter,
            shared_state,
            is_dir,
            is_pinned_game,
            delete_on_close: AtomicBool::new(del_on_close),
            dir_buffer: DirBuffer::new(),
            ra_state: Mutex::new(ReadAheadState {
                last_block: u64::MAX,
                streak: 0,
            }),
        })
    }

    fn close(&self, _context: Self::FileContext) {}

    fn get_file_info(&self, context: &Self::FileContext, file_info: &mut FileInfo) -> FspResult<()> {
        let meta = context.file.metadata().map_err(Self::map_io_err)?;
        context
            .shared_state
            .size
            .store(meta.file_size(), Ordering::Release);
        let idx = Self::query_index_number(&context.file);
        Self::fill_file_info_from_meta(&meta, idx, file_info);
        Ok(())
    }

    fn overwrite(
        &self,
        context: &Self::FileContext,
        file_attributes: u32,
        replace_file_attributes: bool,
        _allocation_size: u64,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        context.file.set_len(0).map_err(Self::map_io_err)?;
        context.shared_state.size.store(0, Ordering::Release);
        context.shared_state.dirty_written.store(true, Ordering::Release);
        let h = context.shared_state.file_hash.load(Ordering::Acquire);
        self.runtime.engine.invalidate_entire_file(h);

        if replace_file_attributes && file_attributes != 0 {
            let path = context.full_path.read().unwrap().clone();
            let wide = to_wide_null_path(&path);
            unsafe { SetFileAttributesW(wide.as_ptr(), file_attributes) };
        }

        self.get_file_info(context, file_info)
    }

    fn set_basic_info(
        &self,
        context: &Self::FileContext,
        file_attributes: u32,
        creation_time: u64,
        last_access_time: u64,
        last_write_time: u64,
        _last_change_time: u64,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        if file_attributes != 0 && file_attributes != u32::MAX {
            let path = context.full_path.read().unwrap().clone();
            let wide = to_wide_null_path(&path);
            let ok = unsafe { SetFileAttributesW(wide.as_ptr(), file_attributes) };
            if ok == 0 {
                return Err(FspError::WIN32(unsafe { GetLastError() }));
            }
        }

        let ct = (creation_time != 0 && creation_time != u64::MAX).then(|| u64_to_filetime(creation_time));
        let at = (last_access_time != 0 && last_access_time != u64::MAX)
            .then(|| u64_to_filetime(last_access_time));
        let wt = (last_write_time != 0 && last_write_time != u64::MAX)
            .then(|| u64_to_filetime(last_write_time));

        if ct.is_some() || at.is_some() || wt.is_some() {
            let ok = unsafe {
                SetFileTime(
                    context.file.as_raw_handle() as *mut c_void,
                    ct.as_ref().map_or(std::ptr::null(), |t| t as *const _),
                    at.as_ref().map_or(std::ptr::null(), |t| t as *const _),
                    wt.as_ref().map_or(std::ptr::null(), |t| t as *const _),
                )
            };
            if ok == 0 {
                return Err(FspError::WIN32(unsafe { GetLastError() }));
            }
        }

        self.get_file_info(context, file_info)
    }

    fn set_delete(
        &self,
        context: &Self::FileContext,
        _file_name: &U16CStr,
        delete_file: bool,
    ) -> FspResult<()> {
        if delete_file && context.is_dir {
            let path = context.full_path.read().unwrap().clone();
            if let Ok(mut it) = std::fs::read_dir(&path) {
                if it.next().is_some() {
                    return Err(FspError::WIN32(ERROR_DIR_NOT_EMPTY.0));
                }
            }
        }
        let disp = FileDispositionInfoRaw {
            delete_file: u8::from(delete_file),
        };
        let ok = unsafe {
            SetFileInformationByHandle(
                context.file.as_raw_handle() as *mut c_void,
                FILE_DISPOSITION_INFO_CLASS,
                &disp as *const _ as *const c_void,
                std::mem::size_of::<FileDispositionInfoRaw>() as u32,
            )
        };
        if ok == 0 {
            return Err(FspError::WIN32(unsafe { GetLastError() }));
        }
        context.delete_on_close.store(delete_file, Ordering::Release);
        Ok(())
    }

    /// Ruta caliente lock-free por juego (cero Mutex global y cero asignaciones de String).
    fn read(&self, context: &Self::FileContext, buffer: &mut [u8], offset: u64) -> FspResult<u32> {
        if buffer.is_empty() {
            return Ok(0);
        }

        if buffer.len() > MAX_SEQ_CACHE_BYTES
            || self.runtime.clearing_in_progress.load(Ordering::Acquire)
        {
            let n = context.file.seek_read(buffer, offset).map_err(Self::map_io_err)?;
            self.runtime
                .bytes_served_hdd
                .fetch_add(n as u64, Ordering::Relaxed);
            return Ok(n as u32);
        }

        let file_size = context.shared_state.size.load(Ordering::Acquire);
        if offset >= file_size {
            return Ok(0);
        }
        let file_hash = context.shared_state.file_hash.load(Ordering::Acquire);
        let max_readable = ((file_size - offset) as usize).min(buffer.len());
        let mut total_done = 0usize;

        while total_done < max_readable {
            let cur_off = offset + total_done as u64;
            let block_idx = cur_off / CACHE_BLOCK_SIZE;
            let off_in_blk = (cur_off % CACHE_BLOCK_SIZE) as usize;
            let chunk_len = (CACHE_BLOCK_SIZE as usize - off_in_blk).min(max_readable - total_done);
            let dst = &mut buffer[total_done..total_done + chunk_len];
            let key = BlockKey { file_hash, block_idx };

            match self.runtime.engine.lookup_l1_or_pin_l2(key, off_in_blk, dst) {
                LookupOutcome::L1Hit => {
                    self.runtime
                        .bytes_served_fast
                        .fetch_add(chunk_len as u64, Ordering::Relaxed);
                    context.game_counter.hits.fetch_add(1, Ordering::Relaxed);
                    total_done += chunk_len;
                    continue;
                }
                LookupOutcome::L2Pinned(hit) => {
                    let dec_res = self.runtime.ssd_store.read_slot_full_verified(
                        hit.global_slot_idx,
                        key,
                        hit.stored_pages_4k,
                    );
                    self.runtime.engine.unpin_global_slot(hit.global_slot_idx);

                    match dec_res {
                        Ok(full_block) => {
                            dst.copy_from_slice(&full_block[off_in_blk..off_in_blk + chunk_len]);
                            self.runtime.engine.insert_read_ahead_l1(key, full_block);
                            self.runtime
                                .bytes_served_fast
                                .fetch_add(chunk_len as u64, Ordering::Relaxed);
                            context.game_counter.hits.fetch_add(1, Ordering::Relaxed);
                            total_done += chunk_len;
                            continue;
                        }
                        Err(_) => {
                            self.runtime.engine.invalidate_block(key);
                        }
                    }
                }
                LookupOutcome::Miss => {}
            }

            context.game_counter.misses.fetch_add(1, Ordering::Relaxed);

            let block_start = block_idx * CACHE_BLOCK_SIZE;
            let is_dirty = context.shared_state.dirty_written.load(Ordering::Acquire);
            let can_promote = !is_dirty
                && !self.runtime.clearing_in_progress.load(Ordering::Acquire)
                && self.runtime.promotions_enabled.load(Ordering::Acquire)
                && !self.runtime.is_installer_guard_active()
                && (block_start + CACHE_BLOCK_SIZE) <= file_size;

            let reservation = if can_promote {
                let prioritized = context.is_pinned_game
                    || self.runtime.is_path_prioritized(&context.game_bucket_lower);
                self.runtime.engine.try_acquire_promotion(key, prioritized)
            } else {
                None
            };

            if let Some(res) = reservation {
                let mut boxed_arr: Box<[u8; CACHE_BLOCK_SIZE as usize]> =
                    vec![0u8; CACHE_BLOCK_SIZE as usize]
                        .into_boxed_slice()
                        .try_into()
                        .expect("tamaño exacto de bloque");

                match context.file.seek_read(boxed_arr.as_mut_slice(), block_start) {
                    Ok(read_n) if read_n == CACHE_BLOCK_SIZE as usize => {
                        dst.copy_from_slice(&boxed_arr[off_in_blk..off_in_blk + chunk_len]);
                        self.runtime
                            .bytes_served_hdd
                            .fetch_add(read_n as u64, Ordering::Relaxed);
                        total_done += chunk_len;

                        let job = PromoteJob {
                            reservation: res,
                            key,
                            game_counter: Arc::clone(&context.game_counter),
                            data: boxed_arr,
                        };
                        if !self.runtime.try_enqueue_promote(job) {
                            self.runtime.engine.commit_promotion(res, key, None, None);
                        }
                    }
                    Ok(read_n) => {
                        self.runtime.engine.commit_promotion(res, key, None, None);
                        if read_n > off_in_blk {
                            let avail = (read_n - off_in_blk).min(chunk_len);
                            dst[..avail].copy_from_slice(&boxed_arr[off_in_blk..off_in_blk + avail]);
                            self.runtime
                                .bytes_served_hdd
                                .fetch_add(avail as u64, Ordering::Relaxed);
                            total_done += avail;
                        } else {
                            break;
                        }
                    }
                    Err(e) => {
                        self.runtime.engine.commit_promotion(res, key, None, None);
                        return Err(Self::map_io_err(e));
                    }
                }
            } else {
                let n = context.file.seek_read(dst, cur_off).map_err(Self::map_io_err)?;
                if n == 0 {
                    break;
                }
                self.runtime
                    .bytes_served_hdd
                    .fetch_add(n as u64, Ordering::Relaxed);
                total_done += n;
            }

            if self.runtime.read_ahead_enabled.load(Ordering::Relaxed)
                && !self.runtime.is_silent_battery_active()
                && !is_dirty
            {
                let trigger_ra = {
                    let mut ra = context.ra_state.lock().unwrap();
                    if block_idx == ra.last_block.wrapping_add(1) {
                        ra.streak = ra.streak.saturating_add(1);
                    } else if block_idx != ra.last_block {
                        ra.streak = 0;
                    }
                    ra.last_block = block_idx;
                    ra.streak >= 2
                };
                if trigger_ra {
                    let next_blk = block_idx + 1;
                    if (next_blk + 1) * CACHE_BLOCK_SIZE <= file_size {
                        self.runtime.try_enqueue_read_ahead(ReadAheadJob {
                            file: Arc::clone(&context.file),
                            file_hash,
                            file_size,
                            start_block: next_blk,
                        });
                    }
                }
            }
        }

        Ok(total_done as u32)
    }

    fn write(
        &self,
        context: &Self::FileContext,
        buffer: &[u8],
        offset: u64,
        write_to_eof: bool,
        _constrained_io: bool,
        file_info: &mut FileInfo,
    ) -> FspResult<u32> {
        let actual_offset = if write_to_eof {
            context.file.metadata().map_err(Self::map_io_err)?.file_size()
        } else {
            offset
        };

        let written = context
            .file
            .seek_write(buffer, actual_offset)
            .map_err(Self::map_io_err)?;

        if written > 0 {
            context.shared_state.dirty_written.store(true, Ordering::Release);
            let new_end = actual_offset + written as u64;
            context.shared_state.size.fetch_max(new_end, Ordering::AcqRel);
            let h = context.shared_state.file_hash.load(Ordering::Acquire);

            self.runtime
                .engine
                .invalidate_range(h, actual_offset, written as u64);
            self.runtime
                .write_burst
                .lock()
                .unwrap()
                .record_write(written as u64);
        }

        self.get_file_info(context, file_info)?;
        Ok(written as u32)
    }

    fn set_file_size(
        &self,
        context: &Self::FileContext,
        new_size: u64,
        set_allocation_size: bool,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        if !set_allocation_size {
            context.file.set_len(new_size).map_err(Self::map_io_err)?;
            context.shared_state.size.store(new_size, Ordering::Release);
            context.shared_state.dirty_written.store(true, Ordering::Release);
            let h = context.shared_state.file_hash.load(Ordering::Acquire);
            self.runtime.engine.invalidate_entire_file(h);
        }
        self.get_file_info(context, file_info)
    }

    fn flush(
        &self,
        context: Option<&Self::FileContext>,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        if let Some(ctx) = context {
            if !ctx.is_dir {
                let _ = ctx.file.sync_data();
            }
            self.get_file_info(ctx, file_info)?;
        }
        Ok(())
    }

    fn read_directory(
        &self,
        context: &Self::FileContext,
        _pattern: Option<&U16CStr>,
        marker: DirMarker,
        buffer: &mut [u8],
    ) -> FspResult<u32> {
        let dir_path = context.full_path.read().unwrap().clone();
        if let Ok(mut dir_lock) = context.dir_buffer.acquire(marker.is_none(), None) {
            if dir_path != self.hdd_root {
                if let Ok(meta_dot) = std::fs::metadata(&dir_path) {
                    let mut d = DirInfo::<255>::new();
                    Self::fill_file_info_from_meta(&meta_dot, 0, d.file_info_mut());
                    let dot_w: Vec<u16> = ".".encode_utf16().collect();
                    if d.set_name_raw(&dot_w).is_ok() {
                        let _ = dir_lock.write(&mut d);
                    }
                }
                if let Some(parent) = dir_path.parent() {
                    if let Ok(meta_p) = std::fs::metadata(parent) {
                        let mut d = DirInfo::<255>::new();
                        Self::fill_file_info_from_meta(&meta_p, 0, d.file_info_mut());
                        let ddot_w: Vec<u16> = "..".encode_utf16().collect();
                        if d.set_name_raw(&ddot_w).is_ok() {
                            let _ = dir_lock.write(&mut d);
                        }
                    }
                }
            }

            if let Ok(entries) = std::fs::read_dir(&dir_path) {
                for entry in entries.flatten() {
                    if let Ok(meta) = entry.metadata() {
                        let mut dir_info = DirInfo::<255>::new();
                        Self::fill_file_info_from_meta(&meta, 0, dir_info.file_info_mut());
                        let wide: Vec<u16> = entry.file_name().encode_wide().collect();
                        if dir_info.set_name_raw(&wide).is_ok() {
                            let _ = dir_lock.write(&mut dir_info);
                        }
                    }
                }
            }
        }
        Ok(context.dir_buffer.read(marker, buffer))
    }

    fn cleanup(&self, context: &Self::FileContext, _file_name: Option<&U16CStr>, flags: u32) {
        if (flags & 0x01) != 0 || context.delete_on_close.load(Ordering::Acquire) {
            let h = context.shared_state.file_hash.load(Ordering::Acquire);
            self.runtime.engine.invalidate_entire_file(h);
            let disp = FileDispositionInfoRaw { delete_file: 1 };
            let _ = unsafe {
                SetFileInformationByHandle(
                    context.file.as_raw_handle() as *mut c_void,
                    FILE_DISPOSITION_INFO_CLASS,
                    &disp as *const _ as *const c_void,
                    std::mem::size_of::<FileDispositionInfoRaw>() as u32,
                )
            };
        }
    }

    /// Rename atómico sobre el handle abierto (`FileRenameInfo`) con respaldo `MoveFileExW`,
    /// invalidación de origen/destino y limpieza de hijos al renombrar directorios.
    fn rename(
        &self,
        context: &Self::FileContext,
        file_name: &U16CStr,
        new_file_name: &U16CStr,
        replace_if_exists: bool,
    ) -> FspResult<()> {
        let (old_p, old_rel_lower) = self.resolve_hdd_path(file_name);
        let (new_p, new_rel_lower) = self.resolve_hdd_path(new_file_name);

        if replace_if_exists {
            if let Ok(dest_meta) = std::fs::metadata(&new_p) {
                let dest_hash = compute_file_fingerprint(
                    &new_rel_lower,
                    dest_meta.file_size(),
                    dest_meta.last_write_time(),
                );
                self.runtime.engine.invalidate_entire_file(dest_hash);
            }
        }

        if let Err(_handle_err) = rename_open_handle(&context.file, &new_p, replace_if_exists) {
            let old_w = to_wide_null_path(&old_p);
            let new_w = to_wide_null_path(&new_p);
            let flags = if replace_if_exists { MOVEFILE_REPLACE_EXISTING } else { 0 };
            let ok = unsafe { MoveFileExW(old_w.as_ptr(), new_w.as_ptr(), flags) };
            if ok == 0 {
                return Err(FspError::WIN32(unsafe { GetLastError() }));
            }
        }

        self.runtime
            .move_file_state_key(&old_rel_lower, &new_rel_lower, context.is_dir);
        if let Ok(mut fp) = context.full_path.write() {
            *fp = new_p;
        }
        if let Ok(mut rl) = context.rel_lower.write() {
            *rl = new_rel_lower;
        }
        Ok(())
    }

    fn get_volume_info(&self, out_volume_info: &mut winfsp::filesystem::VolumeInfo) -> FspResult<()> {
        let path_w = HSTRING::from(self.hdd_root.as_os_str());
        let mut free_avail = 0u64;
        let mut total = 0u64;
        let mut total_free = 0u64;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                &path_w,
                Some(&mut free_avail),
                Some(&mut total),
                Some(&mut total_free),
            )
            .is_ok()
        };
        if ok && total > 0 {
            out_volume_info.total_size = total;
            out_volume_info.free_size = free_avail;
        } else {
            out_volume_info.total_size = 1024 * 1024 * 1024 * 1024;
            out_volume_info.free_size = 512 * 1024 * 1024 * 1024;
        }
        out_volume_info.set_volume_label("RustCache SSD+HDD");
        Ok(())
    }
}

/// Sesión montada 100% `Send`: `FileSystemHost` vive y muere en su propio hilo dueño `host_thread`.
pub struct MountedCacheSession {
    pub runtime: Arc<CacheRuntime>,
    host_stop_tx: Option<Sender<()>>,
    host_thread: Option<JoinHandle<()>>,
    promoter_thread: Option<JoinHandle<()>>,
    read_ahead_thread: Option<JoinHandle<()>>,
    monitor_thread: Option<JoinHandle<()>>,
    pub mount_target: String,
    pub hdd_root: PathBuf,
}

impl MountedCacheSession {
    pub fn start(req: MountRequest) -> Result<Self, String> {
        if !req.hdd_root.is_dir() {
            return Err(format!(
                "La carpeta origen '{}' no existe en el HDD.",
                req.hdd_root.display()
            ));
        }

        let root_hash = fnv1a_64(req.hdd_root.to_string_lossy().to_ascii_lowercase().as_bytes());
        let (store, loaded_slots) =
            SsdBackingStore::open_or_create(&req.ssd_cache_file, req.cache_bytes, root_hash)
                .map_err(|e| format!("Error al preparar archivo de caché SSD: {}", e))?;

        let ssd_store = Arc::new(store);
        let engine = Arc::new(ShardedCache::from_loaded_slots(
            loaded_slots,
            256 * 1024 * 1024,
        ));

        let (tx, rx) = mpsc::sync_channel::<PromoteJob>(64);
        let (ra_tx, ra_rx) = mpsc::sync_channel::<ReadAheadJob>(16);

        let clean_pins: Vec<String> = req
            .pinned_games
            .into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        let runtime = Arc::new(CacheRuntime {
            engine: Arc::clone(&engine),
            ssd_store: Arc::clone(&ssd_store),
            hdd_root: req.hdd_root.clone(),
            mount_target_lower: req.mount_target.to_ascii_lowercase(),
            promotions_enabled: AtomicBool::new(true),
            clearing_in_progress: AtomicBool::new(false),
            read_ahead_enabled: AtomicBool::new(req.enable_read_ahead),
            installer_guard_enabled: AtomicBool::new(req.enable_installer_guard),
            lz4_enabled: AtomicBool::new(req.enable_lz4),
            game_mode_enabled: AtomicBool::new(req.enable_game_mode),
            silent_battery_manual: AtomicBool::new(req.silent_battery_mode),
            on_battery_detected: AtomicBool::new(is_running_on_battery()),
            stop_flag: AtomicBool::new(false),
            ssd_disk_index: req.ssd_disk_index,
            ssd_temp_c: Mutex::new(None),
            ram_free_pct: Mutex::new(50.0),
            pinned_games: RwLock::new(clean_pins),
            auto_active_game: RwLock::new(None),
            bytes_served_fast: AtomicU64::new(0),
            bytes_served_hdd: AtomicU64::new(0),
            read_ahead_prefetched: AtomicU64::new(0),
            checkpoint_count: AtomicU64::new(0),
            prewarm_progress: Mutex::new(PreWarmProgress::default()),
            persist_lock: Mutex::new(()),
            game_stats: RwLock::new(HashMap::new()),
            open_file_states: Mutex::new(HashMap::new()),
            write_burst: Mutex::new(WriteBurstTracker::new()),
            throughput: Mutex::new(ThroughputTracker::new()),
            promoter_tx: Mutex::new(Some(tx)),
            read_ahead_tx: Mutex::new(Some(ra_tx)),
        });

        // Hilo dueño de WinFsp FileSystemHost (no requiere que FileSystemHost sea Send)
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
        let (host_stop_tx, host_stop_rx) = mpsc::channel::<()>();
        let hdd_root_host = req.hdd_root.clone();
        let mount_target_host = req.mount_target.clone();
        let rt_host = Arc::clone(&runtime);

        let host_thread = thread::spawn(move || {
            let supports_acls = volume_supports_acls(&hdd_root_host);
            let mut vol_params = VolumeParams::new();
            vol_params
                .sector_size(4096)
                .sectors_per_allocation_unit(16)
                .volume_creation_time(0)
                .volume_serial_number(0x5255_5354)
                .file_info_timeout(1000)
                .case_sensitive_search(false)
                .case_preserved_names(true)
                .unicode_on_disk(true)
                .persistent_acls(supports_acls)
                .filesystem_name(if supports_acls { "NTFS" } else { "exFAT" });

            let fs = CachedPassthroughFs {
                hdd_root: hdd_root_host,
                runtime: rt_host,
            };

            let mut host = match FileSystemHost::new(vol_params, fs) {
                Ok(h) => h,
                Err(e) => {
                    let _ = ready_tx.send(Err(format!(
                        "No se pudo inicializar WinFsp (¿está instalado?): {:?}",
                        e
                    )));
                    return;
                }
            };

            let mount_str = match U16CString::from_str(&mount_target_host) {
                Ok(s) => s,
                Err(_) => {
                    let _ = ready_tx.send(Err("Destino de montaje inválido.".into()));
                    return;
                }
            };

            if let Err(e) = host.mount(mount_str.as_ucstr()) {
                let _ = ready_tx.send(Err(format!(
                    "No se pudo montar en '{}': {:?}",
                    mount_target_host, e
                )));
                return;
            }
            if let Err(e) = host.start() {
                host.unmount();
                let _ = ready_tx.send(Err(format!(
                    "No se pudo iniciar el servicio WinFsp: {:?}",
                    e
                )));
                return;
            }

            let _ = ready_tx.send(Ok(()));
            // Mantener `host` vivo en este hilo hasta recibir señal de parada
            let _ = host_stop_rx.recv();
            host.stop();
            host.unmount();
        });

        match ready_rx.recv() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let _ = host_thread.join();
                return Err(e);
            }
            Err(_) => {
                let _ = host_thread.join();
                return Err("El hilo del servicio WinFsp terminó inesperadamente.".into());
            }
        }

        // Hilo 1: Promoción asíncrona al SSD con LZ4
        let rt_bg = Arc::clone(&runtime);
        let promoter_thread = thread::spawn(move || {
            while let Ok(job) = rx.recv() {
                if rt_bg.stop_flag.load(Ordering::Acquire)
                    || rt_bg.clearing_in_progress.load(Ordering::Acquire)
                {
                    rt_bg.engine.commit_promotion(job.reservation, job.key, None, None);
                    continue;
                }
                let use_lz4 = rt_bg.lz4_enabled.load(Ordering::Relaxed);
                let written = rt_bg
                    .ssd_store
                    .write_slot_block(job.reservation.global_slot_idx, job.key, &job.data, use_lz4)
                    .ok();
                let ok = written.is_some();
                rt_bg
                    .engine
                    .commit_promotion(job.reservation, job.key, written, ok.then_some(job.data));
                if ok {
                    job.game_counter.blocks_promoted.fetch_add(1, Ordering::Relaxed);
                }
            }
        });

        // Hilo 2: Read-Ahead inteligente (L2 SSD -> L1 RAM primero; HDD solo si falta)
        let rt_ra = Arc::clone(&runtime);
        let read_ahead_thread = thread::spawn(move || {
            while let Ok(job) = ra_rx.recv() {
                if rt_ra.stop_flag.load(Ordering::Acquire)
                    || rt_ra.clearing_in_progress.load(Ordering::Acquire)
                    || !rt_ra.read_ahead_enabled.load(Ordering::Relaxed)
                    || rt_ra.is_silent_battery_active()
                {
                    continue;
                }
                for step in 0..2u64 {
                    let blk = job.start_block + step;
                    let off = blk * CACHE_BLOCK_SIZE;
                    if off + CACHE_BLOCK_SIZE > job.file_size {
                        break;
                    }
                    let key = BlockKey {
                        file_hash: job.file_hash,
                        block_idx: blk,
                    };
                    if rt_ra.engine.contains_in_l1(key) {
                        continue;
                    }

                    if let Some(hit) = rt_ra.engine.lookup_l2_for_read_ahead(key) {
                        let dec = rt_ra.ssd_store.read_slot_full_verified(
                            hit.global_slot_idx,
                            key,
                            hit.stored_pages_4k,
                        );
                        rt_ra.engine.unpin_global_slot(hit.global_slot_idx);
                        if let Ok(block_data) = dec {
                            rt_ra.engine.insert_read_ahead_l1(key, block_data);
                            rt_ra.read_ahead_prefetched.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }

                    let mut buf: Box<[u8; CACHE_BLOCK_SIZE as usize]> =
                        vec![0u8; CACHE_BLOCK_SIZE as usize]
                            .into_boxed_slice()
                            .try_into()
                            .expect("tamaño exacto de bloque");
                    if job
                        .file
                        .seek_read(buf.as_mut_slice(), off)
                        .map(|n| n == CACHE_BLOCK_SIZE as usize)
                        .unwrap_or(false)
                    {
                        rt_ra.engine.insert_read_ahead_l1(key, buf);
                        rt_ra.read_ahead_prefetched.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });

        // Hilo 3: Monitor autónomo (temperatura SSD, RAM L1, batería, Game Mode y checkpoint A/B)
        let rt_mon = Arc::clone(&runtime);
        let monitor_thread = thread::spawn(move || {
            let mut last_checkpoint = Instant::now();
            while !rt_mon.stop_flag.load(Ordering::Acquire) {
                let temp = read_ssd_temperature_c(rt_mon.ssd_disk_index);
                *rt_mon.ssd_temp_c.lock().unwrap() = temp;
                if let Some(t) = temp {
                    if t >= 65 {
                        rt_mon.promotions_enabled.store(false, Ordering::Release);
                    } else if t <= 60 {
                        rt_mon.promotions_enabled.store(true, Ordering::Release);
                    }
                }

                let (ram_pct, ram_bytes) = query_system_ram();
                *rt_mon.ram_free_pct.lock().unwrap() = ram_pct;
                let target_l1 = if ram_pct < 15.0 {
                    0
                } else {
                    ((ram_bytes as f64 * 0.10) as u64).min(1024 * 1024 * 1024)
                };
                rt_mon.engine.set_l1_max_bytes(target_l1);

                rt_mon
                    .on_battery_detected
                    .store(is_running_on_battery(), Ordering::Relaxed);

                if rt_mon.game_mode_enabled.load(Ordering::Relaxed) {
                    let detected = get_foreground_process_path().and_then(|exe_path| {
                        let lower = exe_path.to_ascii_lowercase();
                        let prefix = format!("{}\\", rt_mon.mount_target_lower.trim_end_matches('\\'));
                        if lower.starts_with(&prefix) {
                            let rel = &exe_path[prefix.len()..];
                            let bucket = extract_game_bucket(rel);
                            if bucket != "Raíz" {
                                return Some(bucket.to_ascii_lowercase());
                            }
                        }
                        None
                    });
                    if let Ok(mut g) = rt_mon.auto_active_game.write() {
                        *g = detected;
                    }
                } else if let Ok(mut g) = rt_mon.auto_active_game.write() {
                    *g = None;
                }

                if last_checkpoint.elapsed() >= CHECKPOINT_INTERVAL {
                    if let Ok(_guard) = rt_mon.persist_lock.try_lock() {
                        if !rt_mon.clearing_in_progress.load(Ordering::Acquire)
                            && !rt_mon.stop_flag.load(Ordering::Acquire)
                        {
                            let slots = rt_mon.engine.export_all_slots();
                            if rt_mon.ssd_store.persist_ab_snapshot(&slots, false).is_ok() {
                                rt_mon.checkpoint_count.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    last_checkpoint = Instant::now();
                }

                for _ in 0..5 {
                    if rt_mon.stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(200));
                }
            }
        });

        Ok(Self {
            runtime,
            host_stop_tx: Some(host_stop_tx),
            host_thread: Some(host_thread),
            promoter_thread: Some(promoter_thread),
            read_ahead_thread: Some(read_ahead_thread),
            monitor_thread: Some(monitor_thread),
            mount_target: req.mount_target,
            hdd_root: req.hdd_root,
        })
    }

    pub fn stop_and_seal(mut self) {
        self.runtime.stop_flag.store(true, Ordering::SeqCst);

        if let Some(tx) = self.host_stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.host_thread.take() {
            let _ = h.join();
        }
        if let Ok(mut tx_slot) = self.runtime.promoter_tx.lock() {
            let _ = tx_slot.take();
        }
        if let Ok(mut ra_slot) = self.runtime.read_ahead_tx.lock() {
            let _ = ra_slot.take();
        }
        if let Some(h) = self.promoter_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.read_ahead_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.monitor_thread.take() {
            let _ = h.join();
        }

        let _persist_guard = self.runtime.persist_lock.lock().unwrap();
        let slots_snapshot = self.runtime.engine.export_all_slots();
        let _ = self.runtime.ssd_store.persist_ab_snapshot(&slots_snapshot, true);
    }
}
