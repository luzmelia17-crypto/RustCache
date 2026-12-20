use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CacheSizePreset {
    Auto,
    Gb16,
    Gb32,
    Gb64,
    Gb128,
}

impl CacheSizePreset {
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Automático (recomendado)",
            Self::Gb16 => "16 GB",
            Self::Gb32 => "32 GB",
            Self::Gb64 => "64 GB",
            Self::Gb128 => "128 GB",
        }
    }

    pub fn fixed_bytes(self) -> Option<u64> {
        const GB: u64 = 1024 * 1024 * 1024;
        match self {
            Self::Auto => None,
            Self::Gb16 => Some(16 * GB),
            Self::Gb32 => Some(32 * GB),
            Self::Gb64 => Some(64 * GB),
            Self::Gb128 => Some(128 * GB),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MountMode {
    DriveLetter,
    EmptyFolder,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub ssd_letter: Option<char>,
    pub hdd_letter: Option<char>,
    pub hdd_subfolder: String,
    pub mount_mode: MountMode,
    pub mount_letter: Option<char>,
    pub mount_folder_path: String,
    pub size_preset: CacheSizePreset,
    pub auto_mount_on_start: bool,
    pub start_with_windows: bool,
    pub minimize_to_tray: bool,
    pub enable_read_ahead: bool,
    pub enable_installer_guard: bool,
    pub enable_lz4: bool,
    pub enable_game_mode: bool,
    pub silent_battery_mode: bool,
    pub pinned_games: Vec<String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            ssd_letter: None,
            hdd_letter: None,
            hdd_subfolder: String::new(),
            mount_mode: MountMode::DriveLetter,
            mount_letter: None,
            mount_folder_path: String::new(),
            size_preset: CacheSizePreset::Auto,
            auto_mount_on_start: false,
            start_with_windows: false,
            minimize_to_tray: true,
            enable_read_ahead: true,
            enable_installer_guard: true,
            enable_lz4: true,
            enable_game_mode: true,
            silent_battery_mode: false,
            pinned_games: Vec::new(),
        }
    }
}

fn config_file_path() -> PathBuf {
    let base = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    base.join("RustCache").join("config.json")
}

impl AppConfig {
    pub fn load() -> Self {
        let path = config_file_path();
        if let Ok(raw) = std::fs::read_to_string(path) {
            if let Ok(cfg) = serde_json::from_str::<Self>(&raw) {
                return cfg;
            }
        }
        Self::default()
    }

    pub fn save(&self) {
        let path = config_file_path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(path, json);
        }
    }
}

// ============================================================================
// Registro de inicio automático, elevación UAC, batería y ventana activa (FFI)
// ============================================================================

const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
const KEY_QUERY_VALUE: u32 = 0x0001;
const KEY_SET_VALUE: u32 = 0x0002;
const KEY_WOW64_32KEY: u32 = 0x0200;
const REG_SZ: u32 = 1;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ELEVATION_CLASS: u32 = 20;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

#[repr(C)]
struct TokenElevation {
    token_is_elevated: u32,
}

#[repr(C)]
#[derive(Default)]
struct SystemPowerStatus {
    ac_line_status: u8, // 0 = batería, 1 = corriente AC, 255 = desconocido
    battery_flag: u8,
    battery_life_percent: u8,
    system_status_flag: u8,
    battery_life_time: u32,
    battery_full_life_time: u32,
}

#[link(name = "advapi32")]
extern "system" {
    fn RegOpenKeyExW(
        hkey: isize,
        subkey: *const u16,
        options: u32,
        sam_desired: u32,
        phk_result: *mut isize,
    ) -> i32;
    fn RegSetValueExW(
        hkey: isize,
        value_name: *const u16,
        reserved: u32,
        dw_type: u32,
        lp_data: *const u8,
        cb_data: u32,
    ) -> i32;
    fn RegDeleteValueW(hkey: isize, value_name: *const u16) -> i32;
    fn RegQueryValueExW(
        hkey: isize,
        value_name: *const u16,
        reserved: *const u32,
        dw_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> i32;
    fn RegCloseKey(hkey: isize) -> i32;
    fn OpenProcessToken(
        process_handle: *mut c_void,
        desired_access: u32,
        token_handle: *mut *mut c_void,
    ) -> i32;
    fn GetTokenInformation(
        token_handle: *mut c_void,
        token_info_class: u32,
        token_info: *mut c_void,
        token_info_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn GetLastError() -> u32;
    fn SetDllDirectoryW(path_name: *const u16) -> i32;
    fn LoadLibraryW(lib_file_name: *const u16) -> *mut c_void;
    fn GetProcAddress(hmodule: *mut c_void, proc_name: *const u8) -> *const c_void;
    fn GetSystemPowerStatus(status: *mut SystemPowerStatus) -> i32;
    fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
    fn QueryFullProcessImageNameW(
        hprocess: *mut c_void,
        dw_flags: u32,
        lp_exe_name: *mut u16,
        lpdw_size: *mut u32,
    ) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn GetForegroundWindow() -> *mut c_void;
    fn GetWindowThreadProcessId(hwnd: *mut c_void, process_id: *mut u32) -> u32;
}

#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(
        hwnd: *mut c_void,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> isize;
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn set_windows_autostart(enabled: bool) -> Result<(), String> {
    let subkey = to_wide_null(r"Software\Microsoft\Windows\CurrentVersion\Run");
    let value_name = to_wide_null("RustCache");
    let mut hkey: isize = 0;

    let st = unsafe {
        RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_SET_VALUE, &mut hkey)
    };
    if st != 0 {
        return Err(format!("No se pudo abrir la clave Run del registro (código {}).", st));
    }

    let result = if enabled {
        let exe = std::env::current_exe()
            .map_err(|e| format!("No se pudo obtener la ruta del ejecutable: {}", e))?;
        let cmd = format!("\"{}\" --minimized", exe.display());
        let wide_cmd: Vec<u16> = cmd.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes = unsafe {
            std::slice::from_raw_parts(wide_cmd.as_ptr() as *const u8, wide_cmd.len() * 2)
        };
        let wr = unsafe {
            RegSetValueExW(
                hkey,
                value_name.as_ptr(),
                0,
                REG_SZ,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        if wr == 0 {
            Ok(())
        } else {
            Err(format!("Error al escribir inicio automático (código {}).", wr))
        }
    } else {
        let _ = unsafe { RegDeleteValueW(hkey, value_name.as_ptr()) };
        Ok(())
    };

    unsafe { RegCloseKey(hkey) };
    result
}

pub fn is_process_elevated() -> bool {
    unsafe {
        let mut token: *mut c_void = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TokenElevation { token_is_elevated: 0 };
        let mut out_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            &mut elev as *mut _ as *mut c_void,
            std::mem::size_of::<TokenElevation>() as u32,
            &mut out_len,
        );
        CloseHandle(token);
        ok != 0 && elev.token_is_elevated != 0
    }
}

pub fn relaunch_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("No se pudo ubicar el ejecutable actual: {}", e))?;
    let exe_w: Vec<u16> = exe.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let verb_w = to_wide_null("runas");

    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb_w.as_ptr(),
            exe_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        )
    };
    if rc > 32 {
        Ok(())
    } else {
        Err("La elevación UAC fue cancelada por el usuario.".into())
    }
}

pub fn open_url_in_browser(url: &str) {
    let verb = to_wide_null("open");
    let target = to_wide_null(url);
    unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        );
    }
}

/// Devuelve `true` si el equipo está funcionando actualmente con batería (laptop desconectada).
pub fn is_running_on_battery() -> bool {
    let mut st = SystemPowerStatus::default();
    let ok = unsafe { GetSystemPowerStatus(&mut st) };
    ok != 0 && st.ac_line_status == 0
}

/// Obtiene la ruta del ejecutable en primer plano para detectar automáticamente juegos activos.
pub fn get_foreground_process_path() -> Option<String> {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.is_null() {
            return None;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == 0 {
            return None;
        }
        let proc_h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if proc_h.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(proc_h, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(proc_h);
        if ok != 0 && size > 0 {
            Some(String::from_utf16_lossy(&buf[..size as usize]))
        } else {
            None
        }
    }
}

fn read_hklm_string(subkey: &str, value: &str, extra_flags: u32) -> Option<String> {
    let subkey_w = to_wide_null(subkey);
    let value_w = to_wide_null(value);
    let mut hkey: isize = 0;
    let st = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            0,
            KEY_QUERY_VALUE | extra_flags,
            &mut hkey,
        )
    };
    if st != 0 {
        return None;
    }

    let mut reg_type = 0u32;
    let mut buf_bytes = 0u32;
    let q1 = unsafe {
        RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            std::ptr::null(),
            &mut reg_type,
            std::ptr::null_mut(),
            &mut buf_bytes,
        )
    };
    if q1 != 0 || buf_bytes == 0 {
        unsafe { RegCloseKey(hkey) };
        return None;
    }

    let mut raw = vec![0u8; buf_bytes as usize];
    let q2 = unsafe {
        RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            std::ptr::null(),
            &mut reg_type,
            raw.as_mut_ptr(),
            &mut buf_bytes,
        )
    };
    unsafe { RegCloseKey(hkey) };
    if q2 != 0 {
        return None;
    }

    let wide: Vec<u16> = raw[..buf_bytes as usize]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&w| w != 0)
        .collect();
    let s = String::from_utf16_lossy(&wide).trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// Busca y precarga `winfsp-x64.dll` en la ruta de búsqueda DLL de Windows antes de `winfsp_init()`,
/// evitando el error `WIN32(1285)` (ERROR_DELAY_LOAD_FAILED) cuando `WinFsp\bin` no está en PATH.
pub fn preload_winfsp_dll() -> Result<String, String> {
    let mut candidate_dirs: Vec<PathBuf> = Vec::new();

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidate_dirs.push(dir.to_path_buf());
        }
    }
    if let Some(dir) = read_hklm_string(r"SOFTWARE\WinFsp", "InstallDir", KEY_WOW64_32KEY) {
        candidate_dirs.push(PathBuf::from(&dir).join("bin"));
        candidate_dirs.push(PathBuf::from(&dir));
    }
    if let Some(dir) = read_hklm_string(r"SOFTWARE\WinFsp", "InstallDir", 0) {
        candidate_dirs.push(PathBuf::from(&dir).join("bin"));
        candidate_dirs.push(PathBuf::from(&dir));
    }
    candidate_dirs.push(PathBuf::from(r"C:\Program Files (x86)\WinFsp\bin"));
    candidate_dirs.push(PathBuf::from(r"C:\Program Files\WinFsp\bin"));

    for dir in candidate_dirs {
        let dll_path = dir.join("winfsp-x64.dll");
        if !dll_path.is_file() {
            continue;
        }
        let dir_w: Vec<u16> = dir.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        unsafe {
            SetDllDirectoryW(dir_w.as_ptr());
        }

        let dll_w: Vec<u16> = dll_path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let hmod = unsafe { LoadLibraryW(dll_w.as_ptr()) };
        if hmod.is_null() {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "Se encontró '{}' pero LoadLibraryW falló (Win32 {}).",
                dll_path.display(),
                err
            ));
        }

        // También registrar por nombre base tras SetDllDirectoryW para delayimp.lib
        let bare_w = to_wide_null("winfsp-x64.dll");
        let _ = unsafe { LoadLibraryW(bare_w.as_ptr()) };

        let ver_str = unsafe {
            let sym = GetProcAddress(hmod, b"FspVersion\0".as_ptr());
            if !sym.is_null() {
                let fsp_version: extern "system" fn(*mut u32) -> i32 = std::mem::transmute(sym);
                let mut v = 0u32;
                if fsp_version(&mut v) == 0 {
                    format!("v{}.{}", v >> 16, v & 0xFFFF)
                } else {
                    "versión desconocida".into()
                }
            } else {
                "sin símbolo FspVersion".into()
            }
        };

        return Ok(format!("{} ({})", dll_path.display(), ver_str));
    }

    Err("No se encontró winfsp-x64.dll en C:\\Program Files (x86)\\WinFsp\\bin ni en el Registro. Ejecuta el instalador .msi de winfsp.dev.".into())
}
