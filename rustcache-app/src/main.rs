#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod disks;
mod passthrough_fs;
mod tray;

use cache_core::CacheTelemetry;
use config::{
    is_process_elevated, open_url_in_browser, preload_winfsp_dll, relaunch_as_admin,
    set_windows_autostart, AppConfig, CacheSizePreset, MountMode,
};
use disks::{discover_game_libraries, scan_volumes, VolumeDiskInfo};
use eframe::egui;
use passthrough_fs::{MountRequest, MountedCacheSession, PreWarmProgress};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tray::TrayController;

enum AsyncTaskResult {
    Mounted(Result<MountedCacheSession, String>),
    Unmounted,
}

fn try_init_winfsp() -> Result<winfsp::FspInit, String> {
    let dll_info = preload_winfsp_dll()?;
    winfsp::winfsp_init().map_err(|e| format!("DLL cargada ({}) pero winfsp_init falló: {:?}", dll_info, e))
}

struct RustCacheApp {
    config: AppConfig,
    volumes: Vec<VolumeDiskInfo>,
    free_letters: Vec<char>,
    detected_libraries: Vec<String>,
    selected_ssd: Option<usize>,
    selected_hdd: Option<usize>,
    winfsp_err: Option<String>,
    show_all_drives: bool,
    mount_letter_idx: usize,
    new_pin_input: String,

    session: Option<MountedCacheSession>,
    pending_task: Option<(String, Receiver<AsyncTaskResult>)>,
    telemetry: CacheTelemetry,
    prewarm_progress: PreWarmProgress,
    status_msg: String,
    is_error: bool,
    winfsp_token: Option<winfsp::FspInit>,
    is_admin: bool,
    last_ui_poll: Instant,

    _tray: Option<TrayController>,
    force_quit: Arc<AtomicBool>,
    window_visible: Arc<AtomicBool>,
    start_hidden_pending: bool,
}

impl RustCacheApp {
    fn new(
        ctx: &egui::Context,
        winfsp_init_res: Result<winfsp::FspInit, String>,
        start_minimized: bool,
        force_quit: Arc<AtomicBool>,
    ) -> Self {
        let cfg = AppConfig::load();
        let window_visible = Arc::new(AtomicBool::new(!start_minimized));
        let tray = TrayController::start(ctx.clone(), Arc::clone(&force_quit), Arc::clone(&window_visible));
        let is_admin = is_process_elevated();
        let (winfsp_token, winfsp_err) = match winfsp_init_res {
            Ok(tok) => (Some(tok), None),
            Err(e) => (None, Some(e)),
        };
        let ready = winfsp_token.is_some();

        let mut app = Self {
            config: cfg,
            volumes: Vec::new(),
            free_letters: Vec::new(),
            detected_libraries: Vec::new(),
            selected_ssd: None,
            selected_hdd: None,
            winfsp_err,
            show_all_drives: false,
            mount_letter_idx: 0,
            new_pin_input: String::new(),
            session: None,
            pending_task: None,
            telemetry: CacheTelemetry::default(),
            prewarm_progress: PreWarmProgress::default(),
            status_msg: if ready {
                "Elige tu SSD y tu HDD, y pulsa Combinar. Todo se gestiona automáticamente.".into()
            } else {
                "Falta WinFsp: descárgalo e instálalo una sola vez desde winfsp.dev, luego pulsa Reintentar.".into()
            },
            is_error: !ready,
            winfsp_token,
            is_admin,
            last_ui_poll: Instant::now() - Duration::from_secs(5),
            _tray: tray,
            force_quit,
            window_visible,
            start_hidden_pending: start_minimized,
        };
        app.refresh_disks();

        if app.winfsp_token.is_some() && app.config.auto_mount_on_start {
            app.begin_mount_async();
        }
        app
    }

    fn refresh_disks(&mut self) {
        let (all, free) = scan_volumes();
        self.volumes = all;
        self.free_letters = free;

        self.selected_ssd = self
            .config
            .ssd_letter
            .and_then(|c| self.volumes.iter().position(|d| d.letter == c))
            .or_else(|| self.volumes.iter().position(|d| !d.is_hdd))
            .or_else(|| (!self.volumes.is_empty()).then_some(0));

        let ssd_i = self.selected_ssd;
        self.selected_hdd = self
            .config
            .hdd_letter
            .and_then(|c| {
                self.volumes
                    .iter()
                    .position(|d| d.letter == c)
                    .filter(|&i| Some(i) != ssd_i)
            })
            .or_else(|| {
                self.volumes
                    .iter()
                    .enumerate()
                    .find(|&(i, d)| d.is_hdd && Some(i) != ssd_i)
                    .map(|(i, _)| i)
            })
            .or_else(|| {
                self.volumes
                    .iter()
                    .enumerate()
                    .find(|&(i, _)| Some(i) != ssd_i)
                    .map(|(i, _)| i)
            });

        self.mount_letter_idx = self
            .config
            .mount_letter
            .and_then(|c| self.free_letters.iter().position(|&l| l == c))
            .unwrap_or(0);

        self.refresh_detected_libraries();
    }

    fn refresh_detected_libraries(&mut self) {
        self.detected_libraries = self
            .selected_hdd
            .and_then(|idx| self.volumes.get(idx))
            .map(|h| discover_game_libraries(h.letter))
            .unwrap_or_default();
    }

    fn compute_selected_cache_bytes(&self, ssd: &VolumeDiskInfo) -> u64 {
        match self.config.size_preset.fixed_bytes() {
            Some(fixed) => fixed.min(ssd.max_safe_cache_bytes()),
            None => ssd.recommended_cache_bytes(),
        }
    }

    fn save_current_config(&mut self) {
        self.config.ssd_letter = self.selected_ssd.and_then(|i| self.volumes.get(i)).map(|v| v.letter);
        self.config.hdd_letter = self.selected_hdd.and_then(|i| self.volumes.get(i)).map(|v| v.letter);
        self.config.mount_letter = self.free_letters.get(self.mount_letter_idx).copied();
        self.config.save();
    }

    fn toggle_pin_game(&mut self, name: &str) {
        let clean = name.trim();
        if clean.is_empty() {
            return;
        }
        if let Some(pos) = self
            .config
            .pinned_games
            .iter()
            .position(|p| p.eq_ignore_ascii_case(clean))
        {
            self.config.pinned_games.remove(pos);
        } else {
            self.config.pinned_games.push(clean.to_string());
        }
        if let Some(s) = &self.session {
            s.runtime.update_pinned_games(self.config.pinned_games.clone());
        }
        self.save_current_config();
    }

    fn begin_mount_async(&mut self) {
        if self.session.is_some() || self.pending_task.is_some() || self.winfsp_token.is_none() {
            return;
        }
        let (Some(ssd_i), Some(hdd_i)) = (self.selected_ssd, self.selected_hdd) else {
            return;
        };

        let mount_target = match self.config.mount_mode {
            MountMode::DriveLetter => {
                let Some(&letter) = self.free_letters.get(self.mount_letter_idx) else {
                    self.status_msg = "No hay letras de unidad libres disponibles.".into();
                    self.is_error = true;
                    return;
                };
                format!("{}:", letter)
            }
            MountMode::EmptyFolder => {
                let trimmed = self.config.mount_folder_path.trim();
                if trimmed.is_empty() {
                    self.status_msg = "Elige una ruta de carpeta destino para el montaje.".into();
                    self.is_error = true;
                    return;
                }
                let p = PathBuf::from(trimmed);
                if p.exists() {
                    self.status_msg =
                        "En modo Carpeta, escribe un nombre de carpeta nueva que aún no exista (WinFsp la crea al montar)."
                            .into();
                    self.is_error = true;
                    return;
                }
                let Some(parent) = p.parent() else {
                    self.status_msg = "Ruta de carpeta de montaje inválida.".into();
                    self.is_error = true;
                    return;
                };
                if !parent.is_dir() {
                    self.status_msg = format!(
                        "La carpeta padre '{}' no existe. Elígela primero.",
                        parent.display()
                    );
                    self.is_error = true;
                    return;
                }
                trimmed.to_string()
            }
        };

        if ssd_i == hdd_i {
            self.status_msg = "El SSD caché y la unidad a acelerar deben ser discos distintos.".into();
            self.is_error = true;
            return;
        }
        let ssd = self.volumes[ssd_i].clone();
        let hdd = self.volumes[hdd_i].clone();
        let cache_bytes = self.compute_selected_cache_bytes(&ssd);

        if cache_bytes < 4 * 1024 * 1024 * 1024 {
            self.status_msg =
                "El SSD necesita al menos 4 GB utilizables (respetando margen libre de salud).".into();
            self.is_error = true;
            return;
        }

        let ssd_file = PathBuf::from(format!("{}:\\RustCache\\rustcache.bin", ssd.letter));
        let clean_sub = self.config.hdd_subfolder.trim().trim_matches('\\').to_string();
        let hdd_root = if clean_sub.is_empty() {
            PathBuf::from(format!("{}:\\", hdd.letter))
        } else {
            PathBuf::from(format!("{}:\\{}", hdd.letter, clean_sub))
        };

        if !hdd_root.is_dir() {
            self.status_msg = format!(
                "La carpeta '{}' no existe en el HDD. Elígela con 'Explorar...'.",
                hdd_root.display()
            );
            self.is_error = true;
            return;
        }
        if self.config.mount_mode == MountMode::EmptyFolder {
            let mp_lower = mount_target.to_ascii_lowercase();
            let hr_lower = hdd_root.to_string_lossy().to_ascii_lowercase();
            let hr_prefix = format!("{}\\", hr_lower.trim_end_matches('\\'));
            if mp_lower == hr_lower || mp_lower.starts_with(&hr_prefix) {
                self.status_msg =
                    "No puedes montar la carpeta acelerada dentro del propio HDD origen (evita bucle infinito)."
                        .into();
                self.is_error = true;
                return;
            }
        }

        self.save_current_config();
        let req = MountRequest {
            ssd_cache_file: ssd_file,
            ssd_disk_index: ssd.physical_disk_index,
            cache_bytes,
            hdd_root,
            mount_target: mount_target.clone(),
            enable_read_ahead: self.config.enable_read_ahead,
            enable_installer_guard: self.config.enable_installer_guard,
            enable_lz4: self.config.enable_lz4,
            enable_game_mode: self.config.enable_game_mode,
            silent_battery_mode: self.config.silent_battery_mode,
            pinned_games: self.config.pinned_games.clone(),
        };

        let (tx, rx) = mpsc::channel();
        self.pending_task = Some((
            format!(
                "Preparando caché SSD sparse ({:.0} GB) y montando en {}...",
                cache_bytes as f64 / 1_073_741_824.0,
                mount_target
            ),
            rx,
        ));
        self.is_error = false;

        thread::spawn(move || {
            let res = MountedCacheSession::start(req);
            let _ = tx.send(AsyncTaskResult::Mounted(res));
        });
    }

    fn begin_unmount_async(&mut self) {
        if self.pending_task.is_some() {
            return;
        }
        let Some(sess) = self.session.take() else {
            return;
        };
        let (tx, rx) = mpsc::channel();
        self.pending_task = Some(("Desmontando y sellando superbloque A/B (CLEAN)...".into(), rx));
        thread::spawn(move || {
            sess.stop_and_seal();
            let _ = tx.send(AsyncTaskResult::Unmounted);
        });
    }

    fn poll_async_task(&mut self) {
        let mut finished = None;
        if let Some((_, rx)) = &self.pending_task {
            if let Ok(res) = rx.try_recv() {
                finished = Some(res);
            }
        }
        if let Some(res) = finished {
            self.pending_task = None;
            match res {
                AsyncTaskResult::Mounted(Ok(sess)) => {
                    let warm = if sess.runtime.ssd_store.recovered_warm {
                        "Índice previo recuperado en caliente (A/B CRC32 OK)."
                    } else {
                        "Caché sparse iniciada en frío."
                    };
                    self.status_msg = format!(
                        "Activo en {} acelerando {}. {}",
                        sess.mount_target,
                        sess.hdd_root.display(),
                        warm
                    );
                    self.is_error = false;
                    self.session = Some(sess);
                }
                AsyncTaskResult::Mounted(Err(err)) => {
                    self.status_msg = err;
                    self.is_error = true;
                }
                AsyncTaskResult::Unmounted => {
                    self.telemetry = CacheTelemetry::default();
                    self.status_msg =
                        "Unidad desmontada y superbloque A/B sellado (CLEAN) para el próximo arranque.".into();
                    self.is_error = false;
                }
            }
        }
    }

    fn draw_disk_card(
        ui: &mut egui::Ui,
        vol: &VolumeDiskInfo,
        selected: bool,
        badge: &str,
        accent: egui::Color32,
        preset: CacheSizePreset,
        show_cache_estimate: bool,
    ) -> bool {
        let fill = if selected {
            accent.linear_multiply(0.18)
        } else {
            egui::Color32::from_rgb(30, 33, 40)
        };
        let stroke = if selected {
            egui::Stroke::new(2.0_f32, accent)
        } else {
            egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(55, 60, 70))
        };

        egui::Frame::none()
            .fill(fill)
            .stroke(stroke)
            .rounding(8.0)
            .inner_margin(9.0)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.colored_label(accent, egui::RichText::new(badge).strong());
                    ui.label(
                        egui::RichText::new(format!("{}:\\  —  {}", vol.letter, vol.model)).strong(),
                    );
                });
                let disk_tag = if vol.is_physical() {
                    format!("Disco #{}", vol.physical_disk_index)
                } else {
                    "Volumen lógico".to_string()
                };
                ui.small(format!(
                    "Libre: {:.0} GB / {:.0} GB  ({})",
                    vol.free_gb(),
                    vol.total_gb(),
                    disk_tag
                ));
                if show_cache_estimate {
                    let bytes = match preset.fixed_bytes() {
                        Some(f) => f.min(vol.max_safe_cache_bytes()),
                        None => vol.recommended_cache_bytes(),
                    };
                    ui.small(format!(
                        "Espacio máx. sparse ({}): {:.0} GB",
                        preset.label(),
                        bytes as f64 / (1024.0 * 1024.0 * 1024.0)
                    ));
                }
            })
            .response
            .interact(egui::Sense::click())
            .clicked()
    }
}

impl eframe::App for RustCacheApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.start_hidden_pending {
            self.start_hidden_pending = false;
            self.window_visible.store(false, Ordering::Release);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }

        if ctx.input(|i| i.viewport().close_requested())
            && self.session.is_some()
            && self.config.minimize_to_tray
            && !self.force_quit.load(Ordering::Acquire)
        {
            self.window_visible.store(false, Ordering::Release);
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }

        self.poll_async_task();

        let is_visible = self.window_visible.load(Ordering::Acquire);
        if is_visible {
            if self.last_ui_poll.elapsed() >= Duration::from_millis(750) {
                if let Some(sess) = &self.session {
                    self.telemetry = sess.runtime.snapshot_telemetry();
                    self.prewarm_progress = sess.runtime.prewarm_progress.lock().unwrap().clone();
                }
                self.last_ui_poll = Instant::now();
            }
            ctx.request_repaint_after(Duration::from_millis(500));
        } else if self.pending_task.is_some() {
            ctx.request_repaint_after(Duration::from_millis(500));
        }

        let locked = self.session.is_some() || self.pending_task.is_some();

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                // Cabecera
                ui.horizontal(|ui| {
                    ui.heading("RustCache v0.4.4 — HDD + SSD");
                    if self.is_admin {
                        ui.colored_label(
                            egui::Color32::from_rgb(120, 220, 140),
                            "[Admin / Global]",
                        );
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add_enabled(!locked, egui::Button::new("Reescanear")).clicked() {
                            self.refresh_disks();
                        }
                        if !self.is_admin
                            && !locked
                            && ui
                                .button("Modo Admin (UAC)")
                                .on_hover_text("Recomendado si ejecutas juegos o launchers como Administrador")
                                .clicked()
                        {
                            match relaunch_as_admin() {
                                Ok(()) => {
                                    self.force_quit.store(true, Ordering::SeqCst);
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                                Err(e) => {
                                    self.status_msg = e;
                                    self.is_error = true;
                                }
                            }
                        }
                    });
                });
                ui.small("64 KB en vivo • 16 Shards Intercalados + Sparse • LZ4 • A/B Crash-Safe • Game Mode • Pre-Warm");
                ui.separator();

                // Banner guiado si WinFsp aún no está instalado
                if self.winfsp_token.is_none() {
                    ui.add_space(6.0);
                    egui::Frame::none()
                        .fill(egui::Color32::from_rgb(55, 28, 28))
                        .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(220, 95, 95)))
                        .rounding(8.0)
                        .inner_margin(10.0)
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.colored_label(
                                    egui::Color32::from_rgb(255, 160, 160),
                                    match &self.winfsp_err {
                                        Some(e) => format!("WinFsp no detectado ({}). Instálalo desde winfsp.dev y reinicia la app.", e),
                                        None => "WinFsp no está instalado. Es necesario una sola vez para el driver firmado (compatible con Secure Boot).".into(),
                                    },
                                );
                                if ui.button("Descargar WinFsp (winfsp.dev)").clicked() {
                                    open_url_in_browser("https://winfsp.dev/rel/");
                                }
                                if ui.button("Reintentar detección").clicked() {
                                    match try_init_winfsp() {
                                        Ok(tok) => {
                                            self.winfsp_token = Some(tok);
                                            self.winfsp_err = None;
                                            self.status_msg = "WinFsp detectado correctamente. Ya puedes combinar tus discos.".into();
                                            self.is_error = false;
                                        }
                                        Err(detail) => {
                                            self.winfsp_err = Some(detail.clone());
                                            self.status_msg = format!("WinFsp: {}", detail);
                                            self.is_error = true;
                                        }
                                    }
                                }
                            });
                        });
                }

                ui.add_space(6.0);

                // Selección de discos: izquierda solo SSDs, derecha solo HDDs (con opción manual de ver todos)
                let mut left_order: Vec<usize> = (0..self.volumes.len())
                    .filter(|&i| self.show_all_drives || !self.volumes[i].is_hdd)
                    .collect();
                if left_order.is_empty() {
                    left_order = (0..self.volumes.len()).collect();
                }
                left_order.sort_by_key(|&i| (self.volumes[i].is_hdd, self.volumes[i].letter));

                let mut right_order: Vec<usize> = (0..self.volumes.len())
                    .filter(|&i| Some(i) != self.selected_ssd && (self.show_all_drives || self.volumes[i].is_hdd))
                    .collect();
                if right_order.is_empty() {
                    right_order = (0..self.volumes.len())
                        .filter(|&i| Some(i) != self.selected_ssd)
                        .collect();
                }
                right_order.sort_by_key(|&i| (!self.volumes[i].is_hdd, self.volumes[i].letter));

                let mut refresh_libs = false;
                ui.columns(2, |cols| {
                    cols[0].horizontal(|ui| {
                        ui.label(egui::RichText::new("1. SSD que actuará como Caché").strong().size(14.5));
                    });
                    cols[0].add_space(4.0);
                    if left_order.is_empty() {
                        cols[0].label("No se detectó ningún SSD.");
                    } else {
                        for idx in left_order {
                            let vol = &self.volumes[idx];
                            let badge = if vol.is_hdd { "[HDD]" } else { "[SSD]" };
                            let accent = if vol.is_hdd {
                                egui::Color32::from_rgb(200, 150, 90)
                            } else {
                                egui::Color32::from_rgb(76, 175, 255)
                            };
                            if Self::draw_disk_card(
                                &mut cols[0],
                                vol,
                                self.selected_ssd == Some(idx),
                                badge,
                                accent,
                                self.config.size_preset,
                                true,
                            ) && !locked
                            {
                                self.selected_ssd = Some(idx);
                                if self.selected_hdd == Some(idx) {
                                    self.selected_hdd = (0..self.volumes.len())
                                        .find(|&j| j != idx && self.volumes[j].is_hdd)
                                        .or_else(|| (0..self.volumes.len()).find(|&j| j != idx));
                                    refresh_libs = true;
                                }
                            }
                            cols[0].add_space(5.0);
                        }
                    }

                    cols[1].horizontal(|ui| {
                        ui.label(egui::RichText::new("2. HDD que deseas acelerar").strong().size(14.5));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.add_enabled(!locked, egui::Checkbox::new(&mut self.show_all_drives, "Ver todos"));
                        });
                    });
                    cols[1].add_space(4.0);
                    if right_order.is_empty() {
                        cols[1].label("No se detectó ningún HDD adicional.");
                    } else {
                        for idx in right_order {
                            let vol = &self.volumes[idx];
                            let badge = if !vol.is_physical() {
                                "[Volumen]"
                            } else if vol.is_hdd {
                                "[HDD]"
                            } else {
                                "[SSD]"
                            };
                            let accent = if vol.is_hdd {
                                egui::Color32::from_rgb(255, 179, 71)
                            } else {
                                egui::Color32::from_rgb(160, 190, 220)
                            };
                            if Self::draw_disk_card(
                                &mut cols[1],
                                vol,
                                self.selected_hdd == Some(idx),
                                badge,
                                accent,
                                self.config.size_preset,
                                false,
                            ) && !locked
                            {
                                self.selected_hdd = Some(idx);
                                refresh_libs = true;
                            }
                            cols[1].add_space(5.0);
                        }
                    }
                });
                if refresh_libs {
                    self.refresh_detected_libraries();
                }

                ui.add_space(6.0);

                // Carpeta origen + Explorar + Tamaño + Destino de montaje (Letra o Carpeta)
                ui.horizontal(|ui| {
                    ui.label("Carpeta HDD:");
                    ui.add_enabled(
                        !locked,
                        egui::TextEdit::singleline(&mut self.config.hdd_subfolder)
                            .hint_text("Vacío = disco completo")
                            .desired_width(205.0),
                    );
                    if ui
                        .add_enabled(!locked && self.selected_hdd.is_some(), egui::Button::new("Explorar..."))
                        .clicked()
                    {
                        let hdd_letter = self.volumes[self.selected_hdd.unwrap()].letter;
                        let start = format!("{}:\\", hdd_letter);
                        if let Some(chosen) = rfd::FileDialog::new().set_directory(&start).pick_folder() {
                            let s = chosen.to_string_lossy().to_string();
                            let prefix = format!("{}:\\", hdd_letter);
                            if s.to_ascii_uppercase().starts_with(&prefix.to_ascii_uppercase()) {
                                self.config.hdd_subfolder = s[prefix.len()..].to_string();
                            } else {
                                self.status_msg = format!("Elige una carpeta dentro de {}:\\.", hdd_letter);
                                self.is_error = true;
                            }
                        }
                    }

                    ui.label("Tamaño:");
                    egui::ComboBox::from_id_salt("cache_size_combo")
                        .selected_text(self.config.size_preset.label())
                        .show_ui(ui, |ui| {
                            if !locked {
                                for p in [
                                    CacheSizePreset::Auto,
                                    CacheSizePreset::Gb16,
                                    CacheSizePreset::Gb32,
                                    CacheSizePreset::Gb64,
                                    CacheSizePreset::Gb128,
                                ] {
                                    ui.selectable_value(&mut self.config.size_preset, p, p.label());
                                }
                            }
                        });
                });

                // Selector de montaje: Letra elegible o Carpeta
                ui.horizontal(|ui| {
                    ui.label("Montar como:");
                    if ui
                        .add_enabled(
                            !locked,
                            egui::RadioButton::new(
                                self.config.mount_mode == MountMode::DriveLetter,
                                "Letra de unidad",
                            ),
                        )
                        .clicked()
                    {
                        self.config.mount_mode = MountMode::DriveLetter;
                    }
                    if ui
                        .add_enabled(
                            !locked,
                            egui::RadioButton::new(
                                self.config.mount_mode == MountMode::EmptyFolder,
                                "Carpeta",
                            ),
                        )
                        .clicked()
                    {
                        self.config.mount_mode = MountMode::EmptyFolder;
                    }

                    match self.config.mount_mode {
                        MountMode::DriveLetter => {
                            let cur_label = self
                                .free_letters
                                .get(self.mount_letter_idx)
                                .map(|c| format!("{}:\\", c))
                                .unwrap_or_else(|| "Ninguna".into());
                            egui::ComboBox::from_id_salt("mount_letter_combo")
                                .width(72.0)
                                .selected_text(cur_label)
                                .show_ui(ui, |ui| {
                                    if !locked {
                                        for (idx, &l) in self.free_letters.iter().enumerate() {
                                            ui.selectable_value(
                                                &mut self.mount_letter_idx,
                                                idx,
                                                format!("{}:\\", l),
                                            );
                                        }
                                    }
                                });
                        }
                        MountMode::EmptyFolder => {
                            ui.add_enabled(
                                !locked,
                                egui::TextEdit::singleline(&mut self.config.mount_folder_path)
                                    .hint_text(r"Ej. C:\JuegosAcelerados (carpeta nueva)")
                                    .desired_width(240.0),
                            );
                            if ui
                                .add_enabled(!locked, egui::Button::new("Elegir ubicación..."))
                                .clicked()
                            {
                                if let Some(parent) = rfd::FileDialog::new().pick_folder() {
                                    let target = parent.join("RustCacheMount");
                                    self.config.mount_folder_path =
                                        target.to_string_lossy().to_string();
                                }
                            }
                        }
                    }
                });

                if !self.detected_libraries.is_empty() && !locked {
                    ui.horizontal_wrapped(|ui| {
                        ui.small("Bibliotecas detectadas:");
                        for lib in self.detected_libraries.clone() {
                            if ui.small_button(&lib).clicked() {
                                self.config.hdd_subfolder = lib;
                            }
                        }
                    });
                }

                ui.add_space(5.0);

                // Opciones automáticas
                ui.horizontal_wrapped(|ui| {
                    if ui.checkbox(&mut self.config.enable_lz4, "Compresión LZ4 (ahorra TBW)").changed() {
                        if let Some(s) = &self.session {
                            s.runtime.lz4_enabled.store(self.config.enable_lz4, Ordering::Relaxed);
                        }
                        self.save_current_config();
                    }
                    if ui.checkbox(&mut self.config.enable_read_ahead, "Read-Ahead").changed() {
                        if let Some(s) = &self.session {
                            s.runtime.read_ahead_enabled.store(self.config.enable_read_ahead, Ordering::Relaxed);
                        }
                        self.save_current_config();
                    }
                    if ui.checkbox(&mut self.config.enable_game_mode, "Game Mode auto").changed() {
                        if let Some(s) = &self.session {
                            s.runtime.game_mode_enabled.store(self.config.enable_game_mode, Ordering::Relaxed);
                        }
                        self.save_current_config();
                    }
                    if ui.checkbox(&mut self.config.enable_installer_guard, "Installer Guard").changed() {
                        if let Some(s) = &self.session {
                            s.runtime.installer_guard_enabled.store(self.config.enable_installer_guard, Ordering::Relaxed);
                        }
                        self.save_current_config();
                    }
                    if ui.checkbox(&mut self.config.silent_battery_mode, "Modo Silencio/Batería").changed() {
                        if let Some(s) = &self.session {
                            s.runtime.silent_battery_manual.store(self.config.silent_battery_mode, Ordering::Relaxed);
                        }
                        self.save_current_config();
                    }
                    if ui.checkbox(&mut self.config.auto_mount_on_start, "Auto-montar").changed() {
                        self.save_current_config();
                    }
                    if ui.checkbox(&mut self.config.minimize_to_tray, "Bandeja").changed() {
                        self.save_current_config();
                    }
                    if ui.checkbox(&mut self.config.start_with_windows, "Iniciar con Windows 11").changed() {
                        match set_windows_autostart(self.config.start_with_windows) {
                            Ok(()) => self.save_current_config(),
                            Err(e) => {
                                self.config.start_with_windows = !self.config.start_with_windows;
                                self.status_msg = e;
                                self.is_error = true;
                            }
                        }
                    }
                });

                ui.add_space(5.0);
                ui.separator();
                ui.add_space(6.0);

                // Acciones principales + Calentar juego (Pre-Warm)
                let can_start = self.winfsp_token.is_some()
                    && !locked
                    && self.selected_ssd.is_some()
                    && self.selected_hdd.is_some();

                ui.horizontal_wrapped(|ui| {
                    let start_btn = egui::Button::new(
                        egui::RichText::new("Combinar y Montar Automáticamente")
                            .strong()
                            .size(14.5),
                    )
                    .min_size(egui::vec2(280.0, 36.0));

                    if ui.add_enabled(can_start, start_btn).clicked() {
                        self.begin_mount_async();
                    }

                    if self.session.is_some() && self.pending_task.is_none() {
                        if ui.button("Desmontar y Guardar").clicked() {
                            self.begin_unmount_async();
                        }
                        if ui
                            .add_enabled(!self.prewarm_progress.running, egui::Button::new("Calentar juego (Pre-Warm)..."))
                            .on_hover_text("Precarga ejecutables, DLLs, shaders y cabeceras del juego al SSD antes de abrirlo")
                            .clicked()
                        {
                            if let Some(sess) = &self.session {
                                if let Some(folder) = rfd::FileDialog::new()
                                    .set_directory(&sess.hdd_root)
                                    .pick_folder()
                                {
                                    match sess.runtime.start_prewarm_folder(folder, 1536) {
                                        Ok(()) => {
                                            self.status_msg = "Iniciando calentamiento del juego en segundo plano...".into();
                                            self.is_error = false;
                                        }
                                        Err(e) => {
                                            self.status_msg = e;
                                            self.is_error = true;
                                        }
                                    }
                                }
                            }
                        }
                        if ui.button("Vaciar caché").clicked() {
                            if let Some(s) = &self.session {
                                s.runtime.clear_cache_safely();
                                self.status_msg = "Caché SSD, L1 RAM y superbloques A/B vaciados de forma segura.".into();
                                self.is_error = false;
                            }
                        }
                    }
                });

                if self.prewarm_progress.running || !self.prewarm_progress.status_text.is_empty() {
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if self.prewarm_progress.running {
                            ui.spinner();
                        }
                        ui.small(&self.prewarm_progress.status_text);
                    });
                }

                ui.add_space(4.0);
                if let Some((task_label, _)) = &self.pending_task {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.colored_label(egui::Color32::from_rgb(100, 190, 255), task_label);
                    });
                } else {
                    let color = if self.is_error {
                        egui::Color32::from_rgb(255, 110, 110)
                    } else {
                        egui::Color32::from_rgb(130, 220, 150)
                    };
                    ui.colored_label(color, &self.status_msg);
                }

                ui.add_space(8.0);

                // Panel de telemetría en vivo
                egui::Frame::none()
                    .fill(egui::Color32::from_rgb(24, 27, 33))
                    .rounding(8.0)
                    .inner_margin(12.0)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let fill = if self.telemetry.total_slots > 0 {
                            (self.telemetry.used_slots as f32 / self.telemetry.total_slots as f32)
                                .clamp(0.0, 1.0)
                        } else {
                            0.0
                        };
                        let total_hits = self.telemetry.l1_hits + self.telemetry.l2_hits;
                        let total_io = total_hits + self.telemetry.cache_misses;
                        let hit_rate = if total_io > 0 {
                            (total_hits as f64 / total_io as f64) * 100.0
                        } else {
                            0.0
                        };
                        let lz4_ratio = if self.telemetry.bytes_physical_written_ssd > 0 {
                            self.telemetry.bytes_logical_promoted as f64
                                / self.telemetry.bytes_physical_written_ssd as f64
                        } else {
                            1.0
                        };

                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("Estado en Vivo").strong());
                            if let Some(ref g) = self.telemetry.active_game_name {
                                ui.colored_label(
                                    egui::Color32::from_rgb(110, 210, 255),
                                    format!("• Game Mode: {}", g),
                                );
                            }
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if self.telemetry.installer_guard_active {
                                    ui.colored_label(
                                        egui::Color32::from_rgb(255, 165, 90),
                                        "Installer Guard activo",
                                    );
                                } else if !self.telemetry.promotions_enabled && self.telemetry.active {
                                    ui.colored_label(
                                        egui::Color32::from_rgb(255, 110, 110),
                                        "Protección térmica SSD (>= 65 °C)",
                                    );
                                } else if self.telemetry.auto_evicting {
                                    ui.colored_label(
                                        egui::Color32::from_rgb(255, 200, 90),
                                        "Auto-Reciclaje CLOCK-LFU activo",
                                    );
                                } else if self.telemetry.active {
                                    ui.colored_label(
                                        egui::Color32::from_rgb(120, 220, 140),
                                        "Acelerando (16 shards + A/B)",
                                    );
                                } else {
                                    ui.label("En espera");
                                }
                            });
                        });

                        ui.add_space(6.0);
                        ui.add(
                            egui::ProgressBar::new(fill)
                                .text(format!("Ocupación SSD: {:.1}%", fill * 100.0)),
                        );

                        ui.add_space(8.0);
                        ui.columns(4, |c| {
                            c[0].label(format!("Hit Rate: {:.1}%", hit_rate));
                            c[1].label(format!("SSD/RAM: {:.1} MB/s", self.telemetry.fast_mb_per_sec));
                            c[2].label(format!("HDD: {:.1} MB/s", self.telemetry.hdd_mb_per_sec));
                            c[3].label(format!(
                                "Ahorrado: {:.2} GB",
                                self.telemetry.bytes_saved_from_hdd as f64 / 1_073_741_824.0
                            ));
                        });
                        ui.add_space(4.0);
                        ui.columns(4, |c| {
                            c[0].small(format!(
                                "LZ4: {:.2}x | Recicl.: {}",
                                lz4_ratio, self.telemetry.evictions_count
                            ));
                            c[1].small(format!(
                                "Read-Ahead: {} blq{}",
                                self.telemetry.read_ahead_prefetched,
                                if self.telemetry.silent_battery_active { " (batería)" } else { "" }
                            ));
                            c[2].small(format!(
                                "L1 RAM: {:.0}/{:.0} MB",
                                self.telemetry.l1_used_mb, self.telemetry.l1_max_mb
                            ));
                            let temp_txt = self
                                .telemetry
                                .ssd_temp_c
                                .map(|t| format!("{} °C", t))
                                .unwrap_or_else(|| "N/D".into());
                            c[3].small(format!(
                                "SSD: {} | Ckpt: {}",
                                temp_txt, self.telemetry.checkpoint_count
                            ));
                        });
                    });

                ui.add_space(8.0);

                // Estadísticas por juego (Top carpetas cacheadas)
                if !self.telemetry.top_games.is_empty() {
                    egui::CollapsingHeader::new("Estadísticas por juego en esta sesión")
                        .default_open(true)
                        .show(ui, |ui| {
                            let games = self.telemetry.top_games.clone();
                            for g in games {
                                let tot = g.hits + g.misses;
                                let hr = if tot > 0 { (g.hits as f64 / tot as f64) * 100.0 } else { 0.0 };
                                ui.horizontal(|ui| {
                                    let tag = if g.is_active_game {
                                        "▶ "
                                    } else if g.is_pinned {
                                        "★ "
                                    } else {
                                        "• "
                                    };
                                    ui.label(format!("{}{}", tag, g.game_name));
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        let pin_lbl = if g.is_pinned { "Desfijar" } else { "Fijar" };
                                        if ui.small_button(pin_lbl).clicked() {
                                            self.toggle_pin_game(&g.game_name);
                                        }
                                        ui.small(format!(
                                            "{:.0} MB en SSD  |  Hit Rate: {:.0}%",
                                            g.cached_mb, hr
                                        ));
                                    });
                                });
                            }
                        });
                }

                // Gestor manual de juegos fijados + guía Steam
                egui::CollapsingHeader::new(format!(
                    "Juegos fijados manualmente ({}) y guía para Steam",
                    self.config.pinned_games.len()
                ))
                .default_open(false)
                .show(ui, |ui| {
                    ui.small("Tip Steam sin volver a descargar: Steam → Parámetros → Almacenamiento → '+' → añade tu unidad montada (ej. G:\\) y abre los juegos desde ahí.");
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.new_pin_input)
                                .hint_text("Ej. Cyberpunk 2077  o  Assetto Corsa")
                                .desired_width(250.0),
                        );
                        if ui.button("Fijar").clicked() {
                            let clean = self.new_pin_input.trim().to_string();
                            if !clean.is_empty() {
                                if !self
                                    .config
                                    .pinned_games
                                    .iter()
                                    .any(|p| p.eq_ignore_ascii_case(&clean))
                                {
                                    self.toggle_pin_game(&clean);
                                }
                                self.new_pin_input.clear();
                            }
                        }
                    });
                    let mut remove_name = None;
                    ui.horizontal_wrapped(|ui| {
                        for game in &self.config.pinned_games {
                            if ui.small_button(format!("✕ {}", game)).clicked() {
                                remove_name = Some(game.clone());
                            }
                        }
                    });
                    if let Some(name) = remove_name {
                        self.toggle_pin_game(&name);
                    }
                });
            });
        });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.force_quit.store(true, Ordering::SeqCst);
        self.save_current_config();
        if let Some((_, rx)) = self.pending_task.take() {
            if let Ok(AsyncTaskResult::Mounted(Ok(sess))) = rx.recv_timeout(Duration::from_secs(5)) {
                sess.stop_and_seal();
            }
        }
        if let Some(sess) = self.session.take() {
            sess.stop_and_seal();
        }
    }
}

fn main() -> eframe::Result<()> {
    let start_minimized = std::env::args().any(|a| a == "--minimized");
    let winfsp_init_res = try_init_winfsp();
    let force_quit = Arc::new(AtomicBool::new(false));

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([860.0, 660.0])
            .with_min_inner_size([740.0, 560.0]),
        ..Default::default()
    };

    let fq_clone = Arc::clone(&force_quit);
    eframe::run_native(
        "RustCache v0.4.4 — Acelerador HDD + SSD",
        options,
        Box::new(move |cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            Ok(Box::new(RustCacheApp::new(
                &cc.egui_ctx,
                winfsp_init_res,
                start_minimized,
                fq_clone,
            )))
        }),
    )
}
