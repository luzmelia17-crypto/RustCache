use eframe::egui;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, TrayIcon, TrayIconBuilder, TrayIconEvent};

pub struct TrayController {
    _tray: TrayIcon,
}

fn build_embedded_icon() -> Result<Icon, String> {
    const W: usize = 32;
    const H: usize = 32;
    let mut rgba = vec![0u8; W * H * 4];

    for y in 0..H {
        for x in 0..W {
            let idx = (y * W + x) * 4;
            let dx = (x as f32) - 15.5;
            let dy = (y as f32) - 15.5;
            let dist = (dx * dx + dy * dy).sqrt();

            if dist <= 14.5 {
                let is_border = dist >= 12.2;
                let is_bolt = ((13..=19).contains(&x) && (7..=15).contains(&y) && (x + y) <= 30)
                    || ((11..=20).contains(&x) && (14..=17).contains(&y))
                    || ((13..=19).contains(&x) && (17..=24).contains(&y) && (x + y) >= 33);

                if is_bolt {
                    rgba[idx] = 255;
                    rgba[idx + 1] = 210;
                    rgba[idx + 2] = 75;
                    rgba[idx + 3] = 255;
                } else if is_border {
                    rgba[idx] = 76;
                    rgba[idx + 1] = 175;
                    rgba[idx + 2] = 255;
                    rgba[idx + 3] = 255;
                } else {
                    rgba[idx] = 24;
                    rgba[idx + 1] = 32;
                    rgba[idx + 2] = 48;
                    rgba[idx + 3] = 255;
                }
            }
        }
    }

    Icon::from_rgba(rgba, W as u32, H as u32)
        .map_err(|e| format!("Error creando icono de bandeja: {}", e))
}

impl TrayController {
    pub fn start(
        egui_ctx: egui::Context,
        force_quit: Arc<AtomicBool>,
        window_visible: Arc<AtomicBool>,
    ) -> Option<Self> {
        let icon = build_embedded_icon().ok()?;
        let menu = Menu::new();
        let show_item = MenuItem::new("Abrir RustCache", true, None);
        let quit_item = MenuItem::new("Salir y Guardar Caché", true, None);
        let show_id: MenuId = show_item.id().clone();
        let quit_id: MenuId = quit_item.id().clone();

        let _ = menu.append(&show_item);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&quit_item);

        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("RustCache v0.4.1 — Acelerador HDD + SSD")
            .with_icon(icon)
            .build()
            .ok()?;

        thread::spawn(move || {
            let menu_rx = MenuEvent::receiver();
            let tray_rx = TrayIconEvent::receiver();
            loop {
                while let Ok(ev) = menu_rx.try_recv() {
                    if ev.id == show_id {
                        window_visible.store(true, Ordering::Release);
                        egui_ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        egui_ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                        egui_ctx.request_repaint();
                    } else if ev.id == quit_id {
                        force_quit.store(true, Ordering::SeqCst);
                        window_visible.store(true, Ordering::Release);
                        egui_ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        egui_ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        egui_ctx.request_repaint();
                        return;
                    }
                }
                while let Ok(ev) = tray_rx.try_recv() {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        ..
                    } = ev
                    {
                        window_visible.store(true, Ordering::Release);
                        egui_ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        egui_ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                        egui_ctx.request_repaint();
                    }
                }
                if force_quit.load(Ordering::Acquire) {
                    return;
                }
                thread::sleep(Duration::from_millis(120));
            }
        });

        Some(Self { _tray: tray })
    }
}
