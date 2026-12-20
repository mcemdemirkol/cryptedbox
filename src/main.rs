#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod gf256_rs;
mod i18n;
mod vault;

use eframe::egui;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("CryptedBox — Encrypted File & Photo Vault")
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([880.0, 580.0])
            .with_drag_and_drop(true),
        ..Default::default()
    };

    eframe::run_native(
        "CryptedBox",
        options,
        Box::new(|cc| Ok(Box::new(app::CryptedBoxApp::new(cc)))),
    )
}
