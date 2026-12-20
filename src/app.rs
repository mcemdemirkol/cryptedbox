//! CryptedBox — Clean, single-window Rust + egui desktop UI with instant EN / TR switching.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Color32, ColorImage, CornerRadius, FontData, FontDefinitions, FontFamily, Key, RichText,
    Stroke, TextureHandle, TextureOptions, Vec2,
};
use zeroize::Zeroizing;

use crate::i18n::Lang;
use crate::vault::{
    generate_keyfile, inspect_personal_vault, is_vault_dir, PersonalVault, VaultInspectInfo,
    VaultItem,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum KindFilter {
    All,
    Image,
    Text,
    File,
}

enum BgMessage {
    Unlocked(Result<(PersonalVault, Vec<VaultItem>), String>),
    Imported {
        vault: PersonalVault,
        added: usize,
        failed: usize,
        last_err: Option<String>,
    },
}

enum PreviewContent {
    None,
    Image {
        texture: TextureHandle,
        width: usize,
        height: usize,
        repaired: usize,
    },
    Text {
        content: String,
        repaired: usize,
    },
    ExternalFile,
    Error(String),
}

fn format_size(n: u64) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KiB", n as f64 / 1024.0)
    } else {
        format!("{:.2} MiB", n as f64 / (1024.0 * 1024.0))
    }
}

fn decode_color_image(bytes: &[u8]) -> Result<(ColorImage, usize, usize), String> {
    let img = image::load_from_memory(bytes).map_err(|e| format!("Failed to decode image: {e}"))?;
    let rgba = img.to_rgba8();
    let (w, h) = (rgba.width() as usize, rgba.height() as usize);
    let color = ColorImage::from_rgba_unmultiplied([w, h], rgba.as_raw());
    Ok((color, w, h))
}

fn install_system_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let segoe = Path::new(r"C:\Windows\Fonts\segoeui.ttf");
    if let Ok(bytes) = std::fs::read(segoe) {
        fonts
            .font_data
            .insert("segoe_ui".to_owned(), FontData::from_owned(bytes).into());
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "segoe_ui".to_owned());
    }
    let consolas = Path::new(r"C:\Windows\Fonts\consola.ttf");
    if let Ok(bytes) = std::fs::read(consolas) {
        fonts
            .font_data
            .insert("consolas".to_owned(), FontData::from_owned(bytes).into());
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "consolas".to_owned());
    }
    ctx.set_fonts(fonts);
}

fn apply_dark_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = Color32::from_rgb(17, 21, 28);
    visuals.window_fill = Color32::from_rgb(22, 28, 38);
    visuals.extreme_bg_color = Color32::from_rgb(12, 16, 22);
    visuals.faint_bg_color = Color32::from_rgb(24, 31, 42);
    visuals.widgets.noninteractive.bg_fill = Color32::from_rgb(24, 31, 42);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(40, 50, 68));
    visuals.widgets.noninteractive.fg_stroke =
        Stroke::new(1.0_f32, Color32::from_rgb(226, 234, 244));
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(33, 44, 60);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(52, 66, 88));
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(44, 58, 80);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(80, 120, 180));
    visuals.widgets.active.bg_fill = Color32::from_rgb(37, 99, 235);
    visuals.selection.bg_fill = Color32::from_rgb(30, 64, 130);
    visuals.selection.stroke = Stroke::new(1.0_f32, Color32::from_rgb(96, 165, 250));
    ctx.options_mut(|o| o.theme_preference = egui::ThemePreference::Dark);
    ctx.set_theme(egui::Theme::Dark);
    ctx.set_visuals_of(egui::Theme::Dark, visuals.clone());
    ctx.set_visuals_of(egui::Theme::Light, visuals.clone());
    ctx.set_visuals(visuals);
}

fn lang_switcher_ui(ui: &mut egui::Ui, lang: &mut Lang) {
    let en_btn = egui::Button::new(RichText::new("EN").size(11.5).strong().color(
        if *lang == Lang::En {
            Color32::WHITE
        } else {
            Color32::from_rgb(148, 163, 184)
        },
    ))
    .fill(if *lang == Lang::En {
        Color32::from_rgb(37, 99, 235)
    } else {
        Color32::from_rgb(28, 36, 50)
    });

    let tr_btn = egui::Button::new(RichText::new("TR").size(11.5).strong().color(
        if *lang == Lang::Tr {
            Color32::WHITE
        } else {
            Color32::from_rgb(148, 163, 184)
        },
    ))
    .fill(if *lang == Lang::Tr {
        Color32::from_rgb(37, 99, 235)
    } else {
        Color32::from_rgb(28, 36, 50)
    });

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 3.0;
        if ui.add(en_btn).clicked() {
            *lang = Lang::En;
        }
        if ui.add(tr_btn).clicked() {
            *lang = Lang::Tr;
        }
    });
}

pub struct CryptedBoxApp {
    lang: Lang,

    // Lock screen state
    vault_dir_input: String,
    cached_inspect: Option<Result<VaultInspectInfo, String>>,
    last_inspected_dir: String,
    keyfile_path: Option<PathBuf>,
    password: Zeroizing<String>,
    show_password: bool,
    new_payload_rs: bool,
    new_kdf_strong: bool,
    lock_status: String,
    lock_status_is_err: bool,

    // Unlocked gallery state
    vault: Option<PersonalVault>,
    items: Vec<VaultItem>,
    thumbs: HashMap<String, TextureHandle>,
    selected_id: Option<String>,
    preview: PreviewContent,
    filter: KindFilter,
    search_query: String,
    strip_exif: bool,
    autolock_mins: u64,
    last_activity: Instant,
    gallery_status: String,
    confirm_delete_id: Option<String>,

    // Fullscreen RAM image viewer
    fullscreen_open: bool,

    // Background worker
    busy_msg: Option<String>,
    bg_rx: Option<Receiver<BgMessage>>,
}

impl CryptedBoxApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        install_system_fonts(&cc.egui_ctx);
        apply_dark_theme(&cc.egui_ctx);

        let default_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("vault")))
            .unwrap_or_else(|| PathBuf::from("vault"));

        let mut app = Self {
            lang: Lang::En,

            vault_dir_input: default_dir.to_string_lossy().to_string(),
            cached_inspect: None,
            last_inspected_dir: String::new(),
            keyfile_path: None,
            password: Zeroizing::new(String::new()),
            show_password: false,
            new_payload_rs: true,
            new_kdf_strong: false,
            lock_status: String::new(),
            lock_status_is_err: false,

            vault: None,
            items: Vec::new(),
            thumbs: HashMap::new(),
            selected_id: None,
            preview: PreviewContent::None,
            filter: KindFilter::All,
            search_query: String::new(),
            strip_exif: true,
            autolock_mins: 15,
            last_activity: Instant::now(),
            gallery_status: String::new(),
            confirm_delete_id: None,

            fullscreen_open: false,

            busy_msg: None,
            bg_rx: None,
        };
        app.refresh_dir_inspect();
        app
    }

    fn t<'a>(&self, en: &'a str, tr: &'a str) -> &'a str {
        self.lang.pick(en, tr)
    }

    fn refresh_dir_inspect(&mut self) {
        let trimmed = self.vault_dir_input.trim().to_string();
        self.last_inspected_dir = trimmed.clone();
        let path = PathBuf::from(&trimmed);
        if is_vault_dir(&path) {
            self.cached_inspect = Some(inspect_personal_vault(&path));
        } else {
            self.cached_inspect = None;
        }
    }

    fn start_open_or_create(&mut self, create_new: bool, ctx: &egui::Context) {
        let dir = PathBuf::from(self.vault_dir_input.trim());
        let pw = self.password.as_str().to_string();
        let kf = self.keyfile_path.clone();
        if pw.is_empty() && kf.is_none() {
            self.lock_status = self
                .t(
                    "Enter a password or select/generate a .key keyfile.",
                    "Bir parola girin veya bir .key anahtar dosyası seçin/üretin.",
                )
                .into();
            self.lock_status_is_err = true;
            return;
        }

        let rs = self.new_payload_rs;
        let strong = self.new_kdf_strong;
        self.busy_msg = Some(if create_new {
            self.t(
                "Creating new vault with Argon2id...",
                "Argon2id ile yeni kasa oluşturuluyor...",
            )
            .into()
        } else {
            self.t(
                "Deriving key with Argon2id and unlocking vault...",
                "Argon2id ile anahtar türetiliyor ve kasa açılıyor...",
            )
            .into()
        });
        self.lock_status.clear();
        self.lock_status_is_err = false;

        let (tx, rx) = mpsc::channel();
        self.bg_rx = Some(rx);
        let ctx_clone = ctx.clone();

        thread::spawn(move || {
            let mut pv = PersonalVault::new(dir);
            let res = if create_new {
                pv.create(&pw, kf.as_deref(), rs, strong).map(|_| {
                    let list = pv.list_items();
                    (pv, list)
                })
            } else {
                pv.unlock(&pw, kf.as_deref()).map(|list| (pv, list))
            };
            let _ = tx.send(BgMessage::Unlocked(res));
            ctx_clone.request_repaint();
        });
    }

    fn start_import(&mut self, paths: Vec<PathBuf>, ctx: &egui::Context) {
        if paths.is_empty() || self.busy_msg.is_some() {
            return;
        }
        let Some(mut vault) = self.vault.take() else {
            return;
        };
        let strip_exif = self.strip_exif;
        let total = paths.len();
        self.busy_msg = Some(match self.lang {
            Lang::En => format!("Encrypting and importing {total} item(s)..."),
            Lang::Tr => format!("{total} dosya şifrelenip kasaya ekleniyor..."),
        });

        let (tx, rx) = mpsc::channel();
        self.bg_rx = Some(rx);
        let ctx_clone = ctx.clone();

        thread::spawn(move || {
            let mut added = 0usize;
            let mut failed = 0usize;
            let mut last_err = None;
            for p in paths {
                match vault.add_file(&p, strip_exif) {
                    Ok(_) => added += 1,
                    Err(e) => {
                        failed += 1;
                        last_err = Some(format!("{}: {e}", p.display()));
                    }
                }
            }
            let _ = tx.send(BgMessage::Imported {
                vault,
                added,
                failed,
                last_err,
            });
            ctx_clone.request_repaint();
        });
    }

    fn poll_background(&mut self, ctx: &egui::Context) {
        let msg = match &self.bg_rx {
            Some(rx) => rx.try_recv().ok(),
            None => None,
        };
        let Some(msg) = msg else {
            return;
        };
        self.bg_rx = None;
        self.busy_msg = None;

        match msg {
            BgMessage::Unlocked(Ok((pv, items))) => {
                self.password = Zeroizing::new(String::new());
                let notes = if pv.last_repair_notes.is_empty() {
                    self.t(
                        "All integrity checks passed.",
                        "Tüm bütünlük kontrolleri temiz.",
                    )
                    .to_string()
                } else {
                    pv.last_repair_notes.join(" | ")
                };
                self.gallery_status = match self.lang {
                    Lang::En => format!("Vault unlocked: {} — {notes}", pv.vault_dir.display()),
                    Lang::Tr => format!("Kasa açıldı: {} — {notes}", pv.vault_dir.display()),
                };
                self.items = items;
                self.vault = Some(pv);
                self.thumbs.clear();
                self.selected_id = None;
                self.preview = PreviewContent::None;
                self.confirm_delete_id = None;
                self.fullscreen_open = false;
                self.last_activity = Instant::now();
                self.load_missing_thumbnails(ctx);
            }
            BgMessage::Unlocked(Err(e)) => {
                self.lock_status = format!("{}: {e}", self.t("Error", "Hata"));
                self.lock_status_is_err = true;
            }
            BgMessage::Imported {
                vault,
                added,
                failed,
                last_err,
            } => {
                self.items = vault.list_items();
                self.vault = Some(vault);
                self.last_activity = Instant::now();
                self.load_missing_thumbnails(ctx);
                self.gallery_status = match (self.lang, failed) {
                    (Lang::En, 0) => format!("Encrypted and added {added} item(s) to vault."),
                    (Lang::Tr, 0) => format!("{added} öğe şifrelenerek kasaya eklendi."),
                    (Lang::En, _) => format!(
                        "Added {added}, failed {failed} ({})",
                        last_err.unwrap_or_default()
                    ),
                    (Lang::Tr, _) => format!(
                        "{added} eklendi, {failed} hata ({})",
                        last_err.unwrap_or_default()
                    ),
                };
            }
        }
    }

    fn load_missing_thumbnails(&mut self, ctx: &egui::Context) {
        let Some(vault) = &self.vault else {
            return;
        };
        for it in &self.items {
            if !it.has_thumb || self.thumbs.contains_key(&it.file_id) {
                continue;
            }
            if let Ok(Some(bytes)) = vault.read_thumbnail_bytes(&it.file_id) {
                if let Ok((color, _, _)) = decode_color_image(&bytes) {
                    let tex = ctx.load_texture(
                        format!("thumb_{}", it.file_id),
                        color,
                        TextureOptions::LINEAR,
                    );
                    self.thumbs.insert(it.file_id.clone(), tex);
                }
            }
        }
    }

    fn select_item(&mut self, file_id: String, ctx: &egui::Context) {
        self.last_activity = Instant::now();
        self.confirm_delete_id = None;
        self.selected_id = Some(file_id.clone());
        let Some(vault) = &self.vault else {
            return;
        };
        let Some(item) = vault.get_item(&file_id).cloned() else {
            self.preview = PreviewContent::None;
            return;
        };

        if item.kind == "image" {
            match vault.read_file_bytes(&file_id) {
                Ok((bytes, rep)) => match decode_color_image(&bytes) {
                    Ok((color, w, h)) => {
                        let tex = ctx.load_texture(
                            format!("preview_{file_id}"),
                            color,
                            TextureOptions::LINEAR,
                        );
                        self.preview = PreviewContent::Image {
                            texture: tex,
                            width: w,
                            height: h,
                            repaired: rep,
                        };
                    }
                    Err(e) => self.preview = PreviewContent::Error(e),
                },
                Err(e) => self.preview = PreviewContent::Error(e),
            }
        } else if item.kind == "text" {
            match vault.read_file_bytes(&file_id) {
                Ok((bytes, rep)) => {
                    let slice = &bytes[..bytes.len().min(65536)];
                    let content = String::from_utf8_lossy(slice).to_string();
                    self.preview = PreviewContent::Text {
                        content,
                        repaired: rep,
                    };
                }
                Err(e) => self.preview = PreviewContent::Error(e),
            }
        } else {
            self.preview = PreviewContent::ExternalFile;
        }
    }

    pub fn lock_vault(&mut self, reason: Option<&str>) {
        if let Some(mut v) = self.vault.take() {
            v.lock();
        }
        self.items.clear();
        self.thumbs.clear();
        self.selected_id = None;
        self.preview = PreviewContent::None;
        self.confirm_delete_id = None;
        self.fullscreen_open = false;
        self.password = Zeroizing::new(String::new());
        self.refresh_dir_inspect();
        self.lock_status = reason
            .unwrap_or(self.t(
                "Vault locked — RAM key zeroized and temporary files wiped.",
                "Kasa kilitlendi — RAM anahtarı sıfırlandı, geçici dosyalar silindi.",
            ))
            .to_string();
        self.lock_status_is_err = false;
    }

    fn filtered_items(&self) -> Vec<VaultItem> {
        let q = self.search_query.trim().to_lowercase();
        self.items
            .iter()
            .filter(|it| {
                let kind_ok = match self.filter {
                    KindFilter::All => true,
                    KindFilter::Image => it.kind == "image",
                    KindFilter::Text => it.kind == "text",
                    KindFilter::File => it.kind == "file",
                };
                kind_ok && (q.is_empty() || it.name.to_lowercase().contains(&q))
            })
            .cloned()
            .collect()
    }

    fn step_fullscreen_image(&mut self, delta: isize, ctx: &egui::Context) {
        let images: Vec<String> = self
            .items
            .iter()
            .filter(|i| i.kind == "image")
            .map(|i| i.file_id.clone())
            .collect();
        if images.is_empty() {
            return;
        }
        let cur = self
            .selected_id
            .as_ref()
            .and_then(|id| images.iter().position(|x| x == id))
            .unwrap_or(0) as isize;
        let next = (cur + delta).rem_euclid(images.len() as isize) as usize;
        self.select_item(images[next].clone(), ctx);
    }

    fn render_lock_screen(&mut self, ctx: &egui::Context) {
        let lang = self.lang;
        if self.vault_dir_input.trim() != self.last_inspected_dir {
            self.refresh_dir_inspect();
        }
        let vault_exists = is_vault_dir(Path::new(self.vault_dir_input.trim()));

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space((ui.available_height() - 410.0).max(24.0) * 0.42);

                egui::Frame::new()
                    .fill(Color32::from_rgb(24, 31, 43))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(44, 56, 76)))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(egui::Margin::same(22))
                    .show(ui, |ui| {
                        ui.set_width(660.0);
                        ui.with_layout(egui::Layout::top_down(egui::Align::LEFT), |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("CRYPTEDBOX")
                                        .size(20.0)
                                        .strong()
                                        .color(Color32::from_rgb(240, 246, 252)),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        lang_switcher_ui(ui, &mut self.lang);
                                    },
                                );
                            });
                            ui.label(
                                RichText::new(self.t(
                                    "Unlock with your key to access all files and photos; locking wipes RAM keys immediately.",
                                    "Tek anahtarınızla kasanızı açın; kapatınca RAM anahtarı sıfırlanır ve her şey kilitli kalır.",
                                ))
                                .size(12.5)
                                .color(Color32::from_rgb(142, 156, 178)),
                            );
                            ui.add_space(16.0);

                            let label_w = 112.0;
                            let input_w = 353.0;
                            let row_h = 28.0;

                            // 1. Vault Folder
                            ui.horizontal(|ui| {
                                ui.add_sized(
                                    [label_w, row_h],
                                    egui::Label::new(self.t("Vault Folder:", "Kasa Klasörü:")),
                                );
                                ui.add_sized(
                                    [input_w, row_h],
                                    egui::TextEdit::singleline(&mut self.vault_dir_input),
                                );
                                if ui
                                    .add_sized(
                                        [150.0, row_h],
                                        egui::Button::new(self.t("Browse", "Klasör Seç")),
                                    )
                                    .clicked()
                                {
                                    if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                                        self.vault_dir_input = dir.to_string_lossy().to_string();
                                        self.refresh_dir_inspect();
                                    }
                                }
                            });
                            ui.add_space(8.0);

                            // 2. Keyfile
                            ui.horizontal(|ui| {
                                ui.add_sized(
                                    [label_w, row_h],
                                    egui::Label::new(self.t("Keyfile (.key):", "Anahtar (.key):")),
                                );
                                let mut kf_disp = self
                                    .keyfile_path
                                    .as_ref()
                                    .map(|p| p.to_string_lossy().to_string())
                                    .unwrap_or_default();
                                ui.add_sized(
                                    [input_w, row_h],
                                    egui::TextEdit::singleline(&mut kf_disp)
                                        .hint_text(self.t(
                                            "Optional — use .key alone or password + .key",
                                            "İsteğe bağlı — yalnız .key veya parola + .key",
                                        ))
                                        .interactive(false),
                                );
                                if ui
                                    .add_sized(
                                        [44.0, row_h],
                                        egui::Button::new(self.t("Pick", "Seç")),
                                    )
                                    .clicked()
                                {
                                    if let Some(p) = rfd::FileDialog::new()
                                        .add_filter("Keyfile", &["key"])
                                        .add_filter("All", &["*"])
                                        .pick_file()
                                    {
                                        self.keyfile_path = Some(p);
                                    }
                                }
                                let new_key_btn = egui::Button::new(
                                    RichText::new(self.t("New .key", "Yeni .key"))
                                        .color(Color32::WHITE),
                                )
                                .fill(Color32::from_rgb(15, 118, 110));
                                if ui.add_sized([66.0, row_h], new_key_btn).clicked() {
                                    if let Some(dst) = rfd::FileDialog::new()
                                        .set_file_name("cryptedbox.key")
                                        .add_filter("Keyfile", &["key"])
                                        .save_file()
                                    {
                                        match generate_keyfile(&dst) {
                                            Ok(created) => {
                                                self.keyfile_path = Some(created.clone());
                                                self.lock_status = match self.lang {
                                                    Lang::En => format!(
                                                        "512-bit .key created: {} (keep it safe!)",
                                                        created.display()
                                                    ),
                                                    Lang::Tr => format!(
                                                        "512-bit .key anahtarı üretildi: {} (güvenli yerde saklayın!)",
                                                        created.display()
                                                    ),
                                                };
                                                self.lock_status_is_err = false;
                                            }
                                            Err(e) => {
                                                self.lock_status = e;
                                                self.lock_status_is_err = true;
                                            }
                                        }
                                    }
                                }
                                if ui
                                    .add_sized(
                                        [30.0, row_h],
                                        egui::Button::new(self.t("X", "Sil")),
                                    )
                                    .clicked()
                                {
                                    self.keyfile_path = None;
                                }
                            });
                            ui.add_space(8.0);

                            // 3. Password / PIN
                            ui.horizontal(|ui| {
                                ui.add_sized(
                                    [label_w, row_h],
                                    egui::Label::new(self.t("Password / PIN:", "Parola / PIN:")),
                                );
                                let pw_resp = ui.add_sized(
                                    [input_w, row_h],
                                    egui::TextEdit::singleline(&mut *self.password)
                                        .password(!self.show_password)
                                        .hint_text(lang.pick(
                                            "Leave blank if using a .key file alone",
                                            "Yalnız .key kullanıyorsanız boş bırakılabilir",
                                        )),
                                );
                                if pw_resp.lost_focus()
                                    && ui.input(|i| i.key_pressed(Key::Enter))
                                    && vault_exists
                                    && self.busy_msg.is_none()
                                {
                                    self.start_open_or_create(false, ctx);
                                }
                                let toggle_lbl = if self.show_password {
                                    self.t("Hide", "Gizle")
                                } else {
                                    self.t("Show", "Göster")
                                };
                                if ui
                                    .add_sized([150.0, row_h], egui::Button::new(toggle_lbl))
                                    .clicked()
                                {
                                    self.show_password = !self.show_password;
                                }
                            });

                            ui.add_space(10.0);

                            // Folder status
                            match &self.cached_inspect {
                                Some(Ok(info)) => {
                                    let msg = match self.lang {
                                        Lang::En => {
                                            let kf = if info.use_keyfile { "REQUIRED" } else { "None" };
                                            let rs = if info.payload_rs { "On RS(136,128)" } else { "Off" };
                                            let rep = if info.header_repaired_bytes > 0 {
                                                format!(" | {} header byte(s) repairable!", info.header_repaired_bytes)
                                            } else {
                                                String::new()
                                            };
                                            format!("Vault detected -> Keyfile: {kf} | Payload RS: {rs}{rep}")
                                        }
                                        Lang::Tr => {
                                            let kf = if info.use_keyfile { "GEREKLİ" } else { "Yok" };
                                            let rs = if info.payload_rs { "Açık RS(136,128)" } else { "Kapalı" };
                                            let rep = if info.header_repaired_bytes > 0 {
                                                format!(" | Başlıkta {} B onarılabilir!", info.header_repaired_bytes)
                                            } else {
                                                String::new()
                                            };
                                            format!("Mevcut kasa algılandı -> Anahtar Dosyası: {kf} | Gövde RS: {rs}{rep}")
                                        }
                                    };
                                    ui.label(
                                        RichText::new(msg).color(Color32::from_rgb(52, 211, 153)),
                                    );
                                }
                                Some(Err(e)) => {
                                    ui.label(
                                        RichText::new(format!(
                                            "{}: {e}",
                                            self.t("Failed to inspect vault", "Kasa başlığı okunamadı")
                                        ))
                                        .color(Color32::from_rgb(248, 113, 113)),
                                    );
                                }
                                None => {
                                    ui.label(
                                        RichText::new(self.t(
                                            "No vault in this folder yet. Set your key and click 'Create New Vault'.",
                                            "Bu klasörde henüz kasa yok. Anahtarınızı belirleyip 'Yeni Kasa Oluştur'a basın.",
                                        ))
                                        .color(Color32::from_rgb(148, 163, 184)),
                                    );
                                    ui.add_space(4.0);
                                    ui.horizontal(|ui| {
                                        ui.checkbox(
                                            &mut self.new_payload_rs,
                                            lang.pick(
                                                "Reed-Solomon RS(136, 128) repair (recommended)",
                                                "Reed-Solomon RS(136, 128) koruması (önerilen)",
                                            ),
                                        );
                                        ui.checkbox(
                                            &mut self.new_kdf_strong,
                                            lang.pick(
                                                "Strong Argon2id (256 MiB)",
                                                "Güçlü Argon2id (256 MiB)",
                                            ),
                                        );
                                    });
                                }
                            }

                            ui.add_space(12.0);

                            let busy = self.busy_msg.is_some();
                            ui.horizontal(|ui| {
                                let open_btn = egui::Button::new(
                                    RichText::new(self.t("Unlock Vault", "Kasayı Aç"))
                                        .size(14.5)
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(if vault_exists && !busy {
                                    Color32::from_rgb(37, 99, 235)
                                } else {
                                    Color32::from_rgb(30, 48, 82)
                                })
                                .min_size(Vec2::new(355.0, 38.0));

                                if ui.add_enabled(vault_exists && !busy, open_btn).clicked() {
                                    self.start_open_or_create(false, ctx);
                                }

                                let create_btn = egui::Button::new(
                                    RichText::new(self.t("Create New Vault", "Yeni Kasa Oluştur"))
                                        .size(14.5)
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(if !vault_exists && !busy {
                                    Color32::from_rgb(15, 118, 110)
                                } else {
                                    Color32::from_rgb(22, 54, 56)
                                })
                                .min_size(Vec2::new(265.0, 38.0));

                                if ui.add_enabled(!vault_exists && !busy, create_btn).clicked() {
                                    self.start_open_or_create(true, ctx);
                                }
                            });

                            if let Some(msg) = &self.busy_msg {
                                ui.add_space(8.0);
                                ui.horizontal(|ui| {
                                    ui.spinner();
                                    ui.label(
                                        RichText::new(msg).color(Color32::from_rgb(147, 197, 253)),
                                    );
                                });
                            } else if !self.lock_status.is_empty() {
                                ui.add_space(8.0);
                                let col = if self.lock_status_is_err {
                                    Color32::from_rgb(248, 113, 113)
                                } else {
                                    Color32::from_rgb(52, 211, 153)
                                };
                                ui.label(RichText::new(&self.lock_status).color(col));
                            }
                        });
                    });
            });
        });
    }

    fn render_unlocked_screen(&mut self, ctx: &egui::Context) {
        let lang = self.lang;
        if self.autolock_mins > 0
            && self.busy_msg.is_none()
            && self.last_activity.elapsed() >= Duration::from_secs(self.autolock_mins * 60)
        {
            let msg = self
                .t(
                    "Vault auto-locked due to inactivity.",
                    "Hareketsizlik nedeniyle kasa otomatik kilitlendi.",
                )
                .to_string();
            self.lock_vault(Some(&msg));
            return;
        }

        if ctx.input(|i| i.pointer.any_pressed() || !i.events.is_empty()) {
            self.last_activity = Instant::now();
        }

        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .filter(|p| p.is_file())
                .collect()
        });
        if !dropped.is_empty() {
            self.start_import(dropped, ctx);
        }

        let filtered = self.filtered_items();
        let vault_name = self
            .vault
            .as_ref()
            .and_then(|v| v.vault_dir.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("vault")
            .to_string();

        // Top bar
        egui::TopBottomPanel::top("top_bar")
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(21, 27, 36))
                    .inner_margin(egui::Margin::symmetric(14, 10))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(38, 48, 66))),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let banner = match self.lang {
                        Lang::En => format!(
                            "UNLOCKED ({vault_name}) — {}/{} items",
                            filtered.len(),
                            self.items.len()
                        ),
                        Lang::Tr => format!(
                            "KASA AÇIK ({vault_name}) — {}/{} öğe",
                            filtered.len(),
                            self.items.len()
                        ),
                    };
                    ui.label(
                        RichText::new(banner)
                            .strong()
                            .color(Color32::from_rgb(52, 211, 153)),
                    );

                    ui.separator();

                    egui::ComboBox::from_id_salt("kind_filter")
                        .selected_text(match self.filter {
                            KindFilter::All => self.t("All", "Tümü"),
                            KindFilter::Image => self.t("Photos", "Fotoğraflar"),
                            KindFilter::Text => self.t("Text", "Metinler"),
                            KindFilter::File => self.t("Other Files", "Diğer Dosyalar"),
                        })
                        .width(100.0)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut self.filter,
                                KindFilter::All,
                                lang.pick("All", "Tümü"),
                            );
                            ui.selectable_value(
                                &mut self.filter,
                                KindFilter::Image,
                                lang.pick("Photos", "Fotoğraflar"),
                            );
                            ui.selectable_value(
                                &mut self.filter,
                                KindFilter::Text,
                                lang.pick("Text", "Metinler"),
                            );
                            ui.selectable_value(
                                &mut self.filter,
                                KindFilter::File,
                                lang.pick("Other Files", "Diğer Dosyalar"),
                            );
                        });

                    ui.add(
                        egui::TextEdit::singleline(&mut self.search_query)
                            .hint_text(lang.pick("Search...", "Dosya ara..."))
                            .desired_width(140.0),
                    );

                    let add_btn = egui::Button::new(
                        RichText::new(lang.pick("+ Add Files", "+ Dosya / Foto Ekle"))
                            .strong()
                            .color(Color32::WHITE),
                    )
                    .fill(Color32::from_rgb(37, 99, 235));
                    if ui.add_enabled(self.busy_msg.is_none(), add_btn).clicked() {
                        if let Some(files) = rfd::FileDialog::new().pick_files() {
                            self.start_import(files, ctx);
                        }
                    }

                    ui.checkbox(
                        &mut self.strip_exif,
                        lang.pick("Strip EXIF", "EXIF temizle"),
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let lock_btn = egui::Button::new(
                            RichText::new(self.t("Lock Vault", "Kasayı Kilitle"))
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(Color32::from_rgb(153, 27, 27));
                        if ui.add_enabled(self.busy_msg.is_none(), lock_btn).clicked() {
                            self.lock_vault(None);
                            return;
                        }

                        lang_switcher_ui(ui, &mut self.lang);

                        let autolock_txt = if self.autolock_mins == 0 {
                            self.t("Off", "Kapalı").to_string()
                        } else {
                            match self.lang {
                                Lang::En => format!("{} min", self.autolock_mins),
                                Lang::Tr => format!("{} dk", self.autolock_mins),
                            }
                        };
                        egui::ComboBox::from_id_salt("autolock_combo")
                            .selected_text(autolock_txt)
                            .width(66.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut self.autolock_mins,
                                    5,
                                    lang.pick("5 min", "5 dk"),
                                );
                                ui.selectable_value(
                                    &mut self.autolock_mins,
                                    15,
                                    lang.pick("15 min", "15 dk"),
                                );
                                ui.selectable_value(
                                    &mut self.autolock_mins,
                                    30,
                                    lang.pick("30 min", "30 dk"),
                                );
                                ui.selectable_value(
                                    &mut self.autolock_mins,
                                    0,
                                    lang.pick("Off", "Kapalı"),
                                );
                            });
                        ui.label(
                            RichText::new(self.t("Auto-Lock:", "Oto-Kilit:"))
                                .color(Color32::from_rgb(148, 163, 184)),
                        );
                    });
                });
            });

        // Bottom status bar
        egui::TopBottomPanel::bottom("status_bar")
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(15, 19, 26))
                    .inner_margin(egui::Margin::symmetric(14, 6))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(34, 44, 60))),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if let Some(b) = &self.busy_msg {
                        ui.spinner();
                        ui.label(RichText::new(b).color(Color32::from_rgb(147, 197, 253)));
                    } else {
                        ui.label(
                            RichText::new(&self.gallery_status)
                                .size(12.0)
                                .color(Color32::from_rgb(148, 163, 184)),
                        );
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(self.t(
                                "Tip: Drag and drop files or photos anywhere onto this window to encrypt.",
                                "İpucu: Dosya veya fotoğrafı pencereye sürükleyip bırakabilirsiniz.",
                            ))
                            .size(11.5)
                            .color(Color32::from_rgb(112, 126, 148)),
                        );
                    });
                });
            });

        // Right Live RAM Preview panel
        egui::SidePanel::right("preview_panel")
            .resizable(true)
            .default_width(400.0)
            .min_width(300.0)
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(20, 26, 35))
                    .inner_margin(egui::Margin::same(14))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(38, 48, 66))),
            )
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(self.t("Live RAM Preview", "Canlı RAM Önizleme"))
                        .strong()
                        .color(Color32::from_rgb(138, 180, 248)),
                );
                ui.add_space(8.0);

                let selected_item = self
                    .selected_id
                    .as_ref()
                    .and_then(|id| self.items.iter().find(|it| &it.file_id == id))
                    .cloned();

                let avail_h = (ui.available_height() - 125.0).max(160.0);
                let avail_w = ui.available_width();

                egui::Frame::new()
                    .fill(Color32::from_rgb(11, 15, 21))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(38, 48, 66)))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(egui::Margin::same(8))
                    .show(ui, |ui| {
                        ui.set_min_size(Vec2::new(avail_w - 18.0, avail_h));
                        match &self.preview {
                            PreviewContent::None => {
                                ui.centered_and_justified(|ui| {
                                    ui.label(
                                        RichText::new(self.t(
                                            "Select an item from the gallery to preview.",
                                            "Önizlemek için soldan bir öğe seçin.",
                                        ))
                                        .color(Color32::from_rgb(130, 144, 166)),
                                    );
                                });
                            }
                            PreviewContent::Image {
                                texture,
                                width,
                                height,
                                ..
                            } => {
                                let w = *width as f32;
                                let h = *height as f32;
                                let scale =
                                    ((avail_w - 24.0) / w).min((avail_h - 16.0) / h).min(1.0);
                                let draw_sz = Vec2::new(w * scale, h * scale);
                                ui.centered_and_justified(|ui| {
                                    ui.image((texture.id(), draw_sz));
                                });
                            }
                            PreviewContent::Text { content, .. } => {
                                egui::ScrollArea::vertical()
                                    .max_height(avail_h - 8.0)
                                    .show(ui, |ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(content)
                                                    .family(FontFamily::Monospace)
                                                    .size(12.0),
                                            )
                                            .wrap(),
                                        );
                                    });
                            }
                            PreviewContent::ExternalFile => {
                                ui.centered_and_justified(|ui| {
                                    ui.label(
                                        RichText::new(self.t(
                                            "This file opens in your default external app.\nIts temporary copy is wiped when the vault locks.",
                                            "Bu dosya türü harici uygulamada açılır.\nKasayı kilitlediğinizde geçici kopya otomatik silinir.",
                                        ))
                                        .color(Color32::from_rgb(156, 170, 190)),
                                    );
                                });
                            }
                            PreviewContent::Error(err) => {
                                ui.centered_and_justified(|ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "{}:\n{err}",
                                            self.t("Read error", "Okuma hatası")
                                        ))
                                        .color(Color32::from_rgb(248, 113, 113)),
                                    );
                                });
                            }
                        }
                    });

                ui.add_space(8.0);

                if let Some(it) = selected_item {
                    let extra = match &self.preview {
                        PreviewContent::Image {
                            width,
                            height,
                            repaired,
                            ..
                        } => {
                            let rep = if *repaired > 0 {
                                match self.lang {
                                    Lang::En => format!(" | RS repaired {repaired} B"),
                                    Lang::Tr => format!(" | RS {repaired} B onardı"),
                                }
                            } else {
                                String::new()
                            };
                            format!(
                                "{width}x{height} | {}{rep}",
                                self.t("RAM-only decode", "Yalnız RAM'de çözüldü")
                            )
                        }
                        PreviewContent::Text { repaired, .. } => {
                            let rep = if *repaired > 0 {
                                match self.lang {
                                    Lang::En => format!(" | RS repaired {repaired} B"),
                                    Lang::Tr => format!(" | RS {repaired} B onardı"),
                                }
                            } else {
                                String::new()
                            };
                            format!(
                                "{}{rep}",
                                self.t("RAM-only read", "Yalnız RAM'de okundu")
                            )
                        }
                        _ => format!("SHA-256: {}...", &it.sha256[..it.sha256.len().min(16)]),
                    };

                    ui.label(RichText::new(&it.name).strong());
                    ui.label(
                        RichText::new(format!(
                            "{} | RS: {} | {extra}",
                            format_size(it.size),
                            if it.payload_rs {
                                self.t("On", "Açık")
                            } else {
                                self.t("Off", "Kapalı")
                            }
                        ))
                        .size(11.5)
                        .color(Color32::from_rgb(142, 156, 178)),
                    );
                    ui.add_space(8.0);

                    ui.horizontal(|ui| {
                        let open_label = if it.kind == "image" {
                            self.t("Fullscreen Photo", "Tam Ekran Fotoğraf")
                        } else {
                            self.t("Open Externally (Temp)", "Uygulamada Aç (Geçici)")
                        };
                        let open_btn = egui::Button::new(
                            RichText::new(open_label).strong().color(Color32::WHITE),
                        )
                        .fill(Color32::from_rgb(15, 118, 110));
                        if ui.add(open_btn).clicked() {
                            if it.kind == "image" {
                                self.fullscreen_open = true;
                            } else if let Some(v) = &mut self.vault {
                                match v.open_temp_for_external(&it.file_id) {
                                    Ok((tmp_p, rep)) => {
                                        let _ = open::that(&tmp_p);
                                        self.gallery_status = match self.lang {
                                            Lang::En => {
                                                let r = if rep > 0 {
                                                    format!(" (RS repaired {rep} B)")
                                                } else {
                                                    String::new()
                                                };
                                                format!("Opened temp copy: {}{r} — wiped on lock.", it.name)
                                            }
                                            Lang::Tr => {
                                                let r = if rep > 0 {
                                                    format!(" (RS {rep} B onardı)")
                                                } else {
                                                    String::new()
                                                };
                                                format!("Geçici oturumda açıldı: {}{r} — kilitlenince silinir.", it.name)
                                            }
                                        };
                                    }
                                    Err(e) => self.gallery_status = format!("Error: {e}"),
                                }
                            }
                        }

                        if ui.button(self.t("Export", "Dışa Aktar")).clicked() {
                            if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                                if let Some(v) = &self.vault {
                                    match v.export_file(&it.file_id, &dir) {
                                        Ok((dst, rep)) => {
                                            self.gallery_status = match self.lang {
                                                Lang::En => {
                                                    let r = if rep > 0 {
                                                        format!(" (RS repaired {rep} B)")
                                                    } else {
                                                        String::new()
                                                    };
                                                    format!("Exported: {}{r}", dst.display())
                                                }
                                                Lang::Tr => {
                                                    let r = if rep > 0 {
                                                        format!(" (RS {rep} B onardı)")
                                                    } else {
                                                        String::new()
                                                    };
                                                    format!("Dışa aktarıldı: {}{r}", dst.display())
                                                }
                                            };
                                        }
                                        Err(e) => self.gallery_status = format!("Error: {e}"),
                                    }
                                }
                            }
                        }

                        let confirming =
                            self.confirm_delete_id.as_deref() == Some(it.file_id.as_str());
                        let del_lbl = if confirming {
                            self.t("Confirm Delete", "Emin misin? Sil")
                        } else {
                            self.t("Delete", "Sil")
                        };
                        let del_btn = egui::Button::new(
                            RichText::new(del_lbl).strong().color(Color32::WHITE),
                        )
                        .fill(if confirming {
                            Color32::from_rgb(220, 38, 38)
                        } else {
                            Color32::from_rgb(153, 27, 27)
                        });
                        if ui.add(del_btn).clicked() {
                            if confirming {
                                if let Some(v) = &mut self.vault {
                                    if let Err(e) = v.delete_file(&it.file_id) {
                                        self.gallery_status = format!("Error: {e}");
                                    } else {
                                        self.items = v.list_items();
                                        self.thumbs.remove(&it.file_id);
                                        self.selected_id = None;
                                        self.preview = PreviewContent::None;
                                        self.confirm_delete_id = None;
                                        self.gallery_status = match self.lang {
                                            Lang::En => format!("Permanently deleted: {}", it.name),
                                            Lang::Tr => format!("Kalıcı olarak silindi: {}", it.name),
                                        };
                                    }
                                }
                            } else {
                                self.confirm_delete_id = Some(it.file_id.clone());
                            }
                        }
                    });
                }
            });

        // Center Gallery Grid
        egui::CentralPanel::default().show(ctx, |ui| {
            if filtered.is_empty() {
                ui.centered_and_justified(|ui| {
                    let msg = if self.items.is_empty() {
                        self.t(
                            "Vault is empty. Click '+ Add Files' or drag and drop files/photos here.",
                            "Kasa boş. '+ Dosya / Foto Ekle'ye basın veya dosya/fotoğrafları buraya sürükleyip bırakın.",
                        )
                    } else {
                        self.t(
                            "No items match your current filter or search.",
                            "Arama / filtreyle eşleşen öğe yok.",
                        )
                    };
                    ui.label(RichText::new(msg).color(Color32::from_rgb(138, 152, 174)));
                });
                return;
            }

            let card_w = 148.0;
            let spacing = 10.0;
            let cols = ((ui.available_width() + spacing) / (card_w + spacing))
                .floor()
                .max(1.0) as usize;

            let mut clicked_id: Option<String> = None;
            let mut double_clicked_id: Option<String> = None;

            egui::ScrollArea::vertical().show(ui, |ui| {
                for row in filtered.chunks(cols) {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = spacing;
                        for it in row {
                            let is_sel = self.selected_id.as_deref() == Some(it.file_id.as_str());
                            let frame = egui::Frame::new()
                                .fill(if is_sel {
                                    Color32::from_rgb(28, 52, 88)
                                } else {
                                    Color32::from_rgb(20, 26, 36)
                                })
                                .stroke(Stroke::new(
                                    if is_sel { 1.5_f32 } else { 1.0_f32 },
                                    if is_sel {
                                        Color32::from_rgb(59, 130, 246)
                                    } else {
                                        Color32::from_rgb(38, 48, 66)
                                    },
                                ))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(egui::Margin::same(8));

                            let resp = frame
                                .show(ui, |ui| {
                                    ui.set_width(card_w - 16.0);
                                    ui.set_min_height(152.0);
                                    ui.vertical_centered(|ui| {
                                        if let Some(tex) = self.thumbs.get(&it.file_id) {
                                            let sz = tex.size_vec2();
                                            let sc = (116.0 / sz.x).min(110.0 / sz.y).min(1.0);
                                            ui.image((tex.id(), sz * sc));
                                        } else {
                                            let ext = Path::new(&it.name)
                                                .extension()
                                                .and_then(|e| e.to_str())
                                                .unwrap_or("FILE")
                                                .to_uppercase();
                                            let accent = match it.kind.as_str() {
                                                "text" => Color32::from_rgb(59, 130, 246),
                                                "image" => Color32::from_rgb(20, 184, 166),
                                                _ => Color32::from_rgb(148, 163, 184),
                                            };
                                            egui::Frame::new()
                                                .fill(Color32::from_rgb(13, 18, 26))
                                                .stroke(Stroke::new(1.0_f32, accent))
                                                .corner_radius(CornerRadius::same(8))
                                                .show(ui, |ui| {
                                                    ui.set_min_size(Vec2::new(108.0, 96.0));
                                                    ui.centered_and_justified(|ui| {
                                                        ui.label(
                                                            RichText::new(&ext[..ext.len().min(6)])
                                                                .size(16.0)
                                                                .strong()
                                                                .color(accent),
                                                        );
                                                    });
                                                });
                                        }
                                        ui.add_space(6.0);
                                        let short_name = if it.name.chars().count() > 18 {
                                            format!(
                                                "{}...",
                                                it.name.chars().take(16).collect::<String>()
                                            )
                                        } else {
                                            it.name.clone()
                                        };
                                        ui.label(RichText::new(short_name).size(12.0));
                                        ui.label(
                                            RichText::new(format_size(it.size))
                                                .size(10.5)
                                                .color(Color32::from_rgb(130, 144, 166)),
                                        );
                                    });
                                })
                                .response
                                .interact(egui::Sense::click());

                            if resp.double_clicked() {
                                double_clicked_id = Some(it.file_id.clone());
                            } else if resp.clicked() {
                                clicked_id = Some(it.file_id.clone());
                            }
                        }
                    });
                    ui.add_space(spacing);
                }
            });

            if let Some(id) = double_clicked_id {
                self.select_item(id.clone(), ctx);
                if let Some(it) = self.items.iter().find(|x| x.file_id == id) {
                    if it.kind == "image" {
                        self.fullscreen_open = true;
                    }
                }
            } else if let Some(id) = clicked_id {
                self.select_item(id, ctx);
            }
        });

        // Drag-and-drop overlay
        if ctx.input(|i| !i.raw.hovered_files.is_empty()) {
            let screen = ctx.screen_rect();
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::new("drop_overlay"),
            ));
            painter.rect_filled(
                screen,
                0.0,
                Color32::from_rgba_unmultiplied(15, 35, 70, 175),
            );
            painter.text(
                screen.center(),
                egui::Align2::CENTER_CENTER,
                self.t(
                    "Drop files to encrypt and add into CryptedBox",
                    "Bırakın: Dosya ve fotoğraflar şifrelenerek kasaya eklenecek",
                ),
                egui::FontId::proportional(20.0),
                Color32::WHITE,
            );
        }

        // Fullscreen RAM image viewer modal
        if self.fullscreen_open {
            if ctx.input(|i| i.key_pressed(Key::Escape)) {
                self.fullscreen_open = false;
            } else if ctx.input(|i| i.key_pressed(Key::ArrowLeft)) {
                self.step_fullscreen_image(-1, ctx);
            } else if ctx.input(|i| i.key_pressed(Key::ArrowRight)) {
                self.step_fullscreen_image(1, ctx);
            }

            let screen = ctx.screen_rect();
            let mut open_flag = self.fullscreen_open;
            let mut step_dir: isize = 0;
            let suffix = self.t("RAM-Only Viewer", "Yalnız RAM Görüntüleyici");
            let title = self
                .selected_id
                .as_ref()
                .and_then(|id| self.items.iter().find(|x| &x.file_id == id))
                .map(|it| format!("{} — {suffix}", it.name))
                .unwrap_or_else(|| suffix.into());

            egui::Window::new(title)
                .open(&mut open_flag)
                .collapsible(false)
                .resizable(false)
                .fixed_rect(screen.shrink(28.0))
                .show(ctx, |ui| {
                    let avail = ui.available_size();
                    if let PreviewContent::Image {
                        texture,
                        width,
                        height,
                        ..
                    } = &self.preview
                    {
                        let w = *width as f32;
                        let h = *height as f32;
                        let sc = ((avail.x - 16.0) / w).min((avail.y - 52.0) / h).min(1.0);
                        ui.vertical_centered(|ui| {
                            ui.image((texture.id(), Vec2::new(w * sc, h * sc)));
                        });
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui
                            .button(self.t("< Previous (Left)", "< Önceki (Sol Ok)"))
                            .clicked()
                        {
                            step_dir = -1;
                        }
                        if ui
                            .button(self.t("Next (Right) >", "Sonraki (Sağ Ok) >"))
                            .clicked()
                        {
                            step_dir = 1;
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button(self.t("Close (Esc)", "Kapat (Esc)")).clicked() {
                                self.fullscreen_open = false;
                            }
                        });
                    });
                });

            self.fullscreen_open = self.fullscreen_open && open_flag;
            if step_dir != 0 {
                self.step_fullscreen_image(step_dir, ctx);
            }
        }
    }
}

impl eframe::App for CryptedBoxApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_background(ctx);

        if self.vault.is_some() {
            self.render_unlocked_screen(ctx);
            if self.autolock_mins > 0 {
                ctx.request_repaint_after(Duration::from_secs(10));
            }
        } else {
            self.render_lock_screen(ctx);
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.lock_vault(None);
    }
}
