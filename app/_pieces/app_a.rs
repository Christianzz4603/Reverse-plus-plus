// ---------------------------------------------------------------- app

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Functions,
    Listing,
    Pseudocode,
    Graph,
    Strings,
    Patch,
}

const PHONE_TABS: [Tab; 6] = [
    Tab::Functions,
    Tab::Listing,
    Tab::Pseudocode,
    Tab::Graph,
    Tab::Strings,
    Tab::Patch,
];
const WIDE_TABS: [Tab; 5] = [Tab::Pseudocode, Tab::Listing, Tab::Graph, Tab::Strings, Tab::Patch];

impl Tab {
    fn title(self) -> &'static str {
        match self {
            Tab::Functions => "Functions",
            Tab::Listing => "Listing",
            Tab::Pseudocode => "Decompile",
            Tab::Graph => "Graph",
            Tab::Strings => "Strings",
            Tab::Patch => "Patch",
        }
    }

    fn short(self) -> &'static str {
        match self {
            Tab::Functions => "Funcs",
            Tab::Listing => "Asm",
            Tab::Pseudocode => "Code",
            Tab::Graph => "Graph",
            Tab::Strings => "Text",
            Tab::Patch => "Patch",
        }
    }

    /// Each page has its own accent colour, used for its outline and its navigation entry.
    fn color(self) -> Color32 {
        match self {
            Tab::Functions => ACCENT,
            Tab::Listing => BLUE,
            Tab::Pseudocode => ACCENT_2,
            Tab::Graph => PINK,
            Tab::Strings => GOOD,
            Tab::Patch => WARN,
        }
    }
}

#[derive(PartialEq, Clone, Copy)]
enum FnFilter {
    All,
    Named,
    Jni,
}

#[derive(Default)]
struct PatchUi {
    address: String,
    length: String,
    value: String,
    bytes: String,
    save_path: String,
    log: String,
    can_patch: bool,
    saved: Option<PathBuf>,
}

struct ApkInfo {
    path: PathBuf,
    libs: Vec<(String, u64)>,
}

struct BrowserEntry {
    name: String,
    is_dir: bool,
    path: PathBuf,
    size: u64,
}

enum BrowserAction {
    Go(PathBuf),
    Open(PathBuf),
}

/// A small in-app file picker. Typing a path on a phone is miserable and Android has no file
/// dialog we can reach from native code, so the app lists directories itself.
struct Browser {
    dir: PathBuf,
    entries: Vec<BrowserEntry>,
    error: Option<String>,
    shortcuts: Vec<(&'static str, PathBuf)>,
}

impl Browser {
    fn new() -> Browser {
        let mut shortcuts = Vec::new();
        for (label, path) in [
            ("Storage", "/sdcard"),
            ("Downloads", "/sdcard/Download"),
            ("Games", "/sdcard/Android"),
        ] {
            let path = PathBuf::from(path);
            if path.is_dir() {
                shortcuts.push((label, path));
            }
        }
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from).filter(|path| path.is_dir()) {
            shortcuts.push(("Home", home));
        }
        let start = shortcuts
            .first()
            .map(|(_, path)| path.clone())
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("/"));
        let mut browser = Browser {
            dir: start,
            entries: Vec::new(),
            error: None,
            shortcuts,
        };
        browser.refresh();
        browser
    }

    fn go(&mut self, dir: PathBuf) {
        self.dir = dir;
        self.refresh();
    }

    fn refresh(&mut self) {
        self.entries.clear();
        self.error = None;
        match std::fs::read_dir(&self.dir) {
            Ok(read) => {
                for entry in read.flatten().take(5000) {
                    let path = entry.path();
                    let meta = entry.metadata().ok();
                    let is_dir = meta.as_ref().map_or_else(|| path.is_dir(), |meta| meta.is_dir());
                    self.entries.push(BrowserEntry {
                        name: entry.file_name().to_string_lossy().into_owned(),
                        is_dir,
                        size: meta.map_or(0, |meta| meta.len()),
                        path,
                    });
                }
                self.entries.sort_by(|a, b| {
                    b.is_dir
                        .cmp(&a.is_dir)
                        .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                });
            }
            Err(err) => self.error = Some(format!("Cannot read {}: {err}", self.dir.display())),
        }
    }
}

/// Colour and short label for a directory entry, so game binaries stand out in a long listing.
fn entry_style(name: &str, is_dir: bool) -> (Color32, &'static str) {
    if is_dir {
        return (BLUE, "DIR");
    }
    let lower = name.to_ascii_lowercase();
    let ends = |suffix: &str| lower.ends_with(suffix);
    if ends(".so") {
        (GOOD, "SO")
    } else if ends(".apk") || ends(".xapk") || ends(".apks") {
        (PINK, "APK")
    } else if ends(".dex") {
        (PINK, "DEX")
    } else if ends(".exe") || ends(".dll") {
        (WARN, "PE")
    } else if ends(".jar") || ends(".class") {
        (ACCENT, "JAVA")
    } else if ends(".pyc") {
        (ACCENT_2, "PYC")
    } else {
        (DIM, "")
    }
}

struct App {
    requests: Sender<Request>,
    responses: Receiver<Response>,
    path_input: String,
    file: Option<String>,
    arch: String,
    functions: Vec<FunctionRow>,
    functions_gen: u64,
    filter: String,
    fn_filter: FnFilter,
    /// Indices into `functions` that pass the filter. Rebuilt only when the filter or the
    /// function list changes, not every frame (a stripped game library has 100k+ functions).
    shown: Vec<u32>,
    shown_key: Option<(String, FnFilter, u64)>,
    selected: Option<u64>,
    pseudocode: Vec<String>,
    listing: Vec<InsnRow>,
    graph: Option<GraphView>,
    graph_zoom: f32,
    selected_insn: Option<u64>,
    xrefs: Option<XrefData>,
    strings: Vec<StringRow>,
    strings_filter: String,
    strings_shown: Vec<u32>,
    strings_key: Option<(String, usize)>,
    strings_requested: bool,
    tab: Tab,
    status: String,
    failed: bool,
    busy: bool,
    themed: Option<bool>,
    browser: Browser,
    apk: Option<ApkInfo>,
    patch: PatchUi,
}

fn parse_number(text: &str) -> Option<u64> {
    let text = text.trim().trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(text, 16).ok()
}

fn parse_bytes(text: &str) -> Option<Vec<u8>> {
    let digits: String = text.chars().filter(|c| !c.is_whitespace() && *c != ',').collect();
    let digits = digits.trim_start_matches("0x");
    if digits.is_empty() || digits.len() % 2 != 0 {
        return None;
    }
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).ok())
        .collect()
}

impl App {
    fn new(ctx: egui::Context) -> App {
        let (request_tx, request_rx) = mpsc::channel();
        let (response_tx, response_rx) = mpsc::channel();
        // A huge stack can be refused on a small device, and failing here would kill the app on
        // launch, so fall back to smaller stacks instead of panicking.
        let mut engine = Some((request_rx, response_tx, ctx));
        for stack in [ENGINE_STACK_BYTES, 64 << 20, 16 << 20, 4 << 20] {
            let Some((rx, tx, ctx)) = engine.take() else { break };
            let shared = std::sync::Arc::new(std::sync::Mutex::new(Some((rx, tx, ctx))));
            let inner = shared.clone();
            let spawned = std::thread::Builder::new()
                .name("reverse-pp-engine".to_string())
                .stack_size(stack)
                .spawn(move || {
                    let taken = inner.lock().ok().and_then(|mut slot| slot.take());
                    if let Some((rx, tx, ctx)) = taken {
                        engine_thread(rx, tx, ctx);
                    }
                });
            if spawned.is_ok() {
                break;
            }
            engine = shared.lock().ok().and_then(|mut slot| slot.take());
        }
        App {
            requests: request_tx,
            responses: response_rx,
            path_input: String::new(),
            file: None,
            arch: String::new(),
            functions: Vec::new(),
            functions_gen: 0,
            filter: String::new(),
            fn_filter: FnFilter::All,
            shown: Vec::new(),
            shown_key: None,
            selected: None,
            pseudocode: Vec::new(),
            listing: Vec::new(),
            graph: None,
            graph_zoom: 1.0,
            selected_insn: None,
            xrefs: None,
            strings: Vec::new(),
            strings_filter: String::new(),
            strings_shown: Vec::new(),
            strings_key: None,
            strings_requested: false,
            tab: Tab::Functions,
            status: "Open a binary to start.".to_string(),
            failed: false,
            busy: false,
            themed: None,
            browser: Browser::new(),
            apk: None,
            patch: PatchUi {
                length: "1".to_string(),
                value: "0".to_string(),
                ..Default::default()
            },
        }
    }

    /// APKs are listed first so the native libraries inside can be picked; everything else opens.
    fn open_any(&mut self, path: PathBuf) {
        let is_apk = path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("apk"));
        if is_apk {
            self.path_input = path.display().to_string();
            self.apk = None;
            self.busy = true;
            self.failed = false;
            let _ = self.requests.send(Request::ListApk(path));
        } else {
            self.open(path);
        }
    }

    fn open(&mut self, path: PathBuf) {
        self.path_input = path.display().to_string();
        self.patch.save_path = format!("{}.patched", path.display());
        self.functions.clear();
        self.shown.clear();
        self.shown_key = None;
        self.selected = None;
        self.pseudocode.clear();
        self.listing.clear();
        self.graph = None;
        self.selected_insn = None;
        self.xrefs = None;
        self.strings.clear();
        self.strings_shown.clear();
        self.strings_key = None;
        self.strings_requested = false;
        self.patch.log.clear();
        self.patch.saved = None;
        self.apk = None;
        self.busy = true;
        self.failed = false;
        let _ = self.requests.send(Request::Open(path));
    }

    fn select(&mut self, address: u64, phone: bool) {
        self.selected = Some(address);
        self.xrefs = None;
        self.busy = true;
        self.patch.address = format!("{address:#x}");
        let _ = self.requests.send(Request::Show(address));
        if phone {
            self.tab = Tab::Pseudocode;
        }
    }

    fn poll(&mut self) {
        while let Ok(response) = self.responses.try_recv() {
            match response {
                Response::Status(text) => {
                    self.status = text;
                    self.failed = false;
                }
                Response::Opened {
                    file,
                    arch,
                    functions,
                    can_patch,
                } => {
                    self.status = format!("{file}: {} functions", functions.len());
                    self.file = Some(file);
                    self.arch = arch;
                    self.functions = functions;
                    self.functions_gen += 1;
                    self.patch.can_patch = can_patch;
                    self.busy = false;
                    self.failed = false;
                    self.tab = Tab::Functions;
                }
                Response::Function {
                    address,
                    pseudocode,
                    listing,
                    graph,
                } => {
                    if self.selected == Some(address) {
                        self.status = format!("{address:#x}");
                        self.pseudocode = pseudocode.lines().map(str::to_string).collect();
                        self.listing = listing;
                        self.graph = graph.map(GraphView::new);
                        self.busy = false;
                        self.failed = false;
                    }
                }
                Response::Strings(rows) => {
                    self.status = format!("{} strings", rows.len());
                    self.strings = rows;
                    self.strings_key = None;
                    self.busy = false;
                }
                Response::Xrefs {
                    address,
                    callers,
                    callees,
                } => {
                    self.busy = false;
                    if self.selected == Some(address) {
                        self.status = format!("{} callers, {} callees", callers.len(), callees.len());
                        self.xrefs = Some(XrefData { callers, callees });
                    }
                }
                Response::ApkLibs { path, libs } => {
                    self.status = format!("{}: {} native libraries", file_name_of(&path), libs.len());
                    self.apk = Some(ApkInfo { path, libs });
                    self.busy = false;
                }
                Response::Extracted(path) => self.open(path),
                Response::PatchReport { text, saved } => {
                    self.patch.log = text;
                    if let Some(path) = saved {
                        self.status = format!("Saved {}", path.display());
                        self.patch.saved = Some(path);
                    }
                }
                Response::Failed(message) => {
                    self.status = message;
                    self.failed = true;
                    self.busy = false;
                }
            }
        }
    }

    // -- chrome

    fn app_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            logo(ui);
            ui.scope(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.label(RichText::new("Reverse").strong().size(20.0));
                ui.label(RichText::new("++").strong().size(20.0).color(ACCENT_2));
            });
            if let Some(file) = &self.file {
                if ui.available_width() > 300.0 {
                    chip(ui, file, ACCENT);
                }
                if !self.arch.is_empty() && ui.available_width() > 360.0 {
                    chip(ui, &self.arch, ACCENT_2);
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if self.file.is_some() && ui.button("Open").clicked() {
                    self.file = None;
                    self.tab = Tab::Functions;
                }
            });
        });
    }

    fn status_bar(&self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if self.busy {
                ui.add(egui::Spinner::new().size(14.0).color(WARN));
            } else {
                status_dot(ui, if self.failed { BAD } else { GOOD });
            }
            ui.add(
                egui::Label::new(
                    RichText::new(&self.status)
                        .color(if self.failed { BAD } else { DIM })
                        .size(12.5),
                )
                .truncate(),
            );
        });
    }

    // -- pages

    fn home_page(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            ui.horizontal(|ui| {
                ui.label(RichText::new("Reverse").size(34.0).strong());
                ui.label(RichText::new("++").size(34.0).strong().color(ACCENT_2));
            });
        });
        ui.label(RichText::new("Decompile, inspect and patch native code, right on your phone.").color(DIM));
        ui.horizontal_wrapped(|ui| {
            chip(ui, "ELF / .so", GOOD);
            chip(ui, "APK / DEX", PINK);
            chip(ui, "PE", WARN);
            chip(ui, "Mach-O", BLUE);
            chip(ui, "Java", ACCENT);
            chip(ui, "pyc", ACCENT_2);
        });
        ui.add_space(4.0);
        self.open_card(ui);
        self.apk_card(ui);
        self.browser_card(ui);
    }

    fn open_card(&mut self, ui: &mut egui::Ui) {
        glow_card(ui, ACCENT, |ui| {
            ui.label(RichText::new("Open a binary").strong().size(18.0));
            let edit = ui.add(
                egui::TextEdit::singleline(&mut self.path_input)
                    .hint_text("/sdcard/Download/libgame.so")
                    .desired_width(f32::INFINITY),
            );
            let submitted = edit.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
            ui.horizontal(|ui| {
                let open = ui.add(primary_button("Open", ACCENT));
                if (open.clicked() || submitted) && !self.path_input.trim().is_empty() {
                    self.open_any(PathBuf::from(self.path_input.trim()));
                }
                ui.label(RichText::new("or pick a file below").color(DIM));
            });
        });
    }

    fn apk_card(&mut self, ui: &mut egui::Ui) {
        let Some(apk) = &self.apk else {
            return;
        };
        let path = apk.path.clone();
        let libs = apk.libs.clone();
        let mut open_dex = false;
        let mut extract: Option<String> = None;
        let mut close = false;
        glow_card(ui, PINK, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(file_name_of(&path)).strong().size(17.0));
                chip(ui, "APK", PINK);
            });
            ui.label(
                RichText::new(format!(
                    "{} native libraries. Game logic usually lives here (Unity: libil2cpp.so, Unreal: libUE4.so).",
                    libs.len()
                ))
                .color(DIM)
                .size(12.5),
            );
            if ui.add(primary_button("Open Java/Kotlin code (DEX)", PINK)).clicked() {
                open_dex = true;
            }
            egui::ScrollArea::vertical()
                .id_salt("apk_libs")
                .max_height(220.0)
                .show(ui, |ui| {
                    for (name, size) in &libs {
                        let label = format!("{}   {}", name.trim_start_matches("lib/"), human_size(*size));
                        let button = egui::Button::new(RichText::new(label).monospace().size(12.5))
                            .corner_radius(CornerRadius::same(12));
                        if ui.add_sized([ui.available_width(), 34.0], button).clicked() {
                            extract = Some(name.clone());
                        }
                    }
                });
            if ui.button("Close").clicked() {
                close = true;
            }
        });
        if open_dex {
            self.open(path);
        } else if let Some(entry) = extract {
            self.busy = true;
            self.failed = false;
            let _ = self.requests.send(Request::ExtractLib { apk: path, entry });
        } else if close {
            self.apk = None;
        }
    }

    fn browser_card(&mut self, ui: &mut egui::Ui) {
        let mut action: Option<BrowserAction> = None;
        let mut refresh = false;
        glow_card(ui, ACCENT_2, |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui.button("Up").clicked() {
                    let parent = self.browser.dir.parent().map(Path::to_path_buf);
                    if let Some(parent) = parent {
                        action = Some(BrowserAction::Go(parent));
                    }
                }
                if ui.button("Refresh").clicked() {
                    refresh = true;
                }
                for (label, path) in &self.browser.shortcuts {
                    if ui.button(*label).clicked() {
                        action = Some(BrowserAction::Go(path.clone()));
                    }
                }
            });
            ui.add(
                egui::Label::new(
                    RichText::new(self.browser.dir.display().to_string())
                        .color(DIM)
                        .size(12.5),
                )
                .truncate(),
            );
            if let Some(error) = &self.browser.error {
                ui.label(RichText::new(error).color(BAD).size(12.5));
            }
            let row_height = 44.0;
            egui::ScrollArea::vertical()
                .id_salt("file_browser")
                .auto_shrink([false, false])
                .show_rows(ui, row_height, self.browser.entries.len(), |ui, range| {
                    for entry in &self.browser.entries[range] {
                        let (rect, response) =
                            ui.allocate_exact_size(Vec2::new(ui.available_width(), row_height), egui::Sense::click());
                        let (color, badge) = entry_style(&entry.name, entry.is_dir);
                        let (fill, stroke) = if response.hovered() {
                            (CARD_HOT, Stroke::new(1.0, color.gamma_multiply(0.7)))
                        } else {
                            (SURFACE, Stroke::new(1.0, BORDER))
                        };
                        let painter = ui.painter();
                        painter.rect(rect, CornerRadius::same(12), fill, stroke, egui::StrokeKind::Inside);
                        painter.rect_filled(
                            egui::Rect::from_min_size(
                                rect.left_top() + Vec2::new(8.0, 10.0),
                                Vec2::new(4.0, rect.height() - 20.0),
                            ),
                            CornerRadius::same(2),
                            color,
                        );
                        let right_pad = if badge.is_empty() { 12.0 } else { 74.0 };
                        let clipped = painter.with_clip_rect(egui::Rect::from_min_max(
                            rect.min,
                            rect.max - Vec2::new(right_pad, 0.0),
                        ));
                        clipped.text(
                            rect.left_center() + Vec2::new(22.0, 0.0),
                            Align2::LEFT_CENTER,
                            &entry.name,
                            FontId::proportional(15.0),
                            TEXT,
                        );
                        if !badge.is_empty() {
                            paint_chip(painter, rect.right_center() - Vec2::new(10.0, 0.0), badge, color);
                        } else if !entry.is_dir && entry.size > 0 {
                            painter.text(
                                rect.right_center() - Vec2::new(12.0, 0.0),
                                Align2::RIGHT_CENTER,
                                human_size(entry.size),
                                FontId::proportional(11.5),
                                DIM,
                            );
                        }
                        if response.clicked() {
                            action = Some(if entry.is_dir {
                                BrowserAction::Go(entry.path.clone())
                            } else {
                                BrowserAction::Open(entry.path.clone())
                            });
                        }
                    }
                });
        });
        if refresh {
            self.browser.refresh();
        }
        match action {
            Some(BrowserAction::Go(path)) => self.browser.go(path),
            Some(BrowserAction::Open(path)) => self.open_any(path),
            None => {}
        }
    }

    /// Rebuilds the filtered function index only when something it depends on changed.
    fn refresh_shown(&mut self) {
        let key = (
            self.filter.trim().to_ascii_lowercase(),
            self.fn_filter,
            self.functions_gen,
        );
        if self.shown_key.as_ref() == Some(&key) {
            return;
        }
        let needle = key.0.as_str();
        let hex = needle.trim_start_matches("0x");
        let hex_ok = !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit());
        let mut buffer = String::new();
        self.shown.clear();
        for (index, row) in self.functions.iter().enumerate() {
            let class_ok = match self.fn_filter {
                FnFilter::All => true,
                FnFilter::Named => row.kind != FnKind::Auto,
                FnFilter::Jni => row.kind == FnKind::Jni,
            };
            if !class_ok {
                continue;
            }
            let matches = needle.is_empty()
                || contains_ci(&row.name, needle)
                || (hex_ok && {
                    buffer.clear();
                    let _ = write!(buffer, "{:x}", row.address);
                    buffer.contains(hex)
                });
            if matches {
                self.shown.push(index as u32);
            }
        }
        self.shown_key = Some(key);
    }

