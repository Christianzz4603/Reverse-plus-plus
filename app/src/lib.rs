//! Reverse++ native app. The layout follows Ghidra's tool windows (symbol tree, listing,
//! decompiler, function graph) but rearranged for touch: on a narrow screen (phones) the windows
//! become pages behind a bottom navigation bar, on a wide screen they sit side by side.
//! All engine work runs on a dedicated thread; the UI talks to it over channels.
//!
//! The look is a dark "neon glass" theme: rounded cards, coloured outlines and soft glows, with one
//! accent colour per page. Nothing here is cached across frames except what is noted, because
//! egui redraws every visible widget on every repaint and phones have little spare CPU.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};

use eframe::egui::{self, Align2, Color32, CornerRadius, FontId, Margin, RichText, Stroke, Vec2};
use ghidra_decompiler::Program;
use ghidra_decompiler::intelligence::{BinaryIntelligence, FlowKind};
use ghidra_decompiler::patch::PatchableImage;

/// The decompiler recurses deeply on large functions, so the engine thread gets a large stack.
const ENGINE_STACK_BYTES: usize = 256 * 1024 * 1024;
/// Below this width the layout switches to the phone layout.
const PHONE_WIDTH: f32 = 760.0;
/// Android has no clipboard backend in this build, so the copy buttons are desktop-only.
const HAS_CLIPBOARD: bool = !cfg!(target_os = "android");

// ---------------------------------------------------------------- theme

const BG: Color32 = Color32::from_rgb(0x07, 0x09, 0x0F);
const SURFACE: Color32 = Color32::from_rgb(0x0E, 0x12, 0x1C);
const CARD: Color32 = Color32::from_rgb(0x13, 0x18, 0x24);
const CARD_HOT: Color32 = Color32::from_rgb(0x1C, 0x23, 0x35);
const BORDER: Color32 = Color32::from_rgb(0x28, 0x31, 0x48);
const CODE_BG: Color32 = Color32::from_rgb(0x05, 0x07, 0x0B);
const ACCENT: Color32 = Color32::from_rgb(0x9D, 0x7C, 0xFF);
const ACCENT_2: Color32 = Color32::from_rgb(0x22, 0xE5, 0xC9);
const PINK: Color32 = Color32::from_rgb(0xFF, 0x5C, 0xAA);
const TEXT: Color32 = Color32::from_rgb(0xE8, 0xEB, 0xF4);
const DIM: Color32 = Color32::from_rgb(0x8A, 0x93, 0xA8);
const GOOD: Color32 = Color32::from_rgb(0x4A, 0xDE, 0x80);
const BAD: Color32 = Color32::from_rgb(0xFF, 0x6B, 0x6B);
const WARN: Color32 = Color32::from_rgb(0xFF, 0xB8, 0x3D);
const BLUE: Color32 = Color32::from_rgb(0x5C, 0xA8, 0xFF);
const MNEMONIC: Color32 = Color32::from_rgb(0xC4, 0xB5, 0xFD);

/// Applied once per layout change (phone or wide), not every frame.
fn apply_theme(ctx: &egui::Context, phone: bool) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG;
    visuals.window_fill = SURFACE;
    visuals.extreme_bg_color = CODE_BG;
    visuals.faint_bg_color = CARD;
    visuals.selection.bg_fill = ACCENT.gamma_multiply(0.35);
    visuals.selection.stroke = Stroke::new(1.5, ACCENT);
    visuals.hyperlink_color = ACCENT_2;
    visuals.window_corner_radius = CornerRadius::same(20);
    visuals.menu_corner_radius = CornerRadius::same(14);
    visuals.window_stroke = Stroke::new(1.0, BORDER);
    let radius = CornerRadius::same(14);
    for widget in [
        &mut visuals.widgets.noninteractive,
        &mut visuals.widgets.inactive,
        &mut visuals.widgets.hovered,
        &mut visuals.widgets.active,
        &mut visuals.widgets.open,
    ] {
        widget.corner_radius = radius;
        widget.fg_stroke.color = TEXT;
    }
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    visuals.widgets.inactive.bg_fill = CARD;
    visuals.widgets.inactive.weak_bg_fill = CARD;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
    visuals.widgets.hovered.bg_fill = CARD_HOT;
    visuals.widgets.hovered.weak_bg_fill = CARD_HOT;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.5, ACCENT.gamma_multiply(0.8));
    visuals.widgets.active.bg_fill = ACCENT.gamma_multiply(0.45);
    visuals.widgets.active.weak_bg_fill = ACCENT.gamma_multiply(0.45);
    visuals.widgets.active.bg_stroke = Stroke::new(1.5, ACCENT_2);
    visuals.widgets.open.bg_fill = CARD_HOT;
    visuals.widgets.open.weak_bg_fill = CARD_HOT;
    ctx.set_visuals(visuals);
    ctx.style_mut(|style| {
        // Bigger touch targets on phones.
        style.spacing.interact_size.y = if phone { 42.0 } else { 30.0 };
        style.spacing.item_spacing = Vec2::new(10.0, if phone { 10.0 } else { 6.0 });
        style.spacing.button_padding = Vec2::new(14.0, 8.0);
        // Floating scroll bars do not take layout space and suit touch screens.
        style.spacing.scroll = egui::style::ScrollStyle::floating();
        style.text_styles.insert(
            egui::TextStyle::Monospace,
            FontId::monospace(if phone { 14.0 } else { 13.0 }),
        );
        style.text_styles.insert(
            egui::TextStyle::Body,
            FontId::proportional(if phone { 16.0 } else { 14.0 }),
        );
        style.text_styles.insert(
            egui::TextStyle::Button,
            FontId::proportional(if phone { 16.0 } else { 14.0 }),
        );
    });
}

/// A rounded card with a coloured outline and a soft glow in the same colour.
fn glow_card<R>(ui: &mut egui::Ui, accent: Color32, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::new()
        .fill(CARD)
        .corner_radius(CornerRadius::same(18))
        .stroke(Stroke::new(1.5, accent.gamma_multiply(0.9)))
        .shadow(egui::Shadow {
            offset: [0, 0],
            blur: 20,
            spread: 0,
            color: accent.gamma_multiply(0.2),
        })
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

/// A small pill label that takes its own space in the layout.
fn chip(ui: &mut egui::Ui, text: &str, color: Color32) {
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_owned(), FontId::proportional(12.0), color);
    let size = galley.size() + Vec2::new(16.0, 8.0);
    let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    ui.painter().rect(
        rect,
        CornerRadius::same(255),
        color.gamma_multiply(0.14),
        Stroke::new(1.0, color.gamma_multiply(0.85)),
        egui::StrokeKind::Inside,
    );
    ui.painter().galley(rect.center() - galley.size() / 2.0, galley, color);
}

/// A pill painted at a fixed spot, right edge at `right_center` (used inside list rows).
fn paint_chip(painter: &egui::Painter, right_center: egui::Pos2, text: &str, color: Color32) {
    let galley = painter.layout_no_wrap(text.to_owned(), FontId::proportional(11.5), color);
    let size = galley.size() + Vec2::new(14.0, 6.0);
    let rect = egui::Rect::from_min_size(
        egui::pos2(right_center.x - size.x, right_center.y - size.y / 2.0),
        size,
    );
    painter.rect(
        rect,
        CornerRadius::same(255),
        color.gamma_multiply(0.14),
        Stroke::new(1.0, color.gamma_multiply(0.85)),
        egui::StrokeKind::Inside,
    );
    painter.galley(rect.center() - galley.size() / 2.0, galley, color);
}

/// A clickable pill that can be switched on (filters).
fn toggle_chip(ui: &mut egui::Ui, text: &str, selected: bool, color: Color32) -> bool {
    let text_color = if selected { color } else { DIM };
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_owned(), FontId::proportional(13.0), text_color);
    let size = galley.size() + Vec2::new(22.0, 12.0);
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
    let (fill, stroke) = if selected {
        (color.gamma_multiply(0.2), Stroke::new(1.5, color))
    } else if response.hovered() {
        (CARD_HOT, Stroke::new(1.0, color.gamma_multiply(0.6)))
    } else {
        (CARD, Stroke::new(1.0, BORDER))
    };
    ui.painter()
        .rect(rect, CornerRadius::same(255), fill, stroke, egui::StrokeKind::Inside);
    ui.painter()
        .galley(rect.center() - galley.size() / 2.0, galley, text_color);
    response.clicked()
}

/// A full-width outlined action button.
fn big_button(ui: &mut egui::Ui, text: &str, color: Color32) -> bool {
    let height = if ui.spacing().interact_size.y > 36.0 { 50.0 } else { 38.0 };
    let size = Vec2::new(ui.available_width(), height);
    ui.add_sized(
        size,
        egui::Button::new(RichText::new(text).strong().size(15.0).color(color))
            .fill(color.gamma_multiply(0.12))
            .stroke(Stroke::new(1.5, color))
            .corner_radius(CornerRadius::same(14)),
    )
    .clicked()
}

fn primary_button(text: &str, color: Color32) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_string()).strong().color(BG))
        .fill(color)
        .corner_radius(CornerRadius::same(14))
}

/// One entry of the navigation bar (bottom bar on phones, tab strip on wide screens).
fn nav_item(ui: &mut egui::Ui, tab: Tab, current: Tab, label: &str, height: f32) -> bool {
    let size = Vec2::new(ui.available_width(), height);
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
    let selected = tab == current;
    let color = tab.color();
    let painter = ui.painter();
    if selected {
        painter.rect(
            rect.shrink2(Vec2::new(2.0, 0.0)),
            CornerRadius::same(14),
            color.gamma_multiply(0.16),
            Stroke::new(1.5, color),
            egui::StrokeKind::Inside,
        );
    } else if response.hovered() {
        painter.rect_filled(rect.shrink2(Vec2::new(2.0, 0.0)), CornerRadius::same(14), CARD_HOT);
    }
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        FontId::proportional(13.0),
        if selected { color } else { DIM },
    );
    response.clicked()
}

fn logo(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(32.0), egui::Sense::hover());
    let painter = ui.painter();
    painter.rect(
        rect,
        CornerRadius::same(10),
        ACCENT.gamma_multiply(0.25),
        Stroke::new(1.5, ACCENT),
        egui::StrokeKind::Inside,
    );
    painter.rect(
        rect.shrink(6.0),
        CornerRadius::same(6),
        ACCENT_2.gamma_multiply(0.2),
        Stroke::new(1.0, ACCENT_2),
        egui::StrokeKind::Inside,
    );
    painter.text(rect.center(), Align2::CENTER_CENTER, "R", FontId::monospace(13.0), TEXT);
}

fn status_dot(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(12.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.0, color);
    ui.painter()
        .circle_stroke(rect.center(), 6.0, Stroke::new(1.0, color.gamma_multiply(0.4)));
}

fn empty_state(ui: &mut egui::Ui, text: &str) {
    ui.add_space(28.0);
    ui.vertical_centered(|ui| {
        ui.label(RichText::new(text).color(DIM));
    });
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// ASCII case-insensitive substring test without allocating. `needle` must already be lowercase.
fn contains_ci(haystack: &str, needle: &str) -> bool {
    let (h, n) = (haystack.as_bytes(), needle.as_bytes());
    n.is_empty() || (h.len() >= n.len() && h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n)))
}

fn clip_text(value: String, max_chars: usize) -> String {
    match value.char_indices().nth(max_chars) {
        Some((end, _)) => {
            let mut cut = value[..end].to_string();
            cut.push('…');
            cut
        }
        None => value,
    }
}

fn file_name_of(path: &Path) -> String {
    path.file_name()
        .map_or_else(|| path.display().to_string(), |name| name.to_string_lossy().into_owned())
}

// ---------------------------------------------------------------- engine thread

const MAX_STRINGS: usize = 250_000;
const MAX_XREFS: usize = 300;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FnKind {
    /// Exported JNI entry point (`Java_...`): the bridge between Java code and native game code.
    Jni,
    /// Unity IL2CPP runtime or generated code.
    Il2cpp,
    /// Has a real symbol name.
    Named,
    /// Named by the engine (`FUN_...`, `sub_...`).
    Auto,
}

impl FnKind {
    fn color(self) -> Color32 {
        match self {
            FnKind::Jni => GOOD,
            FnKind::Il2cpp => PINK,
            FnKind::Named => BLUE,
            FnKind::Auto => BORDER,
        }
    }

    fn badge(self) -> Option<&'static str> {
        match self {
            FnKind::Jni => Some("JNI"),
            FnKind::Il2cpp => Some("IL2CPP"),
            FnKind::Named | FnKind::Auto => None,
        }
    }
}

fn classify_function(name: &str) -> FnKind {
    if name.starts_with("Java_") || name.starts_with("JNI_") {
        FnKind::Jni
    } else if contains_ci(name, "il2cpp") {
        FnKind::Il2cpp
    } else if ["FUN_", "sub_", "thunk_FUN_", "func_", "fcn.", "unk_"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
    {
        FnKind::Auto
    } else {
        FnKind::Named
    }
}

struct FunctionRow {
    name: String,
    address: u64,
    kind: FnKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InsnKind {
    Call,
    Branch,
    Ret,
    Nop,
    Other,
}

impl InsnKind {
    fn color(self) -> Color32 {
        match self {
            InsnKind::Call => BLUE,
            InsnKind::Branch => WARN,
            InsnKind::Ret => BAD,
            InsnKind::Nop => DIM,
            InsnKind::Other => MNEMONIC,
        }
    }
}

/// Rough control-flow class of a mnemonic, covering x86, ARM/AArch64, MIPS/RISC-V and Dalvik.
fn classify_mnemonic(mnemonic: &str) -> InsnKind {
    let lower = mnemonic.to_ascii_lowercase();
    let m = lower.as_str();
    if m.starts_with("nop") {
        InsnKind::Nop
    } else if m.starts_with("ret") || m == "eret" || m.starts_with("return") {
        InsnKind::Ret
    } else if matches!(m, "call" | "callq" | "bl" | "blr" | "blx" | "blraa" | "blrab" | "jal" | "jalr")
        || m.starts_with("invoke")
    {
        InsnKind::Call
    } else if m.starts_with('j')
        || m.starts_with("goto")
        || m.starts_with("if-")
        || m.starts_with("cb")
        || m.starts_with("tb")
        || m.starts_with("b.")
        || matches!(
            m,
            "b" | "br"
                | "bx"
                | "braa"
                | "brab"
                | "beq"
                | "bne"
                | "bcs"
                | "bhs"
                | "bcc"
                | "blo"
                | "bmi"
                | "bpl"
                | "bvs"
                | "bvc"
                | "bhi"
                | "bls"
                | "bge"
                | "blt"
                | "bgt"
                | "ble"
                | "bal"
        )
    {
        InsnKind::Branch
    } else {
        InsnKind::Other
    }
}

struct InsnRow {
    address: u64,
    bytes: String,
    mnemonic: String,
    operands: String,
    kind: InsnKind,
}

struct StringRow {
    address: u64,
    value: String,
}

struct XrefData {
    callers: Vec<(u64, String)>,
    callees: Vec<(u64, String)>,
}

#[derive(Clone, Copy, PartialEq)]
enum EdgeKind {
    Taken,
    NotTaken,
    Jump,
    Fall,
}

struct GraphBlock {
    start: u64,
    lines: Vec<String>,
}

struct GraphData {
    blocks: Vec<GraphBlock>,
    edges: Vec<(usize, usize, EdgeKind)>,
}

enum PatchOp {
    Nop { address: u64, length: usize },
    InvertBranch { address: u64 },
    ReturnConst { address: u64, value: u32 },
    Bytes { address: u64, data: Vec<u8> },
    Undo,
    RevertAll,
    Save(PathBuf),
}

enum Request {
    Open(PathBuf),
    Show(u64),
    Strings,
    Xrefs(u64),
    ListApk(PathBuf),
    ExtractLib { apk: PathBuf, entry: String },
    Patch(PatchOp),
}

enum Response {
    Status(String),
    Opened {
        file: String,
        arch: String,
        functions: Vec<FunctionRow>,
        can_patch: bool,
    },
    Function {
        address: u64,
        pseudocode: String,
        listing: Vec<InsnRow>,
        graph: Option<GraphData>,
    },
    Strings(Vec<StringRow>),
    Xrefs {
        address: u64,
        callers: Vec<(u64, String)>,
        callees: Vec<(u64, String)>,
    },
    ApkLibs {
        path: PathBuf,
        libs: Vec<(String, u64)>,
    },
    Extracted(PathBuf),
    PatchReport {
        text: String,
        saved: Option<PathBuf>,
    },
    Failed(String),
}

/// Callers and callees by function address, built once per opened file from the engine's call
/// graph (which reuses the call sites found during discovery).
struct CallIndex {
    callers: HashMap<u64, Vec<u64>>,
    callees: HashMap<u64, Vec<u64>>,
}

fn function_name(program: &Program, address: u64) -> String {
    match program.find_function_at(address) {
        Ok(Some(entry)) => entry.name,
        _ => format!("{address:#x}"),
    }
}

/// Native libraries inside an APK, arm64 first. Games keep their logic in these.
fn list_apk_libs(path: &Path) -> Result<Vec<(String, u64)>, String> {
    let file = std::fs::File::open(path).map_err(|err| format!("Cannot open {}: {err}", path.display()))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|err| format!("Not a valid APK/ZIP file: {err}"))?;
    let mut libs = Vec::new();
    for index in 0..archive.len() {
        let Ok(entry) = archive.by_index(index) else {
            continue;
        };
        let name = entry.name().to_string();
        if entry.is_file() && name.starts_with("lib/") && name.ends_with(".so") {
            libs.push((name, entry.size()));
        }
    }
    let rank = |name: &str| {
        if name.contains("/arm64-v8a/") {
            0
        } else if name.contains("/armeabi-v7a/") {
            1
        } else {
            2
        }
    };
    libs.sort_by(|a, b| rank(a.0.as_str()).cmp(&rank(b.0.as_str())).then_with(|| a.0.cmp(&b.0)));
    Ok(libs)
}

/// Extracts one library next to the APK (`<name>_libs/<abi>_<lib>.so`), falling back to the
/// temporary directory when that location is not writable.
fn extract_apk_entry(apk: &Path, entry: &str) -> Result<PathBuf, String> {
    let file = std::fs::File::open(apk).map_err(|err| format!("Cannot open {}: {err}", apk.display()))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|err| format!("Not a valid APK/ZIP file: {err}"))?;
    let mut source = archive
        .by_name(entry)
        .map_err(|err| format!("Cannot read {entry}: {err}"))?;
    let stem = apk
        .file_stem()
        .map_or_else(|| "apk".to_string(), |stem| stem.to_string_lossy().into_owned());
    let abi = entry.split('/').nth(1).unwrap_or("lib");
    let leaf = entry.rsplit('/').next().unwrap_or(entry);
    let mut dir = apk.parent().map_or_else(
        || PathBuf::from(format!("{stem}_libs")),
        |parent| parent.join(format!("{stem}_libs")),
    );
    if std::fs::create_dir_all(&dir).is_err() {
        dir = std::env::temp_dir().join(format!("{stem}_libs"));
        std::fs::create_dir_all(&dir).map_err(|err| format!("Cannot create {}: {err}", dir.display()))?;
    }
    let out = dir.join(format!("{abi}_{leaf}"));
    let mut target = std::fs::File::create(&out).map_err(|err| format!("Cannot write {}: {err}", out.display()))?;
    std::io::copy(&mut source, &mut target).map_err(|err| format!("Extraction failed: {err}"))?;
    Ok(out)
}

fn engine_thread(requests: Receiver<Request>, responses: Sender<Response>, ctx: egui::Context) {
    let send = |response: Response| {
        let _ = responses.send(response);
        ctx.request_repaint();
    };
    let mut program: Option<Program> = None;
    let mut image: Option<PatchableImage> = None;
    let mut call_index: Option<CallIndex> = None;
    while let Ok(request) = requests.recv() {
        match request {
            Request::Open(path) => {
                program = None;
                image = None;
                call_index = None;
                send(Response::Status(format!("Opening {} ...", path.display())));
                let mut opened = match Program::open(&path, None) {
                    Ok(opened) => opened,
                    Err(err) => {
                        send(Response::Failed(format!(
                            "Cannot open {}: {}",
                            path.display(),
                            err.explain()
                        )));
                        continue;
                    }
                };
                send(Response::Status("Discovering functions ...".to_string()));
                if let Err(err) = opened.discover_functions() {
                    send(Response::Failed(format!(
                        "Function discovery failed: {}",
                        err.explain()
                    )));
                    continue;
                }
                match opened.functions() {
                    Ok(entries) => {
                        let functions = entries
                            .into_iter()
                            .map(|entry| {
                                let kind = classify_function(&entry.name);
                                FunctionRow {
                                    name: entry.name,
                                    address: entry.address,
                                    kind,
                                }
                            })
                            .collect();
                        let file = file_name_of(&path);
                        let arch = opened.language_id().to_string();
                        // Patching works on the file bytes; APK/DEX/class inputs are not patchable here.
                        image = PatchableImage::open(&path).ok();
                        program = Some(opened);
                        send(Response::Opened {
                            file,
                            arch,
                            functions,
                            can_patch: image.is_some(),
                        });
                    }
                    Err(err) => send(Response::Failed(format!(
                        "Cannot list functions: {}",
                        err.explain()
                    ))),
                }
            }
            Request::ListApk(path) => {
                send(Response::Status(format!("Reading {} ...", path.display())));
                match list_apk_libs(&path) {
                    Ok(libs) => send(Response::ApkLibs { path, libs }),
                    Err(message) => send(Response::Failed(message)),
                }
            }
            Request::ExtractLib { apk, entry } => {
                send(Response::Status(format!("Extracting {entry} ...")));
                match extract_apk_entry(&apk, &entry) {
                    Ok(out) => send(Response::Extracted(out)),
                    Err(message) => send(Response::Failed(message)),
                }
            }
            Request::Show(address) => {
                let Some(program) = program.as_mut() else {
                    continue;
                };
                send(Response::Status(format!("Decompiling {address:#x} ...")));
                let pseudocode = match program.decompile(address) {
                    Ok(text) => text,
                    Err(err) => format!("/* decompilation failed: {} */\n", err.explain()),
                };
                let (listing, graph) = function_views(program, address);
                send(Response::Function {
                    address,
                    pseudocode,
                    listing,
                    graph,
                });
            }
            Request::Strings => {
                let Some(program) = program.as_ref() else {
                    continue;
                };
                send(Response::Status("Reading strings ...".to_string()));
                match program.strings() {
                    Ok(entries) => {
                        let rows = entries
                            .into_iter()
                            .take(MAX_STRINGS)
                            .map(|entry| StringRow {
                                address: entry.address,
                                value: clip_text(entry.value, 200),
                            })
                            .collect();
                        send(Response::Strings(rows));
                    }
                    Err(err) => send(Response::Failed(format!(
                        "Cannot read strings: {}",
                        err.explain()
                    ))),
                }
            }
            Request::Xrefs(address) => {
                let Some(program) = program.as_mut() else {
                    continue;
                };
                if call_index.is_none() {
                    send(Response::Status("Building call graph ...".to_string()));
                    match program.call_graph() {
                        Ok(edges) => {
                            let mut index = CallIndex {
                                callers: HashMap::new(),
                                callees: HashMap::new(),
                            };
                            for edge in edges {
                                index.callers.entry(edge.callee).or_default().push(edge.caller);
                                index.callees.entry(edge.caller).or_default().push(edge.callee);
                            }
                            for list in index.callers.values_mut().chain(index.callees.values_mut()) {
                                list.sort_unstable();
                                list.dedup();
                            }
                            call_index = Some(index);
                        }
                        Err(err) => {
                            send(Response::Failed(format!("Call graph failed: {}", err.explain())));
                            continue;
                        }
                    }
                }
                let Some(index) = call_index.as_ref() else {
                    continue;
                };
                let program: &Program = program;
                let names = |list: Option<&Vec<u64>>| -> Vec<(u64, String)> {
                    list.map(|items| {
                        items
                            .iter()
                            .take(MAX_XREFS)
                            .map(|&target| (target, function_name(program, target)))
                            .collect()
                    })
                    .unwrap_or_default()
                };
                let callers = names(index.callers.get(&address));
                let callees = names(index.callees.get(&address));
                send(Response::Xrefs {
                    address,
                    callers,
                    callees,
                });
            }
            Request::Patch(op) => {
                let Some(image) = image.as_mut() else {
                    send(Response::Failed(
                        "This file cannot be patched (not an ELF, PE or Mach-O image).".to_string(),
                    ));
                    continue;
                };
                let mut saved = None;
                let result = match op {
                    PatchOp::Nop { address, length } => image.nop(address, length),
                    PatchOp::InvertBranch { address } => image.invert_branch(address),
                    PatchOp::ReturnConst { address, value } => image.return_const(address, value),
                    PatchOp::Bytes { address, data } => image.write(address, &data, "manual bytes"),
                    PatchOp::Undo => {
                        image.undo();
                        Ok(())
                    }
                    PatchOp::RevertAll => {
                        image.revert_all();
                        Ok(())
                    }
                    PatchOp::Save(path) => {
                        image.fix_pe_checksum();
                        let result = image.save(&path);
                        if result.is_ok() {
                            saved = Some(path);
                        }
                        result
                    }
                };
                match result {
                    Ok(()) => send(Response::PatchReport {
                        text: image.report(),
                        saved,
                    }),
                    Err(err) => send(Response::Failed(format!("Patch failed: {}", err.explain()))),
                }
            }
        }
    }
}

/// The listing and the control-flow graph of one function from a single disassembly pass (the
/// first version disassembled the function twice).
fn function_views(program: &mut Program, address: u64) -> (Vec<InsnRow>, Option<GraphData>) {
    let size = match program.function_size(address) {
        Ok(size) if size > 0 => size,
        _ => return (Vec::new(), None),
    };
    let Ok(report) = program.disassemble_range_recovering(address, size) else {
        return (Vec::new(), None);
    };
    let mut rows: Vec<InsnRow> = report
        .instructions
        .iter()
        .map(|instruction| {
            let mut bytes = String::with_capacity(instruction.bytes.len() * 3);
            for (index, byte) in instruction.bytes.iter().enumerate() {
                if index > 0 {
                    bytes.push(' ');
                }
                let _ = write!(bytes, "{byte:02x}");
            }
            InsnRow {
                address: instruction.address,
                bytes,
                kind: classify_mnemonic(&instruction.mnemonic),
                mnemonic: instruction.mnemonic.to_string(),
                operands: instruction.operands.to_string(),
            }
        })
        .collect();
    for gap in &report.gaps {
        rows.push(InsnRow {
            address: gap.address,
            bytes: String::new(),
            mnemonic: String::new(),
            operands: format!("<undecoded {} byte(s)>", gap.length),
            kind: InsnKind::Other,
        });
    }
    rows.sort_by_key(|row| row.address);
    let cfg = BinaryIntelligence::cfg_from_instructions(address, report.instructions);
    (rows, Some(graph_data(&cfg)))
}

fn graph_data(cfg: &ghidra_decompiler::intelligence::ControlFlowGraph) -> GraphData {
    let mut order: Vec<(u64, usize)> = cfg
        .blocks
        .iter()
        .enumerate()
        .map(|(index, block)| (block.start, index))
        .collect();
    order.sort_unstable();
    let block_of = |address: u64| -> Option<usize> {
        let position = order.partition_point(|(start, _)| *start <= address);
        let (_, index) = *order.get(position.checked_sub(1)?)?;
        (address < cfg.blocks[index].end.max(cfg.blocks[index].start + 1)).then_some(index)
    };
    let blocks: Vec<GraphBlock> = cfg
        .blocks
        .iter()
        .map(|block| {
            let mut lines: Vec<String> = block
                .instructions
                .iter()
                .take(10)
                .map(|instruction| {
                    format!(
                        "{:#x}  {} {}",
                        instruction.address, instruction.mnemonic, instruction.operands
                    )
                })
                .collect();
            if block.instructions.len() > 10 {
                lines.push(format!("... {} more", block.instructions.len() - 10));
            }
            GraphBlock {
                start: block.start,
                lines,
            }
        })
        .collect();
    let mut has_conditional = vec![false; cfg.blocks.len()];
    for edge in &cfg.edges {
        if edge.kind == FlowKind::ConditionalBranch
            && let Some(from) = block_of(edge.from)
        {
            has_conditional[from] = true;
        }
    }
    let mut edges = Vec::new();
    for edge in &cfg.edges {
        let (Some(from), Some(to_address)) = (block_of(edge.from), edge.to) else {
            continue;
        };
        let Some(to) = block_of(to_address) else {
            continue;
        };
        let kind = match edge.kind {
            FlowKind::ConditionalBranch => EdgeKind::Taken,
            FlowKind::Branch => EdgeKind::Jump,
            FlowKind::Fallthrough if has_conditional[from] => EdgeKind::NotTaken,
            FlowKind::Fallthrough => EdgeKind::Fall,
            _ => continue,
        };
        edges.push((from, to, kind));
    }
    GraphData { blocks, edges }
}

// ---------------------------------------------------------------- graph layout

struct GraphView {
    data: GraphData,
    rects: Vec<egui::Rect>,
    size: Vec2,
}

const BLOCK_WIDTH: f32 = 300.0;
const LINE_HEIGHT: f32 = 15.0;
const GAP_X: f32 = 40.0;
const GAP_Y: f32 = 56.0;

impl GraphView {
    fn new(data: GraphData) -> GraphView {
        let count = data.blocks.len();
        let mut successors = vec![Vec::new(); count];
        for (from, to, _) in &data.edges {
            successors[*from].push(*to);
        }
        let mut layer = vec![usize::MAX; count];
        if count > 0 {
            layer[0] = 0;
            let mut queue = VecDeque::from([0usize]);
            while let Some(block) = queue.pop_front() {
                for &next in &successors[block] {
                    if layer[next] == usize::MAX {
                        layer[next] = layer[block] + 1;
                        queue.push_back(next);
                    }
                }
            }
        }
        let deepest = layer
            .iter()
            .copied()
            .filter(|layer| *layer != usize::MAX)
            .max()
            .unwrap_or(0);
        for entry in &mut layer {
            if *entry == usize::MAX {
                *entry = deepest + 1;
            }
        }
        let mut rows: Vec<Vec<usize>> = vec![Vec::new(); deepest + 2];
        for (block, &row) in layer.iter().enumerate() {
            rows[row].push(block);
        }
        let mut rects = vec![egui::Rect::NOTHING; count];
        let mut y = 0.0f32;
        let mut width = 0.0f32;
        for row in &rows {
            let height = row
                .iter()
                .map(|&block| 26.0 + LINE_HEIGHT * data.blocks[block].lines.len().max(1) as f32)
                .fold(0.0f32, f32::max);
            for (column, &block) in row.iter().enumerate() {
                let x = column as f32 * (BLOCK_WIDTH + GAP_X);
                let own = 26.0 + LINE_HEIGHT * data.blocks[block].lines.len().max(1) as f32;
                rects[block] = egui::Rect::from_min_size(egui::pos2(x, y), Vec2::new(BLOCK_WIDTH, own));
                width = width.max(x + BLOCK_WIDTH);
            }
            y += height + GAP_Y;
        }
        GraphView {
            data,
            rects,
            size: Vec2::new(width.max(1.0), y.max(1.0)),
        }
    }

    fn draw(&self, ui: &mut egui::Ui, zoom: f32) {
        let margin = 20.0;
        // Only what is on screen gets painted: a big function has hundreds of blocks and drawing
        // all of them every frame is what makes graph views stutter on phones.
        let visible = ui.clip_rect();
        let (response, painter) =
            ui.allocate_painter(self.size * zoom + Vec2::splat(margin * 2.0), egui::Sense::hover());
        let origin = response.rect.min + Vec2::splat(margin);
        let place = |rect: egui::Rect| {
            egui::Rect::from_min_max(
                origin + rect.min.to_vec2() * zoom,
                origin + rect.max.to_vec2() * zoom,
            )
        };
        let mut has_exit_edge = vec![false; self.data.blocks.len()];
        for &(from, to, kind) in &self.data.edges {
            has_exit_edge[from] = true;
            let color = match kind {
                EdgeKind::Taken => GOOD,
                EdgeKind::NotTaken => BAD,
                EdgeKind::Jump => BLUE,
                EdgeKind::Fall => DIM,
            };
            let a = place(self.rects[from]);
            let b = place(self.rects[to]);
            let start = egui::pos2(a.center().x, a.bottom());
            let end = egui::pos2(b.center().x, b.top());
            if !egui::Rect::from_two_pos(start, end).expand(40.0).intersects(visible) {
                continue;
            }
            let bend = ((end.y - start.y).abs() * 0.5).max(28.0 * zoom);
            let control_1 = egui::pos2(start.x, start.y + bend);
            let control_2 = egui::pos2(end.x, end.y - bend);
            painter.add(egui::epaint::CubicBezierShape::from_points_stroke(
                [start, control_1, control_2, end],
                false,
                Color32::TRANSPARENT,
                Stroke::new(2.0, color),
            ));
            let direction = (end - control_2).normalized();
            if direction.x.is_finite() && direction.y.is_finite() {
                let normal = Vec2::new(-direction.y, direction.x);
                let scale = zoom.max(0.6);
                let base = end - direction * 10.0 * scale;
                painter.add(egui::Shape::convex_polygon(
                    vec![end, base + normal * 5.0 * scale, base - normal * 5.0 * scale],
                    color,
                    Stroke::NONE,
                ));
            }
        }
        for (index, block) in self.data.blocks.iter().enumerate() {
            let rect = place(self.rects[index]);
            if !rect.intersects(visible) {
                continue;
            }
            // Green outline: function entry. Red: leaves the function (no outgoing edge).
            let outline = if index == 0 {
                GOOD
            } else if !has_exit_edge[index] {
                BAD
            } else {
                ACCENT
            };
            painter.rect(
                rect,
                CornerRadius::same(12),
                CARD,
                Stroke::new(1.5, outline.gamma_multiply(0.9)),
                egui::StrokeKind::Inside,
            );
            let header = egui::Rect::from_min_size(rect.min, Vec2::new(rect.width(), 22.0 * zoom));
            painter.rect_filled(
                header.shrink(1.5),
                CornerRadius {
                    nw: 10,
                    ne: 10,
                    sw: 0,
                    se: 0,
                },
                outline.gamma_multiply(0.28),
            );
            painter.text(
                header.left_center() + Vec2::new(10.0 * zoom, 0.0),
                Align2::LEFT_CENTER,
                format!("{:#x}", block.start),
                FontId::monospace(12.0 * zoom),
                TEXT,
            );
            for (line_index, line) in block.lines.iter().enumerate() {
                painter.text(
                    egui::pos2(
                        rect.left() + 10.0 * zoom,
                        rect.top() + (24.0 + LINE_HEIGHT * line_index as f32) * zoom,
                    ),
                    Align2::LEFT_TOP,
                    line,
                    FontId::monospace(11.5 * zoom),
                    TEXT,
                );
            }
        }
    }
}

// ---------------------------------------------------------------- syntax coloring

const C_KEYWORDS: &[&str] = &[
    "if",
    "else",
    "while",
    "for",
    "do",
    "return",
    "goto",
    "switch",
    "case",
    "break",
    "continue",
    "default",
    "void",
    "int",
    "char",
    "long",
    "short",
    "unsigned",
    "signed",
    "float",
    "double",
    "struct",
    "union",
    "enum",
    "sizeof",
    "bool",
    "undefined",
    "undefined1",
    "undefined2",
    "undefined4",
    "undefined8",
    "code",
    "byte",
    "uint",
    "ulong",
];

fn highlight_into(job: &mut egui::text::LayoutJob, line: &str) {
    let (code, comment) = match line.find("//") {
        Some(position) => (&line[..position], Some(&line[position..])),
        None => (line, None),
    };
    let mut word = String::new();
    for character in code.chars() {
        if character.is_alphanumeric() || character == '_' {
            word.push(character);
        } else {
            flush_word(job, &mut word);
            let mut buffer = [0u8; 4];
            append_text(job, character.encode_utf8(&mut buffer), DIM);
        }
    }
    flush_word(job, &mut word);
    if let Some(comment) = comment {
        append_text(job, comment, DIM);
    }
}

/// One pseudocode line with a line-number gutter.
fn highlight_numbered(number: usize, line: &str) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    append_text(&mut job, &format!("{number:>4}  "), DIM.gamma_multiply(0.6));
    highlight_into(&mut job, line);
    job
}

fn append_text(job: &mut egui::text::LayoutJob, text: &str, color: Color32) {
    job.append(
        text,
        0.0,
        egui::TextFormat {
            font_id: FontId::monospace(13.0),
            color,
            ..Default::default()
        },
    );
}

fn flush_word(job: &mut egui::text::LayoutJob, word: &mut String) {
    if word.is_empty() {
        return;
    }
    let color = if C_KEYWORDS.contains(&word.as_str()) {
        ACCENT
    } else if word.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        WARN
    } else if word.starts_with("FUN_") || word.starts_with("sub_") {
        ACCENT_2
    } else {
        TEXT
    };
    append_text(job, word, color);
    word.clear();
}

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

    fn functions_page(&mut self, ui: &mut egui::Ui, phone: bool) {
        if self.file.is_none() {
            self.home_page(ui);
            return;
        }
        self.refresh_shown();
        ui.add(
            egui::TextEdit::singleline(&mut self.filter)
                .hint_text("Search name or address")
                .desired_width(f32::INFINITY),
        );
        ui.horizontal_wrapped(|ui| {
            for (label, value, color) in [
                ("All", FnFilter::All, ACCENT),
                ("Named", FnFilter::Named, BLUE),
                ("JNI", FnFilter::Jni, GOOD),
            ] {
                if toggle_chip(ui, label, self.fn_filter == value, color) {
                    self.fn_filter = value;
                }
            }
            ui.label(
                RichText::new(format!("{} / {}", self.shown.len(), self.functions.len()))
                    .color(DIM)
                    .size(12.0),
            );
        });
        let row_height = 54.0;
        let mut clicked = None;
        let selected = self.selected;
        let functions = &self.functions;
        let shown = &self.shown;
        egui::ScrollArea::vertical()
            .id_salt("function_list")
            .auto_shrink([false, false])
            .show_rows(ui, row_height, shown.len(), |ui, range| {
                for &index in &shown[range] {
                    let row = &functions[index as usize];
                    let (rect, response) =
                        ui.allocate_exact_size(Vec2::new(ui.available_width(), row_height), egui::Sense::click());
                    let is_selected = selected == Some(row.address);
                    let (fill, stroke) = if is_selected {
                        (ACCENT.gamma_multiply(0.16), Stroke::new(1.5, ACCENT))
                    } else if response.hovered() {
                        (CARD_HOT, Stroke::new(1.0, ACCENT.gamma_multiply(0.5)))
                    } else {
                        (CARD, Stroke::new(1.0, BORDER))
                    };
                    let painter = ui.painter();
                    painter.rect(rect, CornerRadius::same(14), fill, stroke, egui::StrokeKind::Inside);
                    painter.rect_filled(
                        egui::Rect::from_min_size(
                            rect.left_top() + Vec2::new(9.0, 12.0),
                            Vec2::new(4.0, rect.height() - 24.0),
                        ),
                        CornerRadius::same(2),
                        row.kind.color(),
                    );
                    let badge = row.kind.badge();
                    let right_pad = if badge.is_some() { 84.0 } else { 12.0 };
                    let clipped = painter.with_clip_rect(egui::Rect::from_min_max(
                        rect.min,
                        rect.max - Vec2::new(right_pad, 0.0),
                    ));
                    clipped.text(
                        rect.left_top() + Vec2::new(24.0, 9.0),
                        Align2::LEFT_TOP,
                        &row.name,
                        FontId::proportional(15.0),
                        TEXT,
                    );
                    painter.text(
                        rect.left_bottom() + Vec2::new(24.0, -8.0),
                        Align2::LEFT_BOTTOM,
                        format!("{:#010x}", row.address),
                        FontId::monospace(12.0),
                        ACCENT_2,
                    );
                    if let Some(badge) = badge {
                        paint_chip(painter, rect.right_center() - Vec2::new(10.0, 0.0), badge, row.kind.color());
                    }
                    if response.clicked() {
                        clicked = Some(row.address);
                    }
                }
            });
        if let Some(address) = clicked {
            self.select(address, phone);
        }
    }

    fn listing_page(&mut self, ui: &mut egui::Ui) {
        if self.listing.is_empty() {
            empty_state(ui, "Select a function to see its disassembly.");
            return;
        }
        let mut go_patch = false;
        if let Some(address) = self.selected_insn {
            ui.horizontal(|ui| {
                chip(ui, &format!("selected {address:#x}"), WARN);
                if ui.button("Patch here").clicked() {
                    go_patch = true;
                }
            });
        } else {
            ui.label(RichText::new("Tap an instruction to pick a patch address.").color(DIM));
        }
        let row_height = ui.text_style_height(&egui::TextStyle::Monospace) + 8.0;
        let selected_insn = self.selected_insn;
        let mut clicked = None;
        egui::Frame::new()
            .fill(CODE_BG)
            .corner_radius(CornerRadius::same(16))
            .stroke(Stroke::new(1.5, Tab::Listing.color().gamma_multiply(0.6)))
            .inner_margin(Margin::same(8))
            .show(ui, |ui| {
                egui::ScrollArea::both()
                    .id_salt("listing")
                    .auto_shrink([false, false])
                    .show_rows(ui, row_height, self.listing.len(), |ui, range| {
                        for row in &self.listing[range] {
                            let mut job = egui::text::LayoutJob::default();
                            let font = FontId::monospace(13.0);
                            let mut part = |text: String, color: Color32| {
                                job.append(
                                    &text,
                                    0.0,
                                    egui::TextFormat {
                                        font_id: font.clone(),
                                        color,
                                        ..Default::default()
                                    },
                                );
                            };
                            part(format!("{:#010x}  ", row.address), ACCENT_2.gamma_multiply(0.85));
                            part(format!("{:<24} ", row.bytes), DIM.gamma_multiply(0.7));
                            part(format!("{:<7} ", row.mnemonic), row.kind.color());
                            part(row.operands.clone(), TEXT);
                            let selected = selected_insn == Some(row.address);
                            if ui.selectable_label(selected, job).clicked() {
                                clicked = Some(row.address);
                            }
                        }
                    });
            });
        if let Some(address) = clicked {
            self.selected_insn = Some(address);
            self.patch.address = format!("{address:#x}");
            self.status = format!("Patch address {address:#x}");
            self.failed = false;
        }
        if go_patch {
            self.tab = Tab::Patch;
        }
    }

    fn pseudocode_page(&mut self, ui: &mut egui::Ui, phone: bool) {
        if self.pseudocode.is_empty() {
            empty_state(ui, "Select a function to decompile it.");
            return;
        }
        let mut want_xrefs = false;
        let mut copy = false;
        ui.horizontal_wrapped(|ui| {
            if let Some(address) = self.selected {
                chip(ui, &format!("{address:#x}"), ACCENT_2);
            }
            chip(ui, &format!("{} lines", self.pseudocode.len()), DIM);
            if ui.button("Callers / callees").clicked() {
                want_xrefs = true;
            }
            if HAS_CLIPBOARD && ui.button("Copy").clicked() {
                copy = true;
            }
        });
        if copy {
            ui.ctx().copy_text(self.pseudocode.join("\n"));
            self.status = "Copied pseudocode".to_string();
        }
        if want_xrefs && let Some(address) = self.selected {
            self.busy = true;
            let _ = self.requests.send(Request::Xrefs(address));
        }
        let mut jump = None;
        if let Some(xrefs) = &self.xrefs {
            glow_card(ui, ACCENT_2, |ui| {
                for (title, list) in [("Called by", &xrefs.callers), ("Calls", &xrefs.callees)] {
                    ui.label(RichText::new(format!("{title} ({})", list.len())).strong().size(14.0));
                    ui.horizontal_wrapped(|ui| {
                        for (address, name) in list.iter().take(24) {
                            let button = egui::Button::new(RichText::new(clip_text(name.clone(), 26)).size(12.5))
                                .corner_radius(CornerRadius::same(255));
                            if ui.add(button).clicked() {
                                jump = Some(*address);
                            }
                        }
                        if list.len() > 24 {
                            ui.label(RichText::new(format!("+{} more", list.len() - 24)).color(DIM).size(12.0));
                        }
                    });
                }
            });
        }
        egui::Frame::new()
            .fill(CODE_BG)
            .corner_radius(CornerRadius::same(16))
            .stroke(Stroke::new(1.5, Tab::Pseudocode.color().gamma_multiply(0.6)))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                let row_height = ui.text_style_height(&egui::TextStyle::Monospace) + 3.0;
                let lines = &self.pseudocode;
                egui::ScrollArea::both()
                    .id_salt("pseudocode")
                    .auto_shrink([false, false])
                    .show_rows(ui, row_height, lines.len(), |ui, range| {
                        for (offset, line) in lines[range.clone()].iter().enumerate() {
                            ui.label(highlight_numbered(range.start + offset + 1, line));
                        }
                    });
            });
        if let Some(address) = jump {
            self.select(address, phone);
        }
    }

    fn graph_page(&mut self, ui: &mut egui::Ui) {
        // Pinch to zoom on touch screens, ctrl+scroll on desktop.
        let pinch = ui.input(|input| input.zoom_delta());
        if (pinch - 1.0).abs() > f32::EPSILON {
            self.graph_zoom = (self.graph_zoom * pinch).clamp(0.25, 2.5);
        }
        let Some(graph) = &self.graph else {
            empty_state(ui, "Select a function to see its control-flow graph.");
            return;
        };
        ui.horizontal_wrapped(|ui| {
            chip(ui, &format!("{} blocks", graph.data.blocks.len()), PINK);
            chip(ui, &format!("{} edges", graph.data.edges.len()), DIM);
            chip(ui, "taken", GOOD);
            chip(ui, "not taken", BAD);
            chip(ui, "jump", BLUE);
        });
        ui.add(egui::Slider::new(&mut self.graph_zoom, 0.25..=2.5).text("zoom"));
        egui::Frame::new()
            .fill(CODE_BG)
            .corner_radius(CornerRadius::same(16))
            .stroke(Stroke::new(1.5, Tab::Graph.color().gamma_multiply(0.6)))
            .inner_margin(Margin::same(6))
            .show(ui, |ui| {
                egui::ScrollArea::both()
                    .id_salt("graph")
                    .auto_shrink([false, false])
                    .show(ui, |ui| graph.draw(ui, self.graph_zoom));
            });
    }

    fn strings_page(&mut self, ui: &mut egui::Ui) {
        if !self.strings_requested {
            self.strings_requested = true;
            self.busy = true;
            let _ = self.requests.send(Request::Strings);
        }
        ui.add(
            egui::TextEdit::singleline(&mut self.strings_filter)
                .hint_text("Search strings: premium, license, isPro, http ...")
                .desired_width(f32::INFINITY),
        );
        let key = (self.strings_filter.trim().to_ascii_lowercase(), self.strings.len());
        if self.strings_key.as_ref() != Some(&key) {
            self.strings_shown.clear();
            for (index, row) in self.strings.iter().enumerate() {
                if key.0.is_empty() || contains_ci(&row.value, &key.0) {
                    self.strings_shown.push(index as u32);
                }
            }
            self.strings_key = Some(key);
        }
        ui.label(
            RichText::new(format!(
                "{} of {} strings. Tap one to use its address for patching.",
                self.strings_shown.len(),
                self.strings.len()
            ))
            .color(DIM)
            .size(12.5),
        );
        let row_height = 48.0;
        let mut clicked = None;
        let strings = &self.strings;
        let shown = &self.strings_shown;
        egui::ScrollArea::vertical()
            .id_salt("strings")
            .auto_shrink([false, false])
            .show_rows(ui, row_height, shown.len(), |ui, range| {
                for &index in &shown[range] {
                    let row = &strings[index as usize];
                    let (rect, response) =
                        ui.allocate_exact_size(Vec2::new(ui.available_width(), row_height), egui::Sense::click());
                    let (fill, stroke) = if response.hovered() {
                        (CARD_HOT, Stroke::new(1.0, GOOD.gamma_multiply(0.6)))
                    } else {
                        (CARD, Stroke::new(1.0, BORDER))
                    };
                    let painter = ui.painter();
                    painter.rect(rect, CornerRadius::same(14), fill, stroke, egui::StrokeKind::Inside);
                    let clipped = painter.with_clip_rect(rect.shrink2(Vec2::new(12.0, 0.0)));
                    clipped.text(
                        rect.left_top() + Vec2::new(14.0, 8.0),
                        Align2::LEFT_TOP,
                        row.value.replace('\n', " "),
                        FontId::monospace(13.0),
                        TEXT,
                    );
                    painter.text(
                        rect.left_bottom() + Vec2::new(14.0, -7.0),
                        Align2::LEFT_BOTTOM,
                        format!("{:#010x}", row.address),
                        FontId::monospace(11.5),
                        GOOD,
                    );
                    if response.clicked() {
                        clicked = Some(index as usize);
                    }
                }
            });
        if let Some(index) = clicked {
            let address = strings[index].address;
            let value = strings[index].value.clone();
            self.patch.address = format!("{address:#x}");
            self.status = format!("Patch address {address:#x}");
            self.failed = false;
            if HAS_CLIPBOARD {
                ui.ctx().copy_text(value);
            }
        }
    }

    fn patch_page(&mut self, ui: &mut egui::Ui) {
        if !self.patch.can_patch {
            glow_card(ui, WARN, |ui| {
                ui.label(RichText::new("Patching").strong().size(18.0));
                ui.label(RichText::new("Open an ELF (.so), PE or Mach-O file to patch it.").color(DIM));
                ui.label(
                    RichText::new("For an APK, tap it in the file list and extract its native library first.")
                        .color(DIM),
                );
            });
            return;
        }
        let address = parse_number(&self.patch.address);
        let requests = self.requests.clone();
        let send = move |op: PatchOp| {
            let _ = requests.send(Request::Patch(op));
        };
        let mut open_patched = false;
        egui::ScrollArea::vertical()
            .id_salt("patch_page")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                glow_card(ui, WARN, |ui| {
                    ui.label(RichText::new("Quick mods").strong().size(18.0));
                    ui.label(
                        RichText::new(
                            "Pick an address (tap a function, or an instruction in Listing), then apply a patch. \
                             The patch is written for the file's own CPU. Patches are applied to a copy in memory; \
                             nothing changes on disk until you save.",
                        )
                        .color(DIM)
                        .size(12.5),
                    );
                    ui.horizontal(|ui| {
                        ui.label("Address");
                        ui.add(egui::TextEdit::singleline(&mut self.patch.address).desired_width(160.0));
                        if address.is_none() && !self.patch.address.trim().is_empty() {
                            ui.label(RichText::new("not a hex address").color(BAD).size(12.0));
                        }
                    });
                    ui.columns(2, |columns| {
                        if big_button(&mut columns[0], "Return true", GOOD)
                            && let Some(address) = address
                        {
                            send(PatchOp::ReturnConst { address, value: 1 });
                        }
                        if big_button(&mut columns[1], "Return false", BAD)
                            && let Some(address) = address
                        {
                            send(PatchOp::ReturnConst { address, value: 0 });
                        }
                    });
                    ui.columns(2, |columns| {
                        if big_button(&mut columns[0], "NOP", DIM)
                            && let (Some(address), Ok(length)) = (address, self.patch.length.trim().parse::<usize>())
                        {
                            send(PatchOp::Nop { address, length });
                        }
                        if big_button(&mut columns[1], "Invert branch", BLUE)
                            && let Some(address) = address
                        {
                            send(PatchOp::InvertBranch { address });
                        }
                    });
                    egui::CollapsingHeader::new("Advanced").show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label("NOP bytes");
                            ui.add(egui::TextEdit::singleline(&mut self.patch.length).desired_width(60.0));
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Return value (hex)");
                            ui.add(egui::TextEdit::singleline(&mut self.patch.value).desired_width(90.0));
                            if ui.button("Return constant").clicked()
                                && let (Some(address), Some(value)) = (address, parse_number(&self.patch.value))
                            {
                                send(PatchOp::ReturnConst {
                                    address,
                                    value: value as u32,
                                });
                            }
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Bytes");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.patch.bytes)
                                    .hint_text("90 90 c3")
                                    .desired_width(220.0),
                            );
                            if ui.button("Write").clicked()
                                && let (Some(address), Some(data)) = (address, parse_bytes(&self.patch.bytes))
                            {
                                send(PatchOp::Bytes { address, data });
                            }
                        });
                    });
                    ui.horizontal(|ui| {
                        if ui.button("Undo").clicked() {
                            send(PatchOp::Undo);
                        }
                        if ui.button("Revert all").clicked() {
                            send(PatchOp::RevertAll);
                        }
                    });
                });
                glow_card(ui, ACCENT, |ui| {
                    ui.label(RichText::new("Save").strong().size(16.0));
                    ui.add(egui::TextEdit::singleline(&mut self.patch.save_path).desired_width(f32::INFINITY));
                    ui.horizontal(|ui| {
                        if ui.add(primary_button("Save patched file", ACCENT)).clicked()
                            && !self.patch.save_path.trim().is_empty()
                        {
                            send(PatchOp::Save(PathBuf::from(self.patch.save_path.trim())));
                        }
                        if self.patch.saved.is_some() && ui.button("Open patched file").clicked() {
                            open_patched = true;
                        }
                    });
                });
                glow_card(ui, BORDER, |ui| {
                    ui.label(RichText::new("Patch journal").strong().size(16.0));
                    egui::ScrollArea::vertical().id_salt("patch_log").max_height(220.0).show(ui, |ui| {
                        let text = if self.patch.log.is_empty() {
                            "No patches yet."
                        } else {
                            &self.patch.log
                        };
                        ui.label(RichText::new(text).monospace());
                    });
                });
            });
        if open_patched && let Some(path) = self.patch.saved.clone() {
            self.open(path);
        }
    }

    fn page(&mut self, ui: &mut egui::Ui, phone: bool) {
        if self.file.is_none() {
            self.home_page(ui);
            return;
        }
        match self.tab {
            Tab::Functions => self.functions_page(ui, phone),
            Tab::Listing => self.listing_page(ui),
            Tab::Pseudocode => self.pseudocode_page(ui, phone),
            Tab::Graph => self.graph_page(ui),
            Tab::Strings => self.strings_page(ui),
            Tab::Patch => self.patch_page(ui),
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let phone = ctx.screen_rect().width() < PHONE_WIDTH;
        if self.themed != Some(phone) {
            apply_theme(ctx, phone);
            self.themed = Some(phone);
        }
        self.poll();
        let dropped = ctx.input(|input| input.raw.dropped_files.iter().find_map(|file| file.path.clone()));
        if let Some(path) = dropped {
            self.open_any(path);
        }
        let plain = |fill: Color32| egui::Frame::new().fill(fill).inner_margin(Margin::symmetric(14, 10));
        let bordered = |fill: Color32| plain(fill).stroke(Stroke::new(1.0, BORDER));

        egui::TopBottomPanel::top("app_bar")
            .frame(bordered(SURFACE))
            .show(ctx, |ui| self.app_bar(ui));

        if phone {
            if self.file.is_some() {
                egui::TopBottomPanel::bottom("nav")
                    .frame(
                        egui::Frame::new()
                            .fill(SURFACE)
                            .stroke(Stroke::new(1.0, BORDER))
                            .corner_radius(CornerRadius {
                                nw: 22,
                                ne: 22,
                                sw: 0,
                                se: 0,
                            })
                            .inner_margin(Margin::symmetric(8, 8)),
                    )
                    .show(ctx, |ui| {
                        ui.columns(PHONE_TABS.len(), |columns| {
                            for (column, tab) in columns.iter_mut().zip(PHONE_TABS) {
                                if nav_item(column, tab, self.tab, tab.short(), 44.0) {
                                    self.tab = tab;
                                }
                            }
                        });
                    });
            }
            egui::TopBottomPanel::bottom("status")
                .frame(plain(BG))
                .show(ctx, |ui| self.status_bar(ui));
            egui::CentralPanel::default()
                .frame(plain(BG))
                .show(ctx, |ui| self.page(ui, true));
        } else {
            egui::TopBottomPanel::bottom("status")
                .frame(bordered(SURFACE))
                .show(ctx, |ui| self.status_bar(ui));
            if self.file.is_some() {
                egui::SidePanel::left("functions")
                    .default_width(380.0)
                    .frame(plain(BG))
                    .show(ctx, |ui| self.functions_page(ui, false));
            }
            egui::CentralPanel::default().frame(plain(BG)).show(ctx, |ui| {
                if self.file.is_some() {
                    ui.horizontal(|ui| {
                        for tab in WIDE_TABS {
                            let clicked = ui
                                .allocate_ui(Vec2::new(118.0, 38.0), |ui| nav_item(ui, tab, self.tab, tab.title(), 38.0))
                                .inner;
                            if clicked {
                                self.tab = tab;
                            }
                        }
                    });
                    ui.add_space(6.0);
                    if self.tab == Tab::Functions {
                        self.tab = Tab::Pseudocode;
                    }
                }
                self.page(ui, false);
            });
        }
    }
}

/// Desktop entry point (Linux and Windows; macOS and iOS are not supported targets).
pub fn run_desktop() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Reverse++")
            .with_inner_size([1280.0, 800.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Reverse++",
        options,
        Box::new(|creation| Ok(Box::new(App::new(creation.egui_ctx.clone())))),
    )
}

/// Android entry point. The Android activity calls this instead of `main`; the whole UI is the
/// same code as on the desktop, switching to the phone layout on narrow screens.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
fn android_main(app: winit::platform::android::activity::AndroidApp) {
    android_logger::init_once(
        android_logger::Config::default()
            .with_max_level(log::LevelFilter::Info)
            .with_tag("ReversePP"),
    );
    std::panic::set_hook(Box::new(|info| {
        log::error!("panic: {info}\n{}", std::backtrace::Backtrace::force_capture());
    }));
    log::info!("Reverse++ starting");

    let options = eframe::NativeOptions {
        android_app: Some(app),
        ..Default::default()
    };
    if let Err(error) = eframe::run_native(
        "Reverse++",
        options,
        Box::new(|creation| Ok(Box::new(App::new(creation.egui_ctx.clone())))),
    ) {
        log::error!("eframe stopped: {error}");
    }
}
