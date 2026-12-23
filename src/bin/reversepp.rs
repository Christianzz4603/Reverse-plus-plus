//! `reversepp`: the headless Reverse++ command line, the counterpart of Ghidra's
//! `analyzeHeadless` and IDA's `idat`. It runs the same engine as the app without any UI, so it
//! works over SSH and in Termux.
//!
//!   reversepp                       interactive shell
//!   reversepp libgame.so            open a file, then interactive shell
//!   reversepp libgame.so -c "functions --jni; decompile Java_com_game_Native_init"
//!   reversepp libgame.so -s mods.rpp
//!
//! In a terminal it clears the screen, shows live progress ("Reversing functions...") and colours
//! its output. When output is piped, redirected or `--json`, it prints plain text only.

use std::collections::HashMap;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ghidra_decompiler::Program;
use ghidra_decompiler::intelligence::BinaryIntelligence;
use ghidra_decompiler::patch::PatchableImage;
use rustyline::completion::{Completer, Pair};
use rustyline::error::ReadlineError;
use rustyline::highlight::Highlighter;
use rustyline::hint::Hinter;
use rustyline::history::DefaultHistory;
use rustyline::validate::Validator;
use rustyline::{CompletionType, Config, Context, Editor, Helper};
use serde_json::json;

// The local web UI (`reversepp serve`).
#[path = "reversepp_web/web.rs"]
pub mod web;

const STACK_SIZES: [usize; 4] = [256 << 20, 64 << 20, 16 << 20, 4 << 20];

const HELP: &str = "\
FILES
  open <file> [--deep]        open a binary (or just type its path)
  apk-libs <apk>              list the native libraries inside an APK
  apk-extract <apk> <lib> [dir]   extract one library (name or part of it) and open it
  info                        file, architecture, function count, timings
  close

ANALYSIS
  functions [text] [--named] [--jni] [--il2cpp] [--limit N]
  find <text>                 search function names (same as: functions <text>)
  where <address>             which function contains an address
  decompile <fn|addr>         pseudo-C   (alias: dec)
  disasm <fn|addr> [bytes]    disassembly
  cfg <fn|addr>               basic blocks and edges
  callees <fn|addr>           what a function calls (fast, one function)
  callers <fn|addr>           who calls a function (scans all functions the first time)
  strings [text] [--limit N]  strings in the binary
  discover [--budget SECONDS] follow every call to find functions the metadata missed
  analyze <dir> [--limit N] [--budget SECONDS]   decompile many functions into <dir>/<name>.c

PATCHING
  ret1 <fn|addr>              make the function return 1 / true
  ret0 <fn|addr>              make the function return 0 / false
  ret <fn|addr> <hex value>   make the function return a constant
  nop <addr> [bytes]          overwrite instructions with NOPs
  invert <addr>               invert a conditional branch
  bytes <addr> <hex bytes>    write raw bytes
  patches                     list applied patches
  undo | revert
  save [path]                 write the patched file (default: <file>.patched)

OTHER
  clear                       clear the screen
  (web UI: start it from the shell prompt with  reversepp serve [file] [--port N])
  help, quit

Options: -c \"cmd; cmd\"  -s script  --json  --deep  --time  --no-color  -q  -V  -h
Web UI:  reversepp serve [file] [--port N] [--host H] [--no-open] [--no-wake-lock]
An address is hex (0x1234 or 1234). A function can be a full name or any unique part of one.
Patches stay in memory until `save`. Tab completes commands and function names.
";

// ---------------------------------------------------------------- terminal look

type Rgb = (u8, u8, u8);
const VIOLET: Rgb = (157, 124, 255);
const TEAL: Rgb = (34, 229, 201);
const PINK: Rgb = (255, 92, 170);
const GREEN: Rgb = (74, 222, 128);
const RED: Rgb = (255, 107, 107);
const AMBER: Rgb = (255, 184, 61);
const BLUE: Rgb = (92, 168, 255);
const DIM: Rgb = (138, 147, 168);
const WHITE: Rgb = (232, 235, 244);
const LILAC: Rgb = (196, 181, 253);

/// Colours on standard output (a terminal, and NO_COLOR not set).
static COLOR: AtomicBool = AtomicBool::new(false);
/// Live status lines and spinners on standard error (a terminal, not `--json`).
static FANCY: AtomicBool = AtomicBool::new(false);
/// What the engine is doing right now, for the web UI's progress line.
static STATUS: Mutex<String> = Mutex::new(String::new());

fn set_status(text: &str) {
    if let Ok(mut status) = STATUS.lock() {
        *status = text.to_string();
    }
}

fn current_status() -> String {
    STATUS.lock().map(|status| status.clone()).unwrap_or_default()
}

fn paint(color: Rgb, text: &str) -> String {
    if COLOR.load(Ordering::Relaxed) {
        format!("\x1b[38;2;{};{};{}m{text}\x1b[0m", color.0, color.1, color.2)
    } else {
        text.to_string()
    }
}

fn paint_bold(color: Rgb, text: &str) -> String {
    if COLOR.load(Ordering::Relaxed) {
        format!("\x1b[1;38;2;{};{};{}m{text}\x1b[0m", color.0, color.1, color.2)
    } else {
        text.to_string()
    }
}

/// Same as `paint`, for text that goes to standard error.
fn epaint(color: Rgb, text: &str) -> String {
    if FANCY.load(Ordering::Relaxed) {
        format!("\x1b[38;2;{};{};{}m{text}\x1b[0m", color.0, color.1, color.2)
    } else {
        text.to_string()
    }
}

fn gradient(text: &str, from: Rgb, to: Rgb) -> String {
    if !COLOR.load(Ordering::Relaxed) {
        return text.to_string();
    }
    let count = text.chars().count().max(2) - 1;
    let lerp = |a: u8, b: u8, step: usize| (a as f32 + (b as f32 - a as f32) * step as f32 / count as f32) as u8;
    let mut out = String::new();
    for (index, character) in text.chars().enumerate() {
        if character == ' ' {
            out.push(' ');
        } else {
            out.push_str(&format!(
                "\x1b[1;38;2;{};{};{}m{character}",
                lerp(from.0, to.0, index),
                lerp(from.1, to.1, index),
                lerp(from.2, to.2, index)
            ));
        }
    }
    out.push_str("\x1b[0m");
    out
}

fn clear_screen() {
    if COLOR.load(Ordering::Relaxed) {
        print!("\x1b[2J\x1b[3J\x1b[H");
        let _ = std::io::stdout().flush();
    }
}

fn banner() {
    let logo = ["┏━┓┏━╸╻ ╻┏━╸┏━┓┏━┓┏━╸", "┣┳┛┣╸ ┃┏┛┣╸ ┣┳┛┗━┓┣╸  ╺╋╸╺╋╸", "╹┗╸┗━╸┗┛ ┗━╸╹┗╸┗━┛┗━╸"];
    println!();
    for line in logo {
        println!("  {}", gradient(line, VIOLET, TEAL));
    }
    println!();
    println!(
        "  {}  {}",
        paint_bold(WHITE, &format!("v{}", env!("CARGO_PKG_VERSION"))),
        paint(DIM, "decompile · inspect · patch")
    );
    println!(
        "  {} {}  {} {}  {} {}",
        paint(TEAL, "open <file>"),
        paint(DIM, "load"),
        paint(TEAL, "help"),
        paint(DIM, "commands"),
        paint(TEAL, "quit"),
        paint(DIM, "leave")
    );
    println!();
}

fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        let mut cut: String = text.chars().take(max.saturating_sub(1)).collect();
        cut.push('…');
        cut
    }
}

/// A rounded box with a title and `label  value` rows.
fn panel(title: &str, rows: &[(&str, String)]) {
    let label_width = 10;
    let value_width = 30;
    let inner = label_width + 1 + value_width;
    let title = clip(title, inner - 3);
    let fill = "─".repeat(inner + 1 - title.chars().count() - 2);
    println!("  {}", paint(VIOLET, &format!("╭─ {}", paint_bold(WHITE, &title))) + &paint(VIOLET, &format!(" {fill}╮")));
    for (label, value) in rows {
        let value = clip(value, value_width);
        let pad = " ".repeat(value_width - value.chars().count());
        println!(
            "  {} {} {}{} {}",
            paint(VIOLET, "│"),
            paint(DIM, &format!("{label:<label_width$}")),
            paint(WHITE, &value),
            pad,
            paint(VIOLET, "│")
        );
    }
    println!("  {}", paint(VIOLET, &format!("╰{}╯", "─".repeat(inner + 2))));
}

/// A line of status text with a spinner, shown while the engine works (standard error only).
struct Task {
    label: String,
    stop: Arc<AtomicBool>,
    message: Arc<Mutex<String>>,
    handle: Option<JoinHandle<()>>,
    started: Instant,
}

impl Task {
    fn start(label: &str) -> Task {
        set_status(label);
        let stop = Arc::new(AtomicBool::new(false));
        let message = Arc::new(Mutex::new(String::new()));
        let started = Instant::now();
        let handle = if FANCY.load(Ordering::Relaxed) {
            let (stop, message, label) = (stop.clone(), message.clone(), label.to_string());
            Some(std::thread::spawn(move || {
                const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
                let mut frame = 0usize;
                while !stop.load(Ordering::Relaxed) {
                    let extra = message.lock().map(|text| text.clone()).unwrap_or_default();
                    eprint!(
                        "\r\x1b[K  {} {}{} {}",
                        epaint(VIOLET, FRAMES[frame % FRAMES.len()]),
                        epaint(WHITE, &label),
                        epaint(DIM, "..."),
                        epaint(DIM, &format!("{extra}{}{:.1}s", if extra.is_empty() { "" } else { "  " }, started.elapsed().as_secs_f64()))
                    );
                    let _ = std::io::stderr().flush();
                    frame += 1;
                    std::thread::sleep(Duration::from_millis(80));
                }
            }))
        } else {
            None
        };
        Task { label: label.to_string(), stop, message, handle, started }
    }

    fn update(&self, text: &str) {
        set_status(&format!("{} {text}", self.label));
        if let Ok(mut message) = self.message.lock() {
            *message = text.to_string();
        }
    }

    fn halt(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        set_status("");
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
            eprint!("\r\x1b[K");
        }
    }

    fn finish(mut self, ok: bool, detail: &str) {
        let was_fancy = self.handle.is_some();
        self.halt();
        if was_fancy {
            let mark = if ok { epaint(GREEN, "✓") } else { epaint(RED, "✗") };
            eprintln!(
                "  {} {} {} {}",
                mark,
                epaint(WHITE, &self.label),
                epaint(DIM, detail),
                epaint(DIM, &format!("({:.2}s)", self.started.elapsed().as_secs_f64()))
            );
        }
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        self.halt();
    }
}

type Res<T> = Result<T, String>;

/// Runs `work` under a spinner and prints `✓ label detail (time)` when it finishes.
fn run_task<T>(label: &str, work: impl FnOnce(&Task) -> Res<T>, detail: impl FnOnce(&T) -> String) -> Res<T> {
    let task = Task::start(label);
    match work(&task) {
        Ok(value) => {
            let text = detail(&value);
            task.finish(true, &text);
            Ok(value)
        }
        Err(message) => {
            task.finish(false, "");
            Err(message)
        }
    }
}

const C_KEYWORDS: [&str; 16] = [
    "if", "else", "while", "for", "do", "switch", "case", "default", "return", "break", "continue", "goto", "sizeof",
    "struct", "union", "enum",
];
const C_TYPES: [&str; 24] = [
    "void", "int", "uint", "long", "ulong", "short", "ushort", "char", "uchar", "byte", "bool", "float", "double",
    "code", "size_t", "undefined", "undefined1", "undefined2", "undefined4", "undefined8", "int8_t", "uint8_t",
    "int64_t", "uint64_t",
];

/// Light syntax colouring for pseudocode.
fn highlight_c(line: &str) -> String {
    if !COLOR.load(Ordering::Relaxed) {
        return line.to_string();
    }
    let (code, comment) = match line.find("//") {
        Some(position) => (&line[..position], Some(&line[position..])),
        None => (line, None),
    };
    let chars: Vec<char> = code.chars().collect();
    let mut out = String::new();
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        if character == '"' {
            let mut end = index + 1;
            while end < chars.len() && chars[end] != '"' {
                if chars[end] == '\\' {
                    end += 1;
                }
                end += 1;
            }
            let end = (end + 1).min(chars.len());
            out.push_str(&paint(GREEN, &chars[index..end].iter().collect::<String>()));
            index = end;
        } else if character.is_ascii_digit() {
            let mut end = index;
            while end < chars.len() && (chars[end].is_ascii_alphanumeric() || chars[end] == '.') {
                end += 1;
            }
            out.push_str(&paint(AMBER, &chars[index..end].iter().collect::<String>()));
            index = end;
        } else if character.is_alphabetic() || character == '_' {
            let mut end = index;
            while end < chars.len() && (chars[end].is_alphanumeric() || chars[end] == '_' || chars[end] == '@') {
                end += 1;
            }
            let word: String = chars[index..end].iter().collect();
            let next = chars[end..].iter().find(|c| !c.is_whitespace());
            let colored = if C_KEYWORDS.contains(&word.as_str()) {
                paint_bold(VIOLET, &word)
            } else if C_TYPES.contains(&word.as_str()) {
                paint(TEAL, &word)
            } else if next == Some(&'(') {
                paint(BLUE, &word)
            } else {
                word
            };
            out.push_str(&colored);
            index = end;
        } else {
            out.push(character);
            index += 1;
        }
    }
    if let Some(comment) = comment {
        out.push_str(&paint(DIM, comment));
    }
    out
}

fn mnemonic_color(mnemonic: &str) -> Rgb {
    let lower = mnemonic.to_ascii_lowercase();
    let m = lower.as_str();
    if m.starts_with("nop") {
        DIM
    } else if m.starts_with("ret") || m == "eret" || m.starts_with("return") {
        RED
    } else if matches!(m, "call" | "callq" | "bl" | "blr" | "blx" | "blraa" | "blrab" | "jal" | "jalr")
        || m.starts_with("invoke")
    {
        BLUE
    } else if m.starts_with('j')
        || m.starts_with("goto")
        || m.starts_with("if-")
        || m.starts_with("cb")
        || m.starts_with("tb")
        || m.starts_with("b.")
        || matches!(
            m,
            "b" | "br" | "bx" | "beq" | "bne" | "bcs" | "bhs" | "bcc" | "blo" | "bmi" | "bpl" | "bvs" | "bvc" | "bhi"
                | "bls" | "bge" | "blt" | "bgt" | "ble" | "bal"
        )
    {
        AMBER
    } else {
        LILAC
    }
}

fn print_help() {
    for line in HELP.lines() {
        let is_section = !line.is_empty() && !line.starts_with(' ') && line.chars().all(|c| c.is_ascii_uppercase() || c == ' ');
        if is_section {
            println!("{}", paint_bold(VIOLET, line));
        } else if line.starts_with("  ") {
            let trimmed = line.trim_start();
            match trimmed.find("  ") {
                Some(split) => println!("  {}{}", paint(TEAL, &trimmed[..split]), paint(DIM, &trimmed[split..])),
                None => println!("  {}", paint(TEAL, trimmed)),
            }
        } else {
            println!("{}", paint(DIM, line));
        }
    }
}

// ---------------------------------------------------------------- helpers

struct Func {
    name: String,
    address: u64,
}

fn parse_address(text: &str) -> Option<u64> {
    let hex = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"));
    match hex {
        Some(digits) => u64::from_str_radix(digits, 16).ok(),
        None => {
            if text.len() >= 4 && text.chars().all(|c| c.is_ascii_hexdigit()) {
                u64::from_str_radix(text, 16).ok()
            } else {
                None
            }
        }
    }
}

fn contains_ci(haystack: &str, needle_lower: &str) -> bool {
    let (h, n) = (haystack.as_bytes(), needle_lower.as_bytes());
    n.is_empty() || (h.len() >= n.len() && h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n)))
}

fn is_auto_name(name: &str) -> bool {
    ["FUN_", "sub_", "thunk_FUN_", "func_", "fcn.", "unk_"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn human_size(bytes: u64) -> String {
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < 3 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 { format!("{bytes} B") } else { format!("{value:.1} {}", ["B", "KB", "MB", "GB"][unit]) }
}

/// Splits `--limit 5 text` style arguments into (positional words, flags, `--limit` value).
struct Args {
    words: Vec<String>,
    flags: Vec<String>,
    limit: Option<usize>,
    budget: Option<u64>,
}

fn parse_args(tokens: &[&str]) -> Args {
    let mut args = Args { words: Vec::new(), flags: Vec::new(), limit: None, budget: None };
    let mut index = 0;
    while index < tokens.len() {
        let token = tokens[index];
        match token {
            "--limit" => {
                args.limit = tokens.get(index + 1).and_then(|value| value.parse().ok());
                index += 1;
            }
            "--budget" => {
                args.budget = tokens.get(index + 1).and_then(|value| value.parse().ok());
                index += 1;
            }
            flag if flag.starts_with("--") => args.flags.push(flag.to_string()),
            word => args.words.push(word.to_string()),
        }
        index += 1;
    }
    args
}

/// Finds a file from what the user typed: `~/x`, a path relative to the current folder, or (in
/// Termux) a name that lives in shared storage such as /sdcard or /sdcard/Download.
fn resolve_path(text: &str) -> Res<PathBuf> {
    let text = text.trim().trim_matches('"').trim_matches('\'');
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let expanded = match (text.strip_prefix("~/"), &home) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(text),
    };
    if expanded.exists() {
        return Ok(expanded);
    }
    if expanded.is_relative() {
        let mut roots: Vec<PathBuf> = Vec::new();
        if let Some(home) = &home {
            roots.push(home.join("storage/shared"));
            roots.push(home.join("storage/downloads"));
        }
        for fixed in ["/sdcard", "/sdcard/Download", "/storage/emulated/0", "/storage/emulated/0/Download"] {
            roots.push(PathBuf::from(fixed));
        }
        for root in roots {
            let candidate = root.join(&expanded);
            if candidate.exists() {
                return Ok(candidate);
            }
        }
    }
    let in_termux = std::env::var("PREFIX").is_ok_and(|prefix| prefix.contains("termux"));
    let mut message = format!("'{text}' not found");
    if in_termux && std::fs::read_dir("/sdcard").is_err() {
        message.push_str(". Termux cannot read shared storage yet: run `termux-setup-storage` once and allow the permission");
    }
    Err(message)
}

fn list_apk_libs(path: &Path) -> Res<Vec<(String, u64)>> {
    let file = std::fs::File::open(path).map_err(|err| format!("cannot open {}: {err}", path.display()))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|err| format!("not a valid APK/ZIP: {err}"))?;
    let mut libs = Vec::new();
    for index in 0..archive.len() {
        let Ok(entry) = archive.by_index(index) else { continue };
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

fn extract_apk_entry(apk: &Path, entry: &str, out_dir: Option<&Path>) -> Res<PathBuf> {
    let file = std::fs::File::open(apk).map_err(|err| format!("cannot open {}: {err}", apk.display()))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|err| format!("not a valid APK/ZIP: {err}"))?;
    let mut source = archive.by_name(entry).map_err(|err| format!("cannot read {entry}: {err}"))?;
    let stem = apk.file_stem().map_or_else(|| "apk".to_string(), |s| s.to_string_lossy().into_owned());
    let abi = entry.split('/').nth(1).unwrap_or("lib");
    let leaf = entry.rsplit('/').next().unwrap_or(entry);
    let dir = match out_dir {
        Some(dir) => dir.to_path_buf(),
        None => apk.parent().map_or_else(|| PathBuf::from("."), Path::to_path_buf).join(format!("{stem}_libs")),
    };
    std::fs::create_dir_all(&dir).map_err(|err| format!("cannot create {}: {err}", dir.display()))?;
    let out = dir.join(format!("{abi}_{leaf}"));
    let mut target = std::fs::File::create(&out).map_err(|err| format!("cannot write {}: {err}", out.display()))?;
    std::io::copy(&mut source, &mut target).map_err(|err| format!("extraction failed: {err}"))?;
    Ok(out)
}

// ---------------------------------------------------------------- session

struct Session {
    program: Option<Program>,
    path: Option<PathBuf>,
    functions: Vec<Func>,
    /// Bumped on every open so the line editor knows to refresh its completion list.
    generation: u64,
    name_index: Option<HashMap<String, u64>>,
    strings_cache: Option<Vec<(u64, String)>>,
    image: Option<PatchableImage>,
    callers: Option<HashMap<u64, Vec<u64>>>,
    arch: String,
    discovery: String,
    json: bool,
    deep: bool,
}

impl Session {
    fn new(json: bool, deep: bool) -> Session {
        Session {
            program: None,
            path: None,
            functions: Vec::new(),
            generation: 0,
            name_index: None,
            strings_cache: None,
            image: None,
            callers: None,
            arch: String::new(),
            discovery: String::new(),
            json,
            deep,
        }
    }

    fn prog(&mut self) -> Res<&mut Program> {
        self.program.as_mut().ok_or_else(|| "no file open; use: open <file>".to_string())
    }

    fn close(&mut self) {
        self.program = None;
        self.path = None;
        self.functions.clear();
        self.image = None;
        self.callers = None;
        self.name_index = None;
        self.strings_cache = None;
        self.generation += 1;
    }

    fn file_label(&self) -> Option<String> {
        self.path
            .as_ref()
            .map(|path| path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned()))
    }

    fn open(&mut self, path: &Path, deep: bool) -> Res<()> {
        self.close();
        let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let label = path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned());
        let started = Instant::now();
        let mut program = run_task(
            &format!("Loading {label}"),
            |_| Program::open(path, None).map_err(|err| format!("cannot open {}: {}", path.display(), err.explain())),
            |_| human_size(size),
        )?;
        let loaded = started.elapsed();
        let force_deep = deep || self.deep;
        let discovery_started = Instant::now();
        let used_fast = run_task(
            "Reversing functions",
            |_| {
                let result = if force_deep { program.discover_functions().map(|()| false) } else { program.discover_functions_auto() };
                result.map_err(|err| format!("function discovery failed: {}", err.explain()))
            },
            |fast| (if *fast { "function starts from the binary's metadata" } else { "deep flow analysis" }).to_string(),
        )?;
        let discovered = discovery_started.elapsed();
        let mut functions = run_task(
            "Indexing symbols",
            |_| {
                program
                    .functions()
                    .map_err(|err| format!("cannot list functions: {}", err.explain()))
                    .map(|list| list.into_iter().map(|entry| Func { name: entry.name, address: entry.address }).collect::<Vec<Func>>())
            },
            |list| format!("{} functions", list.len()),
        )?;
        functions.sort_by_key(|function| function.address);
        self.arch = program.language_id().to_string();
        self.discovery = format!(
            "{} discovery {:.2}s, load {:.2}s",
            if used_fast { "fast" } else { "deep" },
            discovered.as_secs_f64(),
            loaded.as_secs_f64()
        );
        if !self.json {
            if COLOR.load(Ordering::Relaxed) {
                let named = functions.iter().filter(|f| !is_auto_name(&f.name)).count();
                let jni = functions.iter().filter(|f| f.name.starts_with("Java_")).count();
                println!();
                panel(
                    &label,
                    &[
                        ("size", human_size(size)),
                        ("arch", self.arch.clone()),
                        ("functions", format!("{} ({named} named)", functions.len())),
                        ("jni", jni.to_string()),
                        ("discovery", format!("{} {:.2}s", if used_fast { "fast" } else { "deep" }, discovered.as_secs_f64())),
                    ],
                );
                println!();
            } else {
                println!("{label}: {} ({} functions, {})", self.arch, functions.len(), self.discovery);
            }
        }
        self.functions = functions;
        self.path = Some(path.to_path_buf());
        self.program = Some(program);
        Ok(())
    }

    /// Function name, full name, `0x` address or hex digits, or a unique part of a name.
    fn resolve(&self, text: &str) -> Res<u64> {
        if self.program.is_none() {
            return Err("no file open; use: open <file>".to_string());
        }
        if let Some(function) = self.functions.iter().find(|function| function.name == text) {
            return Ok(function.address);
        }
        if let Some(address) = parse_address(text) {
            return Ok(address);
        }
        let needle = text.to_ascii_lowercase();
        let matches: Vec<&Func> = self.functions.iter().filter(|function| contains_ci(&function.name, &needle)).collect();
        match matches.len() {
            0 => Err(format!("no function matches '{text}'")),
            1 => Ok(matches[0].address),
            count => {
                let sample: Vec<String> = matches.iter().take(8).map(|f| format!("{} ({:#x})", f.name, f.address)).collect();
                Err(format!("'{text}' matches {count} functions, be more specific: {}", sample.join(", ")))
            }
        }
    }

    fn function_name(&self, address: u64) -> String {
        match self.functions.binary_search_by_key(&address, |function| function.address) {
            Ok(index) => self.functions[index].name.clone(),
            Err(_) => format!("{address:#x}"),
        }
    }

    fn need_one<'a>(words: &'a [String], what: &str) -> Res<&'a str> {
        words.first().map(String::as_str).ok_or_else(|| format!("usage: {what}"))
    }

    fn cmd_info(&mut self) -> Res<()> {
        let path = self.path.clone().ok_or("no file open; use: open <file>")?;
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let named = self.functions.iter().filter(|f| !is_auto_name(&f.name)).count();
        let jni = self.functions.iter().filter(|f| f.name.starts_with("Java_")).count();
        let patchable = PatchableImage::open(&path).is_ok();
        if self.json {
            println!(
                "{}",
                json!({"file": path.display().to_string(), "size": size, "arch": self.arch, "functions": self.functions.len(),
                       "named": named, "jni": jni, "patchable": patchable, "discovery": self.discovery})
            );
        } else if COLOR.load(Ordering::Relaxed) {
            panel(
                &self.file_label().unwrap_or_default(),
                &[
                    ("path", path.display().to_string()),
                    ("size", human_size(size)),
                    ("arch", self.arch.clone()),
                    ("functions", format!("{} ({named} named)", self.functions.len())),
                    ("jni", jni.to_string()),
                    ("patchable", (if patchable { "yes" } else { "no" }).to_string()),
                    ("timing", self.discovery.clone()),
                ],
            );
        } else {
            println!("file       {} ({})", path.display(), human_size(size));
            println!("arch       {}", self.arch);
            println!("functions  {} ({} named, {} JNI)", self.functions.len(), named, jni);
            println!("patchable  {}", if patchable { "yes" } else { "no (not an ELF/PE/Mach-O image)" });
            println!("timing     {}", self.discovery);
        }
        Ok(())
    }

    fn cmd_functions(&self, args: &Args) -> Res<()> {
        if self.program.is_none() {
            return Err("no file open; use: open <file>".to_string());
        }
        let needle = args.words.join(" ").to_ascii_lowercase();
        let named = args.flags.iter().any(|f| f == "--named");
        let jni = args.flags.iter().any(|f| f == "--jni");
        let il2cpp = args.flags.iter().any(|f| f == "--il2cpp");
        let limit = args.limit.unwrap_or(100);
        let mut shown = 0usize;
        let mut total = 0usize;
        let mut rows = Vec::new();
        for function in &self.functions {
            if named && is_auto_name(&function.name) {
                continue;
            }
            if jni && !function.name.starts_with("Java_") {
                continue;
            }
            if il2cpp && !contains_ci(&function.name, "il2cpp") {
                continue;
            }
            let hex_match = parse_address(&needle).is_some_and(|a| function.address == a);
            if !needle.is_empty() && !contains_ci(&function.name, &needle) && !hex_match {
                continue;
            }
            total += 1;
            if limit == 0 || shown < limit {
                shown += 1;
                rows.push(function);
            }
        }
        if self.json {
            let list: Vec<_> = rows.iter().map(|f| json!({"name": f.name, "address": format!("{:#x}", f.address)})).collect();
            println!("{}", json!({"total": total, "functions": list}));
        } else {
            for function in rows {
                let name = if function.name.starts_with("Java_") {
                    paint(GREEN, &function.name)
                } else if contains_ci(&function.name, "il2cpp") {
                    paint(PINK, &function.name)
                } else if is_auto_name(&function.name) {
                    paint(DIM, &function.name)
                } else {
                    paint(WHITE, &function.name)
                };
                println!("{}  {}", paint(TEAL, &format!("{:#012x}", function.address)), name);
            }
            if total > shown {
                println!(
                    "{}",
                    paint(DIM, &format!("... {total} matches, showing {shown} (use --limit N, or --limit 0 for all)"))
                );
            }
        }
        Ok(())
    }

    fn cmd_where(&self, text: &str) -> Res<()> {
        let address = parse_address(text).ok_or("usage: where <hex address>")?;
        let index = self.functions.partition_point(|function| function.address <= address);
        if index == 0 {
            return Err("address is before the first function".to_string());
        }
        let function = &self.functions[index - 1];
        println!("{:#x} is {:#x} bytes into {} ({:#x})", address, address - function.address, function.name, function.address);
        Ok(())
    }

    fn cmd_decompile(&mut self, text: &str) -> Res<()> {
        let address = self.resolve(text)?;
        let name = self.function_name(address);
        let source = run_task(
            &format!("Translating {} to pseudocode", clip(&name, 28)),
            |_| self.prog()?.decompile(address).map_err(|err| format!("decompilation failed: {}", err.explain())),
            |text| format!("{} lines", text.lines().count()),
        )?;
        for line in source.lines() {
            println!("{}", highlight_c(line));
        }
        Ok(())
    }

    fn cmd_disasm(&mut self, args: &Args) -> Res<()> {
        let text = Self::need_one(&args.words, "disasm <fn|addr> [bytes]")?;
        let address = self.resolve(text)?;
        let explicit: Option<u64> = args.words.get(1).and_then(|n| n.parse().ok());
        let name = self.function_name(address);
        let (size, report) = run_task(
            &format!("Disassembling {}", clip(&name, 28)),
            |_| {
                let program = self.prog()?;
                let size = match explicit {
                    Some(size) => size,
                    None => match program.function_size(address) {
                        Ok(size) if size > 0 => size,
                        _ => 64,
                    },
                };
                let report = program
                    .disassemble_range_recovering(address, size)
                    .map_err(|err| format!("cannot disassemble {address:#x}: {}", err.explain()))?;
                Ok((size, report))
            },
            |(_, report)| format!("{} instructions", report.instructions.len()),
        )?;
        println!("{}", paint(DIM, &format!("; {name} at {address:#x}, {size} bytes")));
        let mut rows: Vec<(u64, String)> = report
            .instructions
            .iter()
            .map(|i| {
                let bytes: Vec<String> = i.bytes.iter().map(|b| format!("{b:02x}")).collect();
                let bytes = bytes.join(" ");
                (
                    i.address,
                    format!(
                        "{}  {}  {} {}",
                        paint(TEAL, &format!("{:#010x}", i.address)),
                        paint(DIM, &format!("{bytes:<24}")),
                        paint_bold(mnemonic_color(&i.mnemonic), &i.mnemonic.to_string()),
                        i.operands
                    ),
                )
            })
            .collect();
        for gap in &report.gaps {
            rows.push((gap.address, format!("{:#010x}  {}", gap.address, paint(DIM, &format!("<undecoded {} byte(s)>", gap.length)))));
        }
        rows.sort_by_key(|row| row.0);
        for (_, line) in rows {
            println!("{line}");
        }
        Ok(())
    }

    fn cmd_cfg(&mut self, text: &str) -> Res<()> {
        let address = self.resolve(text)?;
        let name = self.function_name(address);
        let graph = run_task(
            &format!("Building control-flow graph of {}", clip(&name, 22)),
            |_| {
                BinaryIntelligence::new(self.prog()?)
                    .function_cfg(address)
                    .map_err(|err| format!("cannot build graph: {}", err.explain()))
            },
            |graph| format!("{} blocks", graph.blocks.len()),
        )?;
        println!("{}", paint(DIM, &format!("; {} blocks, {} edges", graph.blocks.len(), graph.edges.len())));
        for block in &graph.blocks {
            println!(
                "{} {}",
                paint_bold(VIOLET, &format!("block {:#x}..{:#x}", block.start, block.end)),
                paint(DIM, &format!("({} instructions)", block.instruction_count))
            );
            for edge in graph.edges.iter().filter(|edge| edge.from == block.start) {
                match edge.to {
                    Some(to) => println!("    {} -> {}", paint(AMBER, &format!("{:?}", edge.kind)), paint(TEAL, &format!("{to:#x}"))),
                    None => println!("    {} -> {}", paint(AMBER, &format!("{:?}", edge.kind)), paint(DIM, "(unknown)")),
                }
            }
        }
        Ok(())
    }

    fn cmd_callees(&mut self, text: &str) -> Res<()> {
        let address = self.resolve(text)?;
        let name = self.function_name(address);
        let calls = run_task(
            &format!("Finding calls made by {}", clip(&name, 24)),
            |_| self.prog()?.function_calls(address).map_err(|err| format!("cannot analyse {address:#x}: {}", err.explain())),
            |calls| format!("{} call sites", calls.len()),
        )?;
        let new = self.prog()?.discover_callees(address).unwrap_or_default();
        if !new.is_empty() {
            self.add_functions(&new);
            if !self.json {
                eprintln!("{}", paint(AMBER, &format!("; discovered {} function(s) the metadata did not list", new.len())));
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut rows = Vec::new();
        for (callee, site) in calls {
            if seen.insert((callee, site)) {
                rows.push((site, callee, self.function_name(callee)));
            }
        }
        if self.json {
            let list: Vec<_> = rows
                .iter()
                .map(|(site, callee, name)| json!({"site": format!("{site:#x}"), "callee": format!("{callee:#x}"), "name": name}))
                .collect();
            println!("{}", json!(list));
        } else {
            for (site, callee, name) in &rows {
                println!(
                    "{}  {} {}  {}",
                    paint(TEAL, &format!("{site:#012x}")),
                    paint(DIM, "calls"),
                    paint(TEAL, &format!("{callee:#012x}")),
                    paint(BLUE, name)
                );
            }
            println!("{}", paint(DIM, &format!("; {} call sites", rows.len())));
        }
        Ok(())
    }

    /// Adds functions found after the initial discovery to the list.
    fn add_functions(&mut self, addresses: &[u64]) {
        if addresses.is_empty() {
            return;
        }
        let mut added = Vec::new();
        if let Some(program) = self.program.as_ref() {
            for &address in addresses {
                if let Ok(Some(entry)) = program.find_function_at(address) {
                    added.push(Func { name: entry.name, address: entry.address });
                }
            }
        }
        self.functions.extend(added);
        self.functions.sort_by_key(|function| function.address);
        self.functions.dedup_by_key(|function| function.address);
        self.name_index = None;
        self.generation += 1;
    }

    /// Lifts every function once to record who calls whom, and names every function that gets
    /// called but that discovery did not know about (the queue grows as new ones are found).
    /// Results are cached inside the engine, so later `callees` and `callers` are instant.
    fn scan_calls(&mut self, budget: Option<Duration>) -> Res<(usize, usize, bool)> {
        let mut queue: Vec<u64> = self.functions.iter().map(|f| f.address).collect();
        let started = Instant::now();
        let fancy = FANCY.load(Ordering::Relaxed);
        let task = Task::start("Following calls to find more functions");
        let mut index: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut created: Vec<u64> = Vec::new();
        let mut position = 0usize;
        let mut complete = true;
        while position < queue.len() {
            if budget.is_some_and(|budget| started.elapsed() >= budget) {
                complete = false;
                break;
            }
            if position % 250 == 0 {
                task.update(&format!("{position}/{} (+{} new)", queue.len(), created.len()));
                if !fancy && position % 1000 == 0 && queue.len() > 2000 {
                    eprintln!("; scanning calls {position}/{} ({:.0}s)", queue.len(), started.elapsed().as_secs_f64());
                }
            }
            let caller = queue[position];
            position += 1;
            let program = self.prog()?;
            if let Ok(calls) = program.function_calls(caller) {
                for (callee, _) in calls {
                    let list = index.entry(callee).or_default();
                    if list.last() != Some(&caller) {
                        list.push(caller);
                    }
                }
            }
            if let Ok(new) = program.discover_callees(caller) {
                for address in new {
                    queue.push(address);
                    created.push(address);
                }
            }
        }
        task.finish(true, &format!("{position} scanned, {} new", created.len()));
        self.add_functions(&created);
        if complete {
            self.callers = Some(index);
        }
        Ok((position, created.len(), complete))
    }

    fn ensure_callers(&mut self) -> Res<()> {
        if self.callers.is_none() {
            self.scan_calls(None)?;
        }
        Ok(())
    }

    fn cmd_discover(&mut self, args: &Args) -> Res<()> {
        if self.program.is_none() {
            return Err("no file open; use: open <file>".to_string());
        }
        let (scanned, new, complete) = self.scan_calls(args.budget.map(Duration::from_secs))?;
        println!(
            "{} functions scanned, {} {} found{}",
            scanned,
            paint(GREEN, &new.to_string()),
            if new == 1 { "new function" } else { "new functions" },
            if complete { "" } else { " (time budget reached; run again to continue)" }
        );
        Ok(())
    }

    fn cmd_callers(&mut self, text: &str) -> Res<()> {
        let address = self.resolve(text)?;
        self.ensure_callers()?;
        let list = self.callers.as_ref().and_then(|index| index.get(&address)).cloned().unwrap_or_default();
        if self.json {
            let rows: Vec<_> = list.iter().map(|a| json!({"address": format!("{a:#x}"), "name": self.function_name(*a)})).collect();
            println!("{}", json!(rows));
        } else {
            for caller in &list {
                println!("{}  {}", paint(TEAL, &format!("{caller:#012x}")), paint(BLUE, &self.function_name(*caller)));
            }
            println!("{}", paint(DIM, &format!("; {} callers", list.len())));
        }
        Ok(())
    }

    fn cmd_strings(&mut self, args: &Args) -> Res<()> {
        let needle = args.words.join(" ").to_ascii_lowercase();
        let limit = args.limit.unwrap_or(100);
        let strings = run_task(
            "Extracting strings",
            |_| self.prog()?.strings().map_err(|err| format!("cannot read strings: {}", err.explain())),
            |list| format!("{} strings", list.len()),
        )?;
        let mut total = 0usize;
        let mut rows = Vec::new();
        for entry in &strings {
            if !needle.is_empty() && !contains_ci(&entry.value, &needle) {
                continue;
            }
            total += 1;
            if limit == 0 || rows.len() < limit {
                rows.push((entry.address, entry.value.replace('\n', "\\n")));
            }
        }
        if self.json {
            let list: Vec<_> = rows.iter().map(|(a, v)| json!({"address": format!("{a:#x}"), "value": v})).collect();
            println!("{}", json!({"total": total, "strings": list}));
        } else {
            for (address, value) in &rows {
                println!("{}  {}", paint(TEAL, &format!("{address:#012x}")), paint(GREEN, value));
            }
            if total > rows.len() {
                println!(
                    "{}",
                    paint(DIM, &format!("... {total} matches, showing {} (use --limit N, or --limit 0 for all)", rows.len()))
                );
            }
        }
        Ok(())
    }

    fn cmd_analyze(&mut self, args: &Args) -> Res<()> {
        let dir = PathBuf::from(Self::need_one(&args.words, "analyze <dir> [--limit N] [--budget SECONDS]")?);
        std::fs::create_dir_all(&dir).map_err(|err| format!("cannot create {}: {err}", dir.display()))?;
        let stem = self
            .path
            .as_ref()
            .and_then(|p| p.file_name())
            .map_or_else(|| "binary".to_string(), |n| n.to_string_lossy().into_owned());
        let out_path = dir.join(format!("{stem}.c"));
        let mut out = std::io::BufWriter::new(
            std::fs::File::create(&out_path).map_err(|err| format!("cannot create {}: {err}", out_path.display()))?,
        );
        let addresses: Vec<(u64, String)> = self.functions.iter().map(|f| (f.address, f.name.clone())).collect();
        let limit = args.limit.unwrap_or(0);
        let budget = args.budget.map(Duration::from_secs);
        let started = Instant::now();
        let fancy = FANCY.load(Ordering::Relaxed);
        let task = Task::start("Reversing functions to pseudocode");
        let (mut ok, mut failed) = (0usize, 0usize);
        for (index, (address, name)) in addresses.iter().enumerate() {
            if limit != 0 && index >= limit {
                break;
            }
            if budget.is_some_and(|budget| started.elapsed() >= budget) {
                eprintln!("; time budget reached after {index} functions");
                break;
            }
            if index % 25 == 0 {
                task.update(&format!("{index}/{} {}", addresses.len(), clip(name, 24)));
                if !fancy && index % 200 == 0 {
                    eprintln!("; decompiling {index}/{} ({:.0}s)", addresses.len(), started.elapsed().as_secs_f64());
                }
            }
            let _ = writeln!(out, "// ===== {name} @ {address:#x} =====");
            match self.prog()?.decompile(*address) {
                Ok(text) => {
                    ok += 1;
                    let _ = writeln!(out, "{text}");
                }
                Err(err) => {
                    failed += 1;
                    let _ = writeln!(out, "// decompilation failed: {}\n", err.explain());
                }
            }
        }
        out.flush().map_err(|err| format!("cannot write {}: {err}", out_path.display()))?;
        task.finish(true, &format!("{ok} ok, {failed} failed"));
        println!(
            "{} decompiled, {} failed in {:.1}s -> {}",
            paint(GREEN, &ok.to_string()),
            failed,
            started.elapsed().as_secs_f64(),
            out_path.display()
        );
        Ok(())
    }

    fn image(&mut self) -> Res<&mut PatchableImage> {
        if self.image.is_none() {
            let path = self.path.clone().ok_or("no file open; use: open <file>")?;
            self.image = Some(PatchableImage::open(&path).map_err(|err| format!("this file cannot be patched: {}", err.explain()))?);
        }
        self.image.as_mut().ok_or_else(|| "this file cannot be patched".to_string())
    }

    fn patch_done(&mut self, result: ghidra_decompiler::error::Result<()>, what: &str) -> Res<()> {
        result.map_err(|err| format!("patch failed: {}", err.explain()))?;
        println!("{} {what} {}", paint(GREEN, "✓"), paint(DIM, "(in memory; run `save` to write the file)"));
        Ok(())
    }

    fn cmd_patch(&mut self, command: &str, args: &Args) -> Res<()> {
        let first = args.words.first().map(String::as_str);
        match command {
            "ret1" | "ret0" | "ret" => {
                let target = first.ok_or("usage: ret1|ret0 <fn|addr>   or   ret <fn|addr> <hex value>")?;
                let address = self.resolve(target)?;
                let value: u32 = match command {
                    "ret1" => 1,
                    "ret0" => 0,
                    _ => {
                        let text = args.words.get(1).ok_or("usage: ret <fn|addr> <hex value>")?;
                        u32::from_str_radix(text.trim_start_matches("0x"), 16).map_err(|_| "value must be hex")?
                    }
                };
                let result = self.image()?.return_const(address, value);
                self.patch_done(result, &format!("{} now returns {value:#x}", self.function_name(address)))
            }
            "nop" => {
                let address = self.resolve(first.ok_or("usage: nop <addr> [bytes]")?)?;
                let length: usize = args.words.get(1).and_then(|n| n.parse().ok()).unwrap_or(4);
                let result = self.image()?.nop(address, length);
                self.patch_done(result, &format!("{length} byte(s) at {address:#x} replaced with NOPs"))
            }
            "invert" => {
                let address = self.resolve(first.ok_or("usage: invert <addr>")?)?;
                let result = self.image()?.invert_branch(address);
                self.patch_done(result, &format!("branch at {address:#x} inverted"))
            }
            "bytes" => {
                let address = self.resolve(first.ok_or("usage: bytes <addr> <hex bytes>")?)?;
                let digits: String = args.words[1..].join("").chars().filter(|c| *c != ',').collect();
                let digits = digits.trim_start_matches("0x").to_string();
                if digits.is_empty() || digits.len() % 2 != 0 {
                    return Err("bytes must be an even number of hex digits".to_string());
                }
                let data: Vec<u8> = (0..digits.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&digits[i..i + 2], 16))
                    .collect::<Result<_, _>>()
                    .map_err(|_| "bytes must be hex")?;
                let count = data.len();
                let result = self.image()?.write(address, &data, "manual bytes");
                self.patch_done(result, &format!("{count} byte(s) written at {address:#x}"))
            }
            "undo" => {
                self.image()?.undo();
                println!("{} last patch undone", paint(GREEN, "✓"));
                Ok(())
            }
            "revert" => {
                self.image()?.revert_all();
                println!("{} all patches reverted", paint(GREEN, "✓"));
                Ok(())
            }
            "patches" => {
                let report = self.image()?.report();
                println!("{report}");
                Ok(())
            }
            "save" => {
                let target = match first {
                    Some(path) => PathBuf::from(path),
                    None => PathBuf::from(format!("{}.patched", self.path.as_ref().ok_or("no file open")?.display())),
                };
                let image = self.image()?;
                image.fix_pe_checksum();
                run_task(
                    "Writing patched file",
                    |_| image.save(&target).map_err(|err| format!("cannot save {}: {}", target.display(), err.explain())),
                    |_| target.display().to_string(),
                )?;
                println!("{} saved {}", paint(GREEN, "✓"), target.display());
                Ok(())
            }
            _ => Err(format!("unknown patch command {command}")),
        }
    }

    /// Runs one command line. `Ok(false)` means quit.
    fn run(&mut self, line: &str) -> Res<bool> {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return Ok(true);
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let (command, rest) = (tokens[0], &tokens[1..]);
        let args = parse_args(rest);
        match command {
            "quit" | "exit" | "q" => return Ok(false),
            "help" | "?" | "h" => print_help(),
            "clear" | "cls" => {
                clear_screen();
            }
            "open" | "load" => {
                if args.words.is_empty() {
                    return Err("usage: open <file> [--deep]".to_string());
                }
                let path = resolve_path(&args.words.join(" "))?;
                let deep = args.flags.iter().any(|f| f == "--deep");
                if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("apk")) {
                    if let Ok(libs) = list_apk_libs(&path) {
                        if !libs.is_empty() && !self.json {
                            println!(
                                "{}",
                                paint(AMBER, &format!("{} has {} native libraries; to analyse game code use apk-extract:", path.display(), libs.len()))
                            );
                            for (name, size) in libs.iter().take(6) {
                                println!("    {}  {}", paint(GREEN, name), paint(DIM, &format!("({})", human_size(*size))));
                            }
                        }
                    }
                }
                self.open(&path, deep)?;
            }
            "close" => self.close(),
            "apk-libs" => {
                let path = resolve_path(Self::need_one(&args.words, "apk-libs <apk>")?)?;
                let libs = list_apk_libs(&path)?;
                if self.json {
                    let list: Vec<_> = libs.iter().map(|(n, s)| json!({"name": n, "size": s})).collect();
                    println!("{}", json!(list));
                } else {
                    for (name, size) in &libs {
                        println!("{}  {}", paint(GREEN, name), paint(DIM, &format!("({})", human_size(*size))));
                    }
                    println!("{}", paint(DIM, &format!("; {} native libraries", libs.len())));
                }
            }
            "apk-extract" => {
                let apk = resolve_path(Self::need_one(&args.words, "apk-extract <apk> <lib> [dir]")?)?;
                let wanted = args.words.get(1).ok_or("usage: apk-extract <apk> <lib> [dir]")?.to_ascii_lowercase();
                let libs = list_apk_libs(&apk)?;
                let matches: Vec<&(String, u64)> = libs.iter().filter(|(name, _)| name.to_ascii_lowercase().contains(&wanted)).collect();
                let entry = match matches.len() {
                    0 => return Err(format!("no library in the APK matches '{wanted}'")),
                    _ => matches[0].0.clone(),
                };
                if matches.len() > 1 {
                    println!("{} libraries match; using {entry} (arm64 first)", matches.len());
                }
                let dir = args.words.get(2).map(PathBuf::from);
                let out = run_task(
                    &format!("Extracting {}", clip(&entry, 30)),
                    |_| extract_apk_entry(&apk, &entry, dir.as_deref()),
                    |out| out.display().to_string(),
                )?;
                self.open(&out, false)?;
            }
            "discover" => self.cmd_discover(&args)?,
            "info" => self.cmd_info()?,
            "functions" | "fn" | "find" | "f" => self.cmd_functions(&args)?,
            "where" => self.cmd_where(Self::need_one(&args.words, "where <address>")?)?,
            "decompile" | "dec" | "d" => self.cmd_decompile(Self::need_one(&args.words, "decompile <fn|addr>")?)?,
            "disasm" | "dis" => self.cmd_disasm(&args)?,
            "cfg" => self.cmd_cfg(Self::need_one(&args.words, "cfg <fn|addr>")?)?,
            "callees" => self.cmd_callees(Self::need_one(&args.words, "callees <fn|addr>")?)?,
            "callers" | "xrefs" => self.cmd_callers(Self::need_one(&args.words, "callers <fn|addr>")?)?,
            "strings" | "str" => self.cmd_strings(&args)?,
            "analyze" => self.cmd_analyze(&args)?,
            "ret1" | "ret0" | "ret" | "nop" | "invert" | "bytes" | "undo" | "revert" | "patches" | "save" => {
                self.cmd_patch(command, &args)?
            }
            other => {
                // Typing just a path opens it.
                if let Ok(path) = resolve_path(line) {
                    if path.is_file() {
                        return self.run(&format!("open {}", path.display()));
                    }
                }
                return Err(format!("unknown command '{other}' (type help)"));
            }
        }
        Ok(true)
    }
}

// ---------------------------------------------------------------- line editor

const COMMANDS: [&str; 31] = [
    "open", "close", "info", "functions", "find", "where", "decompile", "disasm", "cfg", "callees", "callers",
    "strings", "analyze", "apk-libs", "apk-extract", "ret1", "ret0", "ret", "nop", "invert", "bytes", "patches",
    "undo", "revert", "save", "clear", "help", "quit", "dec", "dis", "discover",
];
const TAKES_FUNCTION: [&str; 13] =
    ["decompile", "dec", "d", "disasm", "dis", "cfg", "callees", "callers", "xrefs", "ret1", "ret0", "ret", "find"];

/// Tab completion for commands and, after a function command, function names.
struct Shell {
    names: Arc<Mutex<Vec<String>>>,
}

impl Completer for Shell {
    type Candidate = Pair;

    fn complete(&self, line: &str, pos: usize, _context: &Context<'_>) -> rustyline::Result<(usize, Vec<Pair>)> {
        let prefix = &line[..pos];
        match prefix.rfind(' ') {
            None => {
                let matches = COMMANDS
                    .iter()
                    .filter(|command| command.starts_with(prefix))
                    .map(|command| Pair { display: command.to_string(), replacement: format!("{command} ") })
                    .collect();
                Ok((0, matches))
            }
            Some(space) => {
                let command = prefix.split_whitespace().next().unwrap_or("");
                if !TAKES_FUNCTION.contains(&command) {
                    return Ok((pos, Vec::new()));
                }
                let word = &prefix[space + 1..];
                let names = self.names.lock().map(|names| names.clone()).unwrap_or_default();
                let matches = names
                    .iter()
                    .filter(|name| name.starts_with(word))
                    .take(60)
                    .map(|name| Pair { display: name.clone(), replacement: name.clone() })
                    .collect();
                Ok((space + 1, matches))
            }
        }
    }
}

impl Hinter for Shell {
    type Hint = String;
}
impl Highlighter for Shell {}
impl Validator for Shell {}
impl Helper for Shell {}

fn history_path() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".reversepp_history"))
}

fn make_prompt(session: &Session) -> String {
    let name = session.file_label().unwrap_or_else(|| "reversepp".to_string());
    format!("{} {} ", paint_bold(VIOLET, &clip(&name, 26)), paint_bold(TEAL, "❯"))
}

// ---------------------------------------------------------------- main

fn real_main() -> ExitCode {
    let mut file: Option<String> = None;
    let mut commands: Vec<String> = Vec::new();
    let mut json = false;
    let mut deep = false;
    let mut timing = false;
    let mut quiet = false;
    let mut serve = false;
    let mut port: u16 = 8765;
    let mut host = "127.0.0.1".to_string();
    let mut open_browser = true;
    let mut wake_lock = true;
    let mut no_color = std::env::var_os("NO_COLOR").is_some();
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                COLOR.store(std::io::stdout().is_terminal() && !no_color, Ordering::Relaxed);
                print_help();
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("reversepp {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "-c" | "--command" => match iter.next() {
                Some(text) => commands.extend(text.split(';').map(str::to_string)),
                None => {
                    eprintln!("error: -c needs a command string");
                    return ExitCode::from(2);
                }
            },
            "-s" | "--script" => match iter.next() {
                Some(path) => match std::fs::read_to_string(&path) {
                    Ok(text) => commands.extend(text.lines().map(str::to_string)),
                    Err(err) => {
                        eprintln!("error: cannot read script {path}: {err}");
                        return ExitCode::from(2);
                    }
                },
                None => {
                    eprintln!("error: -s needs a script file");
                    return ExitCode::from(2);
                }
            },
            "--json" => json = true,
            "--deep" => deep = true,
            "--time" => timing = true,
            "--no-color" => no_color = true,
            "--no-open" => open_browser = false,
            "--no-wake-lock" => wake_lock = false,
            "--port" => match iter.next().and_then(|value| value.parse().ok()) {
                Some(value) => port = value,
                None => {
                    eprintln!("error: --port needs a number");
                    return ExitCode::from(2);
                }
            },
            "--host" => match iter.next() {
                Some(value) => host = value,
                None => {
                    eprintln!("error: --host needs an address");
                    return ExitCode::from(2);
                }
            },
            "-q" | "--quiet" => quiet = true,
            other if other.starts_with('-') => {
                eprintln!("error: unknown option {other} (try --help)");
                return ExitCode::from(2);
            }
            other => {
                if other == "serve" && !serve && file.is_none() {
                    serve = true;
                } else if file.is_none() {
                    file = Some(other.to_string());
                } else {
                    eprintln!("error: only one file can be opened at a time");
                    return ExitCode::from(2);
                }
            }
        }
    }

    if serve {
        return web::serve(web::ServeOptions { host, port, file, deep, open_browser, wake_lock });
    }

    let term_ok = std::env::var("TERM").map_or(true, |term| term != "dumb");
    COLOR.store(std::io::stdout().is_terminal() && !no_color && !json && term_ok, Ordering::Relaxed);
    FANCY.store(std::io::stderr().is_terminal() && !no_color && !json && term_ok, Ordering::Relaxed);

    let interactive = commands.is_empty() && std::io::stdin().is_terminal();
    if interactive && !quiet && COLOR.load(Ordering::Relaxed) {
        clear_screen();
        banner();
    }

    let mut session = Session::new(json, deep);
    let mut failed = false;
    let mut execute = |session: &mut Session, line: &str| -> bool {
        let started = Instant::now();
        let outcome = session.run(line);
        if timing && !line.trim().is_empty() {
            eprintln!("; {:.3}s  {}", started.elapsed().as_secs_f64(), line.trim());
        }
        match outcome {
            Ok(keep_going) => keep_going,
            Err(message) => {
                eprintln!("{} {message}", epaint(RED, "✗ error:"));
                failed = true;
                true
            }
        }
    };

    if let Some(path) = file {
        execute(&mut session, &format!("open {path}"));
    }
    if !commands.is_empty() {
        for line in &commands {
            if !execute(&mut session, line) {
                break;
            }
        }
        return if failed { ExitCode::from(1) } else { ExitCode::SUCCESS };
    }

    if !interactive {
        // Piped input: one command per line, no prompt, no decoration.
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            let Ok(line) = line else { break };
            if !execute(&mut session, &line) {
                break;
            }
        }
        return if failed { ExitCode::from(1) } else { ExitCode::SUCCESS };
    }

    let names = Arc::new(Mutex::new(Vec::<String>::new()));
    let config = Config::builder().auto_add_history(true).completion_type(CompletionType::List).build();
    let mut editor: Editor<Shell, DefaultHistory> = match Editor::with_config(config) {
        Ok(editor) => editor,
        Err(err) => {
            eprintln!("error: cannot start the line editor: {err}");
            return ExitCode::from(1);
        }
    };
    editor.set_helper(Some(Shell { names: names.clone() }));
    let history = history_path();
    if let Some(path) = &history {
        let _ = editor.load_history(path);
    }
    let mut known_generation = u64::MAX;
    loop {
        if known_generation != session.generation {
            known_generation = session.generation;
            if let Ok(mut list) = names.lock() {
                *list = session.functions.iter().filter(|f| !is_auto_name(&f.name)).map(|f| f.name.clone()).collect();
            }
        }
        match editor.readline(&make_prompt(&session)) {
            Ok(line) => {
                if !execute(&mut session, &line) {
                    break;
                }
            }
            Err(ReadlineError::Interrupted) => {
                println!("{}", paint(DIM, "(Ctrl+C: type quit to leave)"));
            }
            Err(ReadlineError::Eof) => break,
            Err(_) => break,
        }
    }
    if let Some(path) = &history {
        let _ = editor.save_history(path);
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    // Writing to a closed pipe (`reversepp ... | head`) should end quietly.
    std::panic::set_hook(Box::new(|info| {
        let text = info.to_string();
        if text.contains("Broken pipe") || text.contains("failed printing") {
            std::process::exit(0);
        }
        eprintln!("{text}");
    }));
    // The decompiler recurses deeply on large functions; fall back to smaller stacks if the
    // system refuses a big one.
    for stack in STACK_SIZES {
        match std::thread::Builder::new().name("reversepp".to_string()).stack_size(stack).spawn(real_main) {
            Ok(handle) => return handle.join().unwrap_or(ExitCode::from(101)),
            Err(_) => continue,
        }
    }
    real_main()
}
