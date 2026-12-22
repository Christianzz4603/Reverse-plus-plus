//! `reversepp serve`: a local web UI for the engine. The server is a few hundred lines of plain
//! HTTP on `std::net`, no extra dependencies. One engine thread owns the session; connection
//! threads send it closures and wait for a JSON reply, except `/api/status`, which is answered
//! straight away so the page can show live progress while the engine is busy.
//!
//! Safety: it listens on loopback by default, every API call needs a random per-run token (sent
//! in a header, which also stops other web pages from calling it), and requests whose Host header
//! is not the loopback address are refused (DNS rebinding).

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::{Command, ExitCode};
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc::{self, Sender};
use std::time::Duration;

use serde_json::{Value, json};

use super::*;

const INDEX: &str = include_str!("index.html");

pub struct ServeOptions {
    pub host: String,
    pub port: u16,
    pub file: Option<String>,
    pub deep: bool,
    pub open_browser: bool,
    /// Termux only: keep Android from pausing the server while another app is in front.
    pub wake_lock: bool,
}

/// Requests waiting for, or being handled by, the engine thread.
static PENDING: AtomicUsize = AtomicUsize::new(0);
/// What the engine thread is working on and since when.
static CURRENT_JOB: Mutex<Option<(String, Instant)>> = Mutex::new(None);
static STARTED: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

thread_local! {
    static LABEL: RefCell<String> = const { RefCell::new(String::new()) };
}

type Job = Box<dyn FnOnce(&mut Session) -> Value + Send>;
type Jobs = Sender<(Job, Sender<Value>, String)>;

struct Request {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn random_token() -> String {
    let mut bytes = [0u8; 16];
    let ok = std::fs::File::open("/dev/urandom").and_then(|mut file| file.read_exact(&mut bytes)).is_ok();
    if !ok {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let mixed = nanos ^ ((std::process::id() as u128) << 64) ^ 0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c834;
        bytes = mixed.to_le_bytes();
    }
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => out.push(b' '),
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok());
                match hex {
                    Some(value) => {
                        out.push(value);
                        index += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            other => out.push(other),
        }
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok()?;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        let count = stream.read(&mut chunk).ok()?;
        if count == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..count]);
        if let Some(position) = find_bytes(&buffer, b"\r\n\r\n") {
            break position;
        }
        if buffer.len() > 65536 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split(' ');
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((key, value)) = line.split_once(':') {
            headers.insert(key.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let length: usize = headers.get("content-length").and_then(|value| value.parse().ok()).unwrap_or(0);
    if length > 4_000_000 {
        return None;
    }
    let mut body = buffer[header_end + 4..].to_vec();
    while body.len() < length {
        let count = stream.read(&mut chunk).ok()?;
        if count == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..count]);
    }
    body.truncate(length);
    let (path, query_text) = target.split_once('?').unwrap_or((target.as_str(), ""));
    let mut query = HashMap::new();
    for pair in query_text.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        query.insert(percent_decode(key), percent_decode(value));
    }
    Some(Request { method, path: path.to_string(), query, headers, body })
}

fn respond(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\n\
         Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; \
         img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn respond_json(stream: &mut TcpStream, value: &Value) {
    let status = if value.get("error").is_some() { "400 Bad Request" } else { "200 OK" };
    respond(stream, status, "application/json; charset=utf-8", value.to_string().as_bytes());
}

fn call(jobs: &Jobs, job: impl FnOnce(&mut Session) -> Value + Send + 'static) -> Value {
    let label = LABEL.with(|label| label.borrow().clone());
    PENDING.fetch_add(1, Ordering::Relaxed);
    let (reply_tx, reply_rx) = mpsc::channel();
    let value = if jobs.send((Box::new(job), reply_tx, label)).is_err() {
        json!({"error": "the engine stopped"})
    } else {
        reply_rx.recv().unwrap_or_else(|_| json!({"error": "the engine stopped"}))
    };
    PENDING.fetch_sub(1, Ordering::Relaxed);
    value
}

fn host_allowed(host_header: &str, bound_host: &str, loopback_only: bool) -> bool {
    if !loopback_only {
        return true;
    }
    let host = host_header.rsplit_once(':').map_or(host_header, |(name, port)| {
        if port.chars().all(|c| c.is_ascii_digit()) { name } else { host_header }
    });
    matches!(host, "127.0.0.1" | "localhost" | "[::1]") || host == bound_host
}

fn handle(mut stream: TcpStream, jobs: Jobs, token: String, bound_host: String, loopback_only: bool) {
    let Some(request) = read_request(&mut stream) else {
        return;
    };
    let host = request.headers.get("host").cloned().unwrap_or_default();
    if !host_allowed(&host, &bound_host, loopback_only) {
        respond(&mut stream, "403 Forbidden", "text/plain", b"bad host");
        return;
    }
    LABEL.with(|label| *label.borrow_mut() = request.path.trim_start_matches("/api/").to_string());
    if request.path == "/api/ping" {
        // Public and answered without the engine: lets the page tell "server unreachable" apart from "engine busy".
        let uptime = STARTED.get().map_or(0, |started| started.elapsed().as_secs());
        respond_json(&mut stream, &json!({"ok": true, "version": env!("CARGO_PKG_VERSION"), "uptime_s": uptime}));
        return;
    }
    if request.method == "GET" && (request.path == "/" || request.path == "/index.html") {
        respond(&mut stream, "200 OK", "text/html; charset=utf-8", INDEX.as_bytes());
        return;
    }
    if request.path == "/favicon.ico" {
        respond(&mut stream, "204 No Content", "text/plain", b"");
        return;
    }
    if !request.path.starts_with("/api/") {
        respond(&mut stream, "404 Not Found", "text/plain", b"not found");
        return;
    }
    let given = request.headers.get("x-rpp-token").cloned().or_else(|| request.query.get("t").cloned()).unwrap_or_default();
    if given.len() != token.len() || given.bytes().zip(token.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) != 0 {
        respond_json(&mut stream, &json!({"error": "missing or wrong token; open the URL printed by reversepp serve"}));
        return;
    }
    let get = |key: &str| request.query.get(key).cloned().unwrap_or_default();
    let number = |key: &str, default: usize| request.query.get(key).and_then(|value| value.parse().ok()).unwrap_or(default);
    let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
    let text = |key: &str| body.get(key).and_then(Value::as_str).unwrap_or("").to_string();
    let flag = |key: &str| body.get(key).and_then(Value::as_bool).unwrap_or(false);

    let value = match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/api/status") => {
            let (job, busy_ms) = CURRENT_JOB
                .lock()
                .ok()
                .and_then(|current| current.as_ref().map(|(label, since)| (label.clone(), since.elapsed().as_millis() as u64)))
                .unwrap_or_default();
            json!({"task": current_status(), "job": job, "busy_ms": busy_ms, "pending": PENDING.load(Ordering::Relaxed)})
        }
        ("GET", "/api/state") => call(&jobs, |s| s.w_state()),
        ("GET", "/api/files") => {
            let path = get("path");
            call(&jobs, move |s| s.w_files(&path))
        }
        ("POST", "/api/open") => {
            let (path, dex) = (text("path"), flag("dex"));
            call(&jobs, move |s| s.w_open(&path, dex))
        }
        ("POST", "/api/apk_extract") => {
            let (apk, entry) = (text("apk"), text("entry"));
            call(&jobs, move |s| s.w_apk_extract(&apk, &entry))
        }
        ("GET", "/api/functions") => {
            let (q, kind, offset, limit) = (get("q"), get("kind"), number("offset", 0), number("limit", 200).min(1000));
            call(&jobs, move |s| s.w_functions(&q, &kind, offset, limit))
        }
        ("GET", "/api/where") => {
            let address = get("addr");
            call(&jobs, move |s| s.w_where(&address))
        }
        ("GET", "/api/decompile") => {
            let target = get("fn");
            call(&jobs, move |s| s.w_decompile(&target))
        }
        ("GET", "/api/disasm") => {
            let target = get("fn");
            call(&jobs, move |s| s.w_disasm(&target))
        }
        ("GET", "/api/cfg") => {
            let target = get("fn");
            call(&jobs, move |s| s.w_cfg(&target))
        }
        ("GET", "/api/strings") => {
            let (q, offset, limit) = (get("q"), number("offset", 0), number("limit", 200).min(1000));
            call(&jobs, move |s| s.w_strings(&q, offset, limit))
        }
        ("GET", "/api/hex") => {
            let (address, length) = (get("addr"), number("len", 256) as u64);
            call(&jobs, move |s| s.w_hex(&address, length))
        }
        ("GET", "/api/callees") => {
            let target = get("fn");
            call(&jobs, move |s| s.w_callees(&target))
        }
        ("GET", "/api/callers") => {
            let target = get("fn");
            call(&jobs, move |s| s.w_callers(&target))
        }
        ("POST", "/api/discover") => {
            let budget = body.get("budget").and_then(Value::as_u64).unwrap_or(300);
            call(&jobs, move |s| s.w_discover(budget))
        }
        ("POST", "/api/patch") => {
            let body = body.clone();
            call(&jobs, move |s| s.w_patch(&body))
        }
        ("POST", "/api/save") => {
            let path = text("path");
            call(&jobs, move |s| s.w_save(&path))
        }
        _ => json!({"error": "unknown endpoint"}),
    };
    respond_json(&mut stream, &value);
}

fn open_in_browser(url: &str) {
    for program in ["termux-open-url", "xdg-open", "open"] {
        if Command::new(program).arg(url).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().is_ok() {
            return;
        }
    }
}

/// Starts the engine thread, opens `file` if given, calls `on_ready`, then serves forever.
fn run_server(
    listener: TcpListener,
    token: String,
    bind_host: String,
    loopback_only: bool,
    deep: bool,
    file: Option<String>,
    on_ready: impl FnOnce(Option<String>),
) -> Result<(), String> {
    let _ = STARTED.set(Instant::now());
    let (job_tx, job_rx) = mpsc::channel::<(Job, Sender<Value>, String)>();
    // The engine thread owns the session (and the open program) for the whole run. A huge stack can
    // be refused on a small device, so smaller ones are tried in turn.
    let shared = std::sync::Arc::new(Mutex::new(Some(job_rx)));
    let mut started = false;
    for stack in STACK_SIZES {
        let inner = shared.clone();
        let spawned = std::thread::Builder::new().name("reversepp-engine".to_string()).stack_size(stack).spawn(move || {
            let Some(rx) = inner.lock().ok().and_then(|mut slot| slot.take()) else {
                return;
            };
            let mut session = Session::new(true, deep);
            while let Ok((job, reply, label)) = rx.recv() {
                if let Ok(mut current) = CURRENT_JOB.lock() {
                    *current = Some((label, Instant::now()));
                }
                let value = catch_unwind(AssertUnwindSafe(|| job(&mut session)))
                    .unwrap_or_else(|_| json!({"error": "internal engine error while handling this request"}));
                if let Ok(mut current) = CURRENT_JOB.lock() {
                    *current = None;
                }
                let _ = reply.send(value);
            }
        });
        if spawned.is_ok() {
            started = true;
            break;
        }
    }
    if !started {
        return Err("cannot start the engine thread (not enough memory for its stack)".to_string());
    }

    let mut open_error = None;
    if let Some(path) = file {
        LABEL.with(|label| *label.borrow_mut() = "open".to_string());
        let reply = call(&job_tx, move |s| match s.run(&format!("open {path}")) {
            Ok(_) => json!({"ok": true}),
            Err(message) => json!({"error": message}),
        });
        open_error = reply.get("error").and_then(Value::as_str).map(str::to_string);
    }
    on_ready(open_error);
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let jobs = job_tx.clone();
        let token = token.clone();
        let bound = bind_host.clone();
        let _ = std::thread::Builder::new().stack_size(2 << 20).spawn(move || handle(stream, jobs, token, bound, loopback_only));
    }
    Ok(())
}

pub fn serve(options: ServeOptions) -> ExitCode {
    COLOR.store(false, Ordering::Relaxed);
    FANCY.store(false, Ordering::Relaxed);
    let token = random_token();
    let loopback_only = matches!(options.host.as_str(), "127.0.0.1" | "localhost" | "::1");
    let bind_host = if options.host == "localhost" { "127.0.0.1".to_string() } else { options.host.clone() };
    let mut listener = None;
    let mut port = options.port;
    for attempt in 0..20u16 {
        let candidate = options.port.saturating_add(attempt);
        if let Ok(bound) = TcpListener::bind((bind_host.as_str(), candidate)) {
            listener = Some(bound);
            port = candidate;
            break;
        }
    }
    let Some(listener) = listener else {
        eprintln!("error: cannot listen on {bind_host}:{} (is another copy running? try --port)", options.port);
        return ExitCode::from(1);
    };
    let in_termux = std::env::var("PREFIX").is_ok_and(|prefix| prefix.contains("termux"));
    let mut wake_lock_on = false;
    if in_termux && options.wake_lock {
        // Without this Android can freeze Termux while the browser is in front, and the page just keeps loading.
        wake_lock_on = Command::new("termux-wake-lock")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
    }
    let url = format!("http://{}:{port}/?t={token}", if loopback_only { "127.0.0.1" } else { bind_host.as_str() });
    let open_browser = options.open_browser;
    let bound_for_message = bind_host.clone();
    let result = run_server(listener, token, bind_host, loopback_only, options.deep, options.file.clone(), move |open_error| {
        if let Some(message) = open_error {
            eprintln!("error: {message}");
        }
        println!("Reverse++ web UI is running.");
        println!();
        println!("  {url}");
        println!();
        if loopback_only {
            println!("Only this device can reach it. Press Ctrl+C to stop.");
        } else {
            println!("WARNING: listening on {bound_for_message}: anyone on your network with this link can read files and patch binaries.");
        }
        if wake_lock_on {
            println!("Termux wake lock is on so Android does not pause the server while the browser is in front.");
            println!("When you are done, run: termux-wake-unlock");
        } else if in_termux {
            println!("Tip: if the page stalls, Android may have paused Termux. Run termux-wake-lock, or use split-screen.");
        }
        if open_browser {
            open_in_browser(&url);
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(1)
        }
    }
}

/// Runs the server inside another program (the Android app): fixed port and token chosen by the
/// host, nothing printed, `report` receives short status messages for the host's own log.
pub fn serve_embedded(port: u16, token: String, report: impl Fn(&str)) {
    COLOR.store(false, Ordering::Relaxed);
    FANCY.store(false, Ordering::Relaxed);
    match TcpListener::bind(("127.0.0.1", port)) {
        Ok(listener) => {
            report(&format!("web server listening on 127.0.0.1:{port}"));
            if let Err(message) = run_server(listener, token, "127.0.0.1".to_string(), true, false, None, |_| {}) {
                report(&format!("web server stopped: {message}"));
            }
        }
        Err(error) => report(&format!("cannot listen on 127.0.0.1:{port}: {error}")),
    }
}

// ---------------------------------------------------------------- API (runs on the engine thread)

fn val(result: Res<Value>) -> Value {
    result.unwrap_or_else(|message| json!({"error": message}))
}

fn kind_code(name: &str) -> u8 {
    if name.starts_with("Java_") || name.starts_with("JNI_") {
        2
    } else if contains_ci(name, "il2cpp") {
        3
    } else if is_auto_name(name) {
        0
    } else {
        1
    }
}

fn mnemonic_kind(mnemonic: &str) -> u8 {
    match mnemonic_color(mnemonic) {
        color if color == BLUE => 1,
        color if color == AMBER => 2,
        color if color == RED => 3,
        color if color == DIM => 4,
        _ => 0,
    }
}

fn hex(address: u64) -> String {
    format!("{address:#x}")
}

/// Hex numbers in an operand string, such as the target of a call.
fn hex_numbers(text: &str) -> Vec<u64> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut index = 0;
    while index + 2 < bytes.len() {
        if bytes[index] == b'0' && (bytes[index + 1] == b'x' || bytes[index + 1] == b'X') {
            let start = index + 2;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                end += 1;
            }
            if end > start {
                if let Ok(value) = u64::from_str_radix(&text[start..end], 16) {
                    found.push(value);
                }
            }
            index = end;
        } else {
            index += 1;
        }
    }
    found
}

impl Session {
    fn w_target(&self, text: &str) -> Res<u64> {
        if text.trim().is_empty() {
            return Err("no function given".to_string());
        }
        self.resolve(text.trim())
    }

    fn w_state(&mut self) -> Value {
        let open = self.program.is_some();
        let patchable = open && {
            if self.image.is_none() {
                if let Some(path) = self.path.clone() {
                    self.image = PatchableImage::open(&path).ok();
                }
            }
            self.image.is_some()
        };
        let entry = self.program.as_ref().and_then(|program| program.entry_point()).map(hex);
        json!({
            "open": open,
            "file": self.file_label(),
            "path": self.path.as_ref().map(|p| p.display().to_string()),
            "arch": self.arch,
            "functions": self.functions.len(),
            "discovery": self.discovery,
            "patchable": patchable,
            "entry": entry,
            "version": env!("CARGO_PKG_VERSION"),
        })
    }

    fn w_files(&self, path: &str) -> Value {
        let mut shortcuts: Vec<(String, String)> = Vec::new();
        for (label, p) in [("Storage", "/sdcard"), ("Downloads", "/sdcard/Download")] {
            if Path::new(p).is_dir() {
                shortcuts.push((label.to_string(), p.to_string()));
            }
        }
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from).filter(|p| p.is_dir()) {
            shortcuts.push(("Home".to_string(), home.display().to_string()));
        }
        let dir = if path.is_empty() {
            shortcuts
                .first()
                .map(|(_, p)| PathBuf::from(p))
                .or_else(|| std::env::current_dir().ok())
                .unwrap_or_else(|| PathBuf::from("/"))
        } else {
            PathBuf::from(path)
        };
        let read = match std::fs::read_dir(&dir) {
            Ok(read) => read,
            Err(err) => {
                let hint = if std::env::var("PREFIX").is_ok_and(|p| p.contains("termux")) && dir.starts_with("/sdcard") {
                    ". Run `termux-setup-storage` once in Termux and allow the permission"
                } else {
                    ""
                };
                return json!({"error": format!("cannot read {}: {err}{hint}", dir.display())});
            }
        };
        let mut entries: Vec<(String, bool, u64)> = read
            .flatten()
            .take(4000)
            .map(|entry| {
                let meta = entry.metadata().ok();
                let is_dir = meta.as_ref().map_or_else(|| entry.path().is_dir(), |m| m.is_dir());
                (entry.file_name().to_string_lossy().into_owned(), is_dir, meta.map_or(0, |m| m.len()))
            })
            .collect();
        entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase())));
        let parent = dir.parent().map_or_else(|| dir.display().to_string(), |p| p.display().to_string());
        json!({"dir": dir.display().to_string(), "parent": parent, "entries": entries, "shortcuts": shortcuts})
    }

    fn w_open(&mut self, path: &str, dex: bool) -> Value {
        val((|| {
            let resolved = resolve_path(path)?;
            let is_apk = resolved.extension().is_some_and(|e| e.eq_ignore_ascii_case("apk"));
            if is_apk && !dex {
                let libs = list_apk_libs(&resolved)?;
                if !libs.is_empty() {
                    return Ok(json!({"apk": true, "path": resolved.display().to_string(), "libs": libs}));
                }
            }
            self.open(&resolved, false)?;
            Ok(self.w_state())
        })())
    }

    fn w_apk_extract(&mut self, apk: &str, entry: &str) -> Value {
        val((|| {
            let apk = resolve_path(apk)?;
            let out = extract_apk_entry(&apk, entry, None)?;
            self.open(&out, false)?;
            Ok(self.w_state())
        })())
    }

    fn w_functions(&self, q: &str, kind: &str, offset: usize, limit: usize) -> Value {
        let needle = q.trim().to_ascii_lowercase();
        let address = parse_address(&needle);
        let mut total = 0usize;
        let mut items: Vec<Value> = Vec::new();
        for function in &self.functions {
            let code = kind_code(&function.name);
            let class_ok = match kind {
                "named" => code != 0,
                "jni" => code == 2,
                "il2cpp" => code == 3,
                _ => true,
            };
            if !class_ok {
                continue;
            }
            if !needle.is_empty() && !contains_ci(&function.name, &needle) && address != Some(function.address) {
                continue;
            }
            if total >= offset && items.len() < limit {
                items.push(json!([function.name, hex(function.address), code]));
            }
            total += 1;
        }
        json!({"total": total, "items": items})
    }

    fn w_where(&self, text: &str) -> Value {
        val((|| {
            let address = parse_address(text.trim()).ok_or("not a hex address")?;
            let index = self.functions.partition_point(|function| function.address <= address);
            if index == 0 {
                return Err("address is before the first function".to_string());
            }
            let function = &self.functions[index - 1];
            Ok(json!({"name": function.name, "address": hex(function.address), "offset": address - function.address}))
        })())
    }

    fn w_decompile(&mut self, target: &str) -> Value {
        val((|| {
            let address = self.w_target(target)?;
            let name = self.function_name(address);
            let source = self.prog()?.decompile(address).map_err(|err| format!("decompilation failed: {}", err.explain()))?;
            let lines: Vec<String> = source.lines().map(str::to_string).collect();
            if self.name_index.is_none() {
                self.name_index = Some(self.functions.iter().map(|f| (f.name.clone(), f.address)).collect());
            }
            let mut refs = serde_json::Map::new();
            if let Some(index) = &self.name_index {
                'outer: for line in &lines {
                    for token in line.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
                        if token.len() > 2 && !refs.contains_key(token) {
                            if let Some(found) = index.get(token) {
                                refs.insert(token.to_string(), json!(hex(*found)));
                                if refs.len() >= 800 {
                                    break 'outer;
                                }
                            }
                        }
                    }
                }
            }
            Ok(json!({"name": name, "address": hex(address), "lines": lines, "refs": refs}))
        })())
    }

    fn w_disasm(&mut self, target: &str) -> Value {
        val((|| {
            let address = self.w_target(target)?;
            let name = self.function_name(address);
            let program = self.prog()?;
            let size = match program.function_size(address) {
                Ok(size) if size > 0 => size,
                _ => 64,
            };
            let report = program
                .disassemble_range_recovering(address, size)
                .map_err(|err| format!("cannot disassemble {address:#x}: {}", err.explain()))?;
            let mut rows: Vec<(u64, Value)> = Vec::new();
            for instruction in report.instructions.iter().take(20000) {
                let bytes: Vec<String> = instruction.bytes.iter().map(|b| format!("{b:02x}")).collect();
                let operands = instruction.operands.to_string();
                let mnemonic = instruction.mnemonic.to_string();
                let reference = hex_numbers(&operands).into_iter().find_map(|value| {
                    self.functions
                        .binary_search_by_key(&value, |f| f.address)
                        .ok()
                        .map(|i| json!([hex(value), self.functions[i].name]))
                });
                rows.push((
                    instruction.address,
                    json!({"a": hex(instruction.address), "b": bytes.join(" "), "m": mnemonic, "o": operands,
                           "k": mnemonic_kind(&instruction.mnemonic.to_string()), "r": reference}),
                ));
            }
            for gap in &report.gaps {
                rows.push((gap.address, json!({"a": hex(gap.address), "b": "", "m": "", "o": format!("<undecoded {} byte(s)>", gap.length), "k": 4, "r": null})));
            }
            rows.sort_by_key(|row| row.0);
            let rows: Vec<Value> = rows.into_iter().map(|row| row.1).collect();
            Ok(json!({"name": name, "address": hex(address), "size": size, "rows": rows}))
        })())
    }

    fn w_cfg(&mut self, target: &str) -> Value {
        val((|| {
            let address = self.w_target(target)?;
            let name = self.function_name(address);
            let graph = BinaryIntelligence::new(self.prog()?)
                .function_cfg(address)
                .map_err(|err| format!("cannot build graph: {}", err.explain()))?;
            let mut blocks = Vec::new();
            let mut kept = std::collections::HashSet::new();
            for block in graph.blocks.iter().take(600) {
                kept.insert(block.start);
                let shown = block.instructions.len().min(40);
                let lines: Vec<Value> = block.instructions[..shown]
                    .iter()
                    .map(|i| {
                        let mnemonic = i.mnemonic.to_string();
                        json!([hex(i.address), mnemonic, i.operands.to_string(), mnemonic_kind(&i.mnemonic.to_string())])
                    })
                    .collect();
                blocks.push(json!({"s": hex(block.start), "e": hex(block.end), "n": block.instruction_count,
                                   "l": lines, "more": block.instructions.len() - shown}));
            }
            let edges: Vec<Value> = graph
                .edges
                .iter()
                .filter_map(|edge| {
                    let to = edge.to?;
                    (kept.contains(&edge.from) && kept.contains(&to)).then(|| json!({"f": hex(edge.from), "t": hex(to), "k": format!("{:?}", edge.kind)}))
                })
                .collect();
            Ok(json!({"name": name, "address": hex(address), "blocks": blocks, "edges": edges, "truncated": graph.blocks.len() > 600}))
        })())
    }

    fn w_strings(&mut self, q: &str, offset: usize, limit: usize) -> Value {
        val((|| {
            if self.strings_cache.is_none() {
                let entries = self.prog()?.strings().map_err(|err| format!("cannot read strings: {}", err.explain()))?;
                self.strings_cache = Some(entries.into_iter().map(|e| (e.address, clip(&e.value.replace('\n', "\\n"), 300))).collect());
            }
            let needle = q.trim().to_ascii_lowercase();
            let mut total = 0usize;
            let mut items: Vec<Value> = Vec::new();
            for (address, value) in self.strings_cache.as_deref().unwrap_or_default() {
                if !needle.is_empty() && !contains_ci(value, &needle) {
                    continue;
                }
                if total >= offset && items.len() < limit {
                    items.push(json!([hex(*address), value]));
                }
                total += 1;
            }
            Ok(json!({"total": total, "items": items}))
        })())
    }

    fn w_hex(&mut self, address: &str, length: u64) -> Value {
        val((|| {
            let start = parse_address(address.trim()).ok_or("not a hex address")?;
            let length = length.clamp(16, 4096);
            let bytes = self.prog()?.read_memory(start, length).map_err(|err| format!("cannot read memory at {start:#x}: {}", err.explain()))?;
            let text: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            Ok(json!({"addr": hex(start), "hex": text}))
        })())
    }

    fn w_callees(&mut self, target: &str) -> Value {
        val((|| {
            let address = self.w_target(target)?;
            let calls = self.prog()?.function_calls(address).map_err(|err| format!("cannot analyse {address:#x}: {}", err.explain()))?;
            let new = self.prog()?.discover_callees(address).unwrap_or_default();
            self.add_functions(&new);
            let mut seen = std::collections::BTreeSet::new();
            let mut rows = Vec::new();
            for (callee, site) in calls {
                if seen.insert((callee, site)) {
                    rows.push(json!({"site": hex(site), "callee": hex(callee), "name": self.function_name(callee)}));
                }
            }
            Ok(json!({"rows": rows, "new": new.len()}))
        })())
    }

    fn w_callers(&mut self, target: &str) -> Value {
        val((|| {
            let address = self.w_target(target)?;
            let before = self.functions.len();
            self.ensure_callers()?;
            let list = self.callers.as_ref().and_then(|index| index.get(&address)).cloned().unwrap_or_default();
            let rows: Vec<Value> = list.iter().take(500).map(|a| json!({"address": hex(*a), "name": self.function_name(*a)})).collect();
            Ok(json!({"rows": rows, "new": self.functions.len().saturating_sub(before)}))
        })())
    }

    fn w_discover(&mut self, budget: u64) -> Value {
        val((|| {
            if self.program.is_none() {
                return Err("no file open".to_string());
            }
            let (scanned, new, complete) = self.scan_calls(Some(Duration::from_secs(budget.clamp(5, 3600))))?;
            Ok(json!({"scanned": scanned, "new": new, "complete": complete, "functions": self.functions.len()}))
        })())
    }

    fn w_patch(&mut self, body: &Value) -> Value {
        val((|| {
            let op = body.get("op").and_then(Value::as_str).unwrap_or("");
            let target = body.get("target").and_then(Value::as_str).unwrap_or("");
            let length = body.get("len").and_then(Value::as_u64).unwrap_or(4) as usize;
            let explain = |err: ghidra_decompiler::error::Error| format!("patch failed: {}", err.explain());
            let message = match op {
                "ret1" | "ret0" => {
                    let address = self.w_target(target)?;
                    let value = u32::from(op == "ret1");
                    self.image()?.return_const(address, value).map_err(explain)?;
                    format!("{} now returns {value}", self.function_name(address))
                }
                "nop" => {
                    let address = self.w_target(target)?;
                    self.image()?.nop(address, length.max(1)).map_err(explain)?;
                    format!("{length} byte(s) at {address:#x} replaced with NOPs")
                }
                "invert" => {
                    let address = self.w_target(target)?;
                    self.image()?.invert_branch(address).map_err(explain)?;
                    format!("branch at {address:#x} inverted")
                }
                "bytes" => {
                    let address = self.w_target(target)?;
                    let digits: String = body.get("hex").and_then(Value::as_str).unwrap_or("").chars().filter(|c| c.is_ascii_hexdigit()).collect();
                    if digits.is_empty() || digits.len() % 2 != 0 {
                        return Err("bytes must be an even number of hex digits".to_string());
                    }
                    let data: Vec<u8> = (0..digits.len()).step_by(2).filter_map(|i| u8::from_str_radix(&digits[i..i + 2], 16).ok()).collect();
                    let count = data.len();
                    self.image()?.write(address, &data, "manual bytes").map_err(explain)?;
                    format!("{count} byte(s) written at {address:#x}")
                }
                "undo" => {
                    self.image()?.undo();
                    "last patch undone".to_string()
                }
                "revert" => {
                    self.image()?.revert_all();
                    "all patches reverted".to_string()
                }
                other => return Err(format!("unknown patch operation '{other}'")),
            };
            let report = self.image()?.report();
            Ok(json!({"ok": true, "message": message, "report": report}))
        })())
    }

    fn w_save(&mut self, path: &str) -> Value {
        val((|| {
            let target = if path.trim().is_empty() {
                PathBuf::from(format!("{}.patched", self.path.as_ref().ok_or("no file open")?.display()))
            } else {
                PathBuf::from(path.trim())
            };
            let image = self.image()?;
            image.fix_pe_checksum();
            image.save(&target).map_err(|err| format!("cannot save {}: {}", target.display(), err.explain()))?;
            Ok(json!({"saved": target.display().to_string()}))
        })())
    }
}
