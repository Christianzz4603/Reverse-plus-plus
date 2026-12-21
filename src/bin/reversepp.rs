//! `reversepp`: the headless Reverse++ command line, the counterpart of Ghidra's
//! `analyzeHeadless` and IDA's `idat`. It runs the same engine as the app without any UI, so it
//! works over SSH and in Termux.
//!
//!   reversepp                       interactive shell
//!   reversepp libgame.so            open a file, then interactive shell
//!   reversepp libgame.so -c "functions --jni; decompile Java_com_game_Native_init"
//!   reversepp libgame.so -s mods.rpp
//!
//! Commands are also read from standard input when it is not a terminal, so
//! `echo "strings premium" | reversepp libgame.so` works.

use std::collections::HashMap;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use ghidra_decompiler::Program;
use ghidra_decompiler::intelligence::BinaryIntelligence;
use ghidra_decompiler::patch::PatchableImage;
use serde_json::json;

const STACK_SIZES: [usize; 4] = [256 << 20, 64 << 20, 16 << 20, 4 << 20];

const HELP: &str = "\
Reverse++ headless shell

FILES
  open <file> [--deep]        open a binary (or just type its path) (ELF .so, PE, Mach-O, DEX, class, pyc, ...)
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
  analyze <dir> [--limit N] [--budget SECONDS]   decompile many functions into <dir>/<name>.c

PATCHING (changes stay in memory until `save`)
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
  help, quit

Options: -c \"cmd; cmd\"  -s script  --json  --deep  --time  -q  -V  -h
An address is hex (0x1234 or 1234). A function can be a full name or any unique part of one.
";

struct Func {
    name: String,
    address: u64,
}

struct Session {
    program: Option<Program>,
    path: Option<PathBuf>,
    functions: Vec<Func>,
    image: Option<PatchableImage>,
    callers: Option<HashMap<u64, Vec<u64>>>,
    arch: String,
    discovery: String,
    json: bool,
    deep: bool,
}

type Res<T> = Result<T, String>;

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

impl Session {
    fn new(json: bool, deep: bool) -> Session {
        Session {
            program: None,
            path: None,
            functions: Vec::new(),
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
    }

    fn open(&mut self, path: &Path, deep: bool) -> Res<()> {
        self.close();
        let started = Instant::now();
        let mut program = Program::open(path, None).map_err(|err| format!("cannot open {}: {}", path.display(), err.explain()))?;
        let opened = started.elapsed();
        let discovery_started = Instant::now();
        let used_fast = if deep || self.deep {
            program.discover_functions().map_err(|err| format!("function discovery failed: {}", err.explain()))?;
            false
        } else {
            program.discover_functions_auto().map_err(|err| format!("function discovery failed: {}", err.explain()))?
        };
        let discovered = discovery_started.elapsed();
        let mut functions: Vec<Func> = program
            .functions()
            .map_err(|err| format!("cannot list functions: {}", err.explain()))?
            .into_iter()
            .map(|entry| Func { name: entry.name, address: entry.address })
            .collect();
        functions.sort_by_key(|function| function.address);
        self.arch = program.language_id().to_string();
        self.discovery = format!(
            "{} discovery {:.2}s, load {:.2}s",
            if used_fast { "fast" } else { "deep" },
            discovered.as_secs_f64(),
            opened.as_secs_f64()
        );
        if !self.json {
            println!(
                "{}: {} ({} functions, {})",
                path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned()),
                self.arch,
                functions.len(),
                self.discovery
            );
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
                println!("{:#012x}  {}", function.address, function.name);
            }
            if total > shown {
                println!("... {total} matches, showing {shown} (use --limit N, or --limit 0 for all)");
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
        let source = self.prog()?.decompile(address).map_err(|err| format!("decompilation failed: {}", err.explain()))?;
        print!("{source}");
        if !source.ends_with('\n') {
            println!();
        }
        Ok(())
    }

    fn cmd_disasm(&mut self, args: &Args) -> Res<()> {
        let text = Self::need_one(&args.words, "disasm <fn|addr> [bytes]")?;
        let address = self.resolve(text)?;
        let explicit: Option<u64> = args.words.get(1).and_then(|n| n.parse().ok());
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
        let name = self.function_name(address);
        println!("; {name} at {address:#x}, {size} bytes");
        let mut rows: Vec<(u64, String)> = report
            .instructions
            .iter()
            .map(|i| {
                let bytes: Vec<String> = i.bytes.iter().map(|b| format!("{b:02x}")).collect();
                (i.address, format!("{:#010x}  {:<24} {} {}", i.address, bytes.join(" "), i.mnemonic, i.operands))
            })
            .collect();
        for gap in &report.gaps {
            rows.push((gap.address, format!("{:#010x}  <undecoded {} byte(s)>", gap.address, gap.length)));
        }
        rows.sort_by_key(|row| row.0);
        for (_, line) in rows {
            println!("{line}");
        }
        Ok(())
    }

    fn cmd_cfg(&mut self, text: &str) -> Res<()> {
        let address = self.resolve(text)?;
        let graph = BinaryIntelligence::new(self.prog()?)
            .function_cfg(address)
            .map_err(|err| format!("cannot build graph: {}", err.explain()))?;
        println!("; {} blocks, {} edges", graph.blocks.len(), graph.edges.len());
        for block in &graph.blocks {
            println!("block {:#x}..{:#x}  ({} instructions)", block.start, block.end, block.instruction_count);
            for edge in graph.edges.iter().filter(|edge| edge.from == block.start) {
                match edge.to {
                    Some(to) => println!("    {:?} -> {:#x}", edge.kind, to),
                    None => println!("    {:?} -> (unknown)", edge.kind),
                }
            }
        }
        Ok(())
    }

    fn cmd_callees(&mut self, text: &str) -> Res<()> {
        let address = self.resolve(text)?;
        let calls = self.prog()?.function_calls(address).map_err(|err| format!("cannot analyse {address:#x}: {}", err.explain()))?;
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
                println!("{site:#012x}  calls {callee:#012x}  {name}");
            }
            println!("; {} call sites", rows.len());
        }
        Ok(())
    }

    /// Builds the reverse call index once. Each function is lifted at most once, and the result
    /// is cached inside the engine, so later calls and `callees` are instant.
    fn ensure_callers(&mut self) -> Res<()> {
        if self.callers.is_some() {
            return Ok(());
        }
        let addresses: Vec<u64> = self.functions.iter().map(|f| f.address).collect();
        let total = addresses.len();
        let started = Instant::now();
        let mut index: HashMap<u64, Vec<u64>> = HashMap::new();
        for (position, caller) in addresses.iter().copied().enumerate() {
            if position % 1000 == 0 && total > 2000 {
                eprintln!("; scanning calls {position}/{total} ({:.0}s)", started.elapsed().as_secs_f64());
            }
            if let Ok(calls) = self.prog()?.function_calls(caller) {
                for (callee, _) in calls {
                    let list = index.entry(callee).or_default();
                    if list.last() != Some(&caller) {
                        list.push(caller);
                    }
                }
            }
        }
        self.callers = Some(index);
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
                println!("{caller:#012x}  {}", self.function_name(*caller));
            }
            println!("; {} callers", list.len());
        }
        Ok(())
    }

    fn cmd_strings(&mut self, args: &Args) -> Res<()> {
        let needle = args.words.join(" ").to_ascii_lowercase();
        let limit = args.limit.unwrap_or(100);
        let strings = self.prog()?.strings().map_err(|err| format!("cannot read strings: {}", err.explain()))?;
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
                println!("{address:#012x}  {value}");
            }
            if total > rows.len() {
                println!("... {total} matches, showing {} (use --limit N, or --limit 0 for all)", rows.len());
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
        let budget = args.budget.map(std::time::Duration::from_secs);
        let started = Instant::now();
        let (mut ok, mut failed) = (0usize, 0usize);
        for (index, (address, name)) in addresses.iter().enumerate() {
            if limit != 0 && index >= limit {
                break;
            }
            if budget.is_some_and(|budget| started.elapsed() >= budget) {
                eprintln!("; time budget reached after {index} functions");
                break;
            }
            if index % 200 == 0 {
                eprintln!("; decompiling {index}/{} ({:.0}s)", addresses.len(), started.elapsed().as_secs_f64());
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
        println!(
            "{ok} decompiled, {failed} failed in {:.1}s -> {}",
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
        println!("ok: {what} (in memory; run `save` to write the file)");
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
                println!("ok: last patch undone");
                Ok(())
            }
            "revert" => {
                self.image()?.revert_all();
                println!("ok: all patches reverted");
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
                image.save(&target).map_err(|err| format!("cannot save {}: {}", target.display(), err.explain()))?;
                println!("saved {}", target.display());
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
            "help" | "?" | "h" => print!("{HELP}"),
            "open" | "load" => {
                if args.words.is_empty() {
                    return Err("usage: open <file> [--deep]".to_string());
                }
                let path = resolve_path(&args.words.join(" "))?;
                let deep = args.flags.iter().any(|f| f == "--deep");
                if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("apk")) {
                    if let Ok(libs) = list_apk_libs(&path) {
                        if !libs.is_empty() && !self.json {
                            println!("{} has {} native libraries; to analyse game code use apk-extract:", path.display(), libs.len());
                            for (name, size) in libs.iter().take(6) {
                                println!("    {name}  ({})", human_size(*size));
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
                        println!("{name}  ({})", human_size(*size));
                    }
                    println!("; {} native libraries", libs.len());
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
                let out = extract_apk_entry(&apk, &entry, dir.as_deref())?;
                println!("extracted {}", out.display());
                self.open(&out, false)?;
            }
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

fn real_main() -> ExitCode {
    let mut file: Option<String> = None;
    let mut commands: Vec<String> = Vec::new();
    let mut json = false;
    let mut deep = false;
    let mut timing = false;
    let mut quiet = false;
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{HELP}");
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
            "-q" | "--quiet" => quiet = true,
            other if other.starts_with('-') => {
                eprintln!("error: unknown option {other} (try --help)");
                return ExitCode::from(2);
            }
            other => {
                if file.is_none() {
                    file = Some(other.to_string());
                } else {
                    eprintln!("error: only one file can be opened at a time");
                    return ExitCode::from(2);
                }
            }
        }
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
                eprintln!("error: {message}");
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

    let interactive = std::io::stdin().is_terminal();
    if interactive && !quiet {
        println!("Reverse++ {}  (type help, quit to leave)", env!("CARGO_PKG_VERSION"));
    }
    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    loop {
        if interactive {
            print!("reversepp> ");
            let _ = std::io::stdout().flush();
        }
        let Some(Ok(line)) = lines.next() else { break };
        if !execute(&mut session, &line) {
            break;
        }
    }
    if failed && !interactive { ExitCode::from(1) } else { ExitCode::SUCCESS }
}

fn main() -> ExitCode {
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
