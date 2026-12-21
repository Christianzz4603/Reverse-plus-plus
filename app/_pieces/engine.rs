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

