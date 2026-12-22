use std::collections::BTreeSet;
use std::ops::Range;

use super::{FunctionSource, Program};
use crate::address::Address;
use crate::database::SymbolId;
use crate::error::Result;
use crate::op::PcodeOp;
use crate::oplist::LinkedNode;
use crate::space::SpaceRef;

const MAX_DISCOVERED_FUNCTIONS: usize = 2_000_000;
const MAX_ARM64_PROLOGUE_CANDIDATES: usize = 2_000_000;
// Large game libraries (libil2cpp.so, libUE4.so) run to hundreds of MB; the scan is chunked, so
// this only needs to stop a pathological input.
const MAX_ARM64_SCAN_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// With at least this many function starts from container metadata (`.eh_frame`, `.pdata`, ...)
/// the list is treated as complete and stray constants are not promoted to functions. Without
/// such metadata, constants that land in code remain candidate function starts.
const MIN_STRUCTURED_HINTS: usize = 16;

pub(super) struct FlowFacts {
    pub(super) call_targets: Vec<u64>,
    /// `(callee, call site)` pairs, kept so the call graph does not need to lift the function again.
    pub(super) calls: Vec<(u64, u64)>,
    pub(super) constants: BTreeSet<u64>,
    pub(super) body: Range<u64>,
}

impl Program {
    pub(super) fn flow_facts(&mut self, sym: SymbolId) -> Result<Option<FlowFacts>> {
        self.architecture.with_function(sym, |function, architecture| {
            if function.has_no_code() {
                return Ok(None);
            }
            architecture.clear_analysis(function);
            let space: Option<SpaceRef> = function.get_address().get_space().cloned();
            let highest = space.as_ref().map(|space| space.get_highest()).unwrap_or(u64::MAX);
            let start = Address::from_parts(space.clone(), 0);
            let end = Address::from_parts(space, highest);
            if function.follow_flow(&start, &end, architecture).is_err() {
                architecture.clear_analysis(function);
                function.release_buffers(architecture);
                return Ok(None);
            }
            let entry = function.get_address().get_offset();
            let mut facts = FlowFacts {
                call_targets: Vec::new(),
                calls: Vec::new(),
                constants: BTreeSet::new(),
                body: entry..entry.saturating_add(1),
            };
            let mut position = function.begin_op_alive();
            while let Some(op) = position {
                let operation = function.op(op);
                let address = operation.get_addr().get_offset();
                facts.body = facts.body.start.min(address)..facts.body.end.max(address.saturating_add(1));
                for slot in 0..operation.num_input() {
                    let input = function.vn(operation.get_in(slot));
                    if input.is_constant() {
                        facts.constants.insert(input.get_offset());
                    }
                }
                position = operation.links(PcodeOp::INSERT_LIST).next;
            }
            for index in 0..function.num_calls() {
                let spec = function.call_spec(function.get_call_specs(index));
                let target = spec.get_entry_address();
                if !target.is_invalid() {
                    let target_offset = target.get_offset();
                    let site = function.op(spec.get_op()).get_addr().get_offset();
                    facts.call_targets.push(target_offset);
                    facts.calls.push((target_offset, site));
                }
            }
            architecture.clear_analysis(function);
            function.release_buffers(architecture);
            Ok(Some(facts))
        })
    }

    /// Every function start we can name without lifting any code: the entry point, known
    /// symbols, AArch64 prologue patterns and container metadata (`.eh_frame`, `.pdata`, ...).
    fn discovery_seeds(&mut self) -> Result<Vec<u64>> {
        let mut seeds = Vec::new();
        if let Some(entry) = self.entry.take() {
            seeds.push(entry);
        }
        let known_symbols: Vec<SymbolId> = self.functions.keys().copied().collect();
        for sym in known_symbols {
            if let Ok(address) = self.function_address(sym) {
                seeds.push(address);
            }
        }

        // Stripped ARM64 shared libraries often have few or no function symbols.
        // Supplement entry-point/call-graph discovery with conservative prologue
        // scanning across executable sections so otherwise-unreferenced functions
        // can still be recovered.
        seeds.extend(self.arm64_prologue_seeds()?);
        // Function starts from .eh_frame / .pdata / LC_FUNCTION_STARTS / x86 prologue patterns.
        seeds.extend(self.start_hints.iter().copied());
        seeds.sort_unstable();
        seeds.dedup();
        seeds.truncate(MAX_DISCOVERED_FUNCTIONS);
        Ok(seeds)
    }

    /// Deep discovery: lifts every function to follow its calls and constants, so it also finds
    /// functions that no metadata mentions. Cost is roughly 17 ms per function, which is minutes
    /// for a game-sized library.
    pub fn discover_functions(&mut self) -> Result<()> {
        let seeds = self.discovery_seeds()?;
        super::panic_guard(|| self.discover_from(seeds))
    }

    /// Fast discovery: names every seed as a function and lifts nothing. Call sites and string
    /// references are computed later, per function, when something asks for them (see
    /// [`Program::function_calls`]); `call_graph` and the string scan already fall back to
    /// lifting the functions that discovery did not cache.
    pub fn discover_functions_fast(&mut self) -> Result<()> {
        let seeds = self.discovery_seeds()?;
        super::panic_guard(|| {
            for address in seeds {
                if self.is_code_address(address) {
                    // One bad seed must not hide the rest.
                    let _ = self.discovered_function(address);
                }
            }
            Ok(())
        })
    }

    /// Uses fast discovery when the container lists function starts (the list is then treated as
    /// complete, the same rule deep discovery uses to skip stray constants) and deep discovery
    /// otherwise. Returns `true` when the fast path was taken.
    pub fn discover_functions_auto(&mut self) -> Result<bool> {
        if self.start_hints.len() >= MIN_STRUCTURED_HINTS {
            self.discover_functions_fast()?;
            Ok(true)
        } else {
            self.discover_functions()?;
            Ok(false)
        }
    }

    /// Names the callees of one function that are not functions yet. This is how functions that the
    /// container metadata does not list get found: whatever a known function calls is a function.
    /// Returns the addresses of the functions it created.
    pub fn discover_callees(&mut self, address: u64) -> Result<Vec<u64>> {
        let calls = self.function_calls(address)?;
        let mut seen = std::collections::BTreeSet::new();
        let mut created = Vec::new();
        for (callee, _) in calls {
            if !seen.insert(callee) || !self.is_code_address(callee) {
                continue;
            }
            if matches!(self.find_function_at(callee), Ok(Some(_))) {
                continue;
            }
            if self.discovered_function(callee).is_ok() {
                created.push(callee);
            }
        }
        Ok(created)
    }

    /// `(callee, call site)` pairs of one function. Lifts only that function, once; the result is
    /// cached so the call graph reuses it.
    pub fn function_calls(&mut self, address: u64) -> Result<Vec<(u64, u64)>> {
        if let Some(calls) = self.call_cache.get(&address) {
            return Ok(calls.clone());
        }
        let sym = self.discovered_function(address)?;
        let calls = match self.flow_facts(sym)? {
            Some(mut facts) => std::mem::take(&mut facts.calls),
            None => Vec::new(),
        };
        self.call_cache.insert(address, calls.clone());
        Ok(calls)
    }

    fn arm64_prologue_seeds(&self) -> Result<Vec<u64>> {
        let language = self.language_id().to_ascii_uppercase();
        if !language.contains("AARCH64") && !language.contains("ARM64") {
            return Ok(Vec::new());
        }

        const CHUNK_SIZE: u64 = 64 * 1024;
        const STP_FP_LR_PREINDEX_MASK: u32 = 0xFFC0_7FFF;
        const STP_FP_LR_PREINDEX: u32 = 0xA980_7BFD;
        const PACIASP: u32 = 0xD503_233F;
        const BTI_C: u32 = 0xD503_245F;

        let mut candidates = Vec::new();
        let mut scanned_bytes = 0u64;
        for section in &self.code_sections {
            if scanned_bytes >= MAX_ARM64_SCAN_BYTES {
                break;
            }
            let Some(aligned_start) = section.start.checked_add(3).map(|value| value & !3) else {
                continue;
            };
            let mut chunk_start = aligned_start;
            while chunk_start < section.end && scanned_bytes < MAX_ARM64_SCAN_BYTES {
                let chunk_end = chunk_start
                    .saturating_add(CHUNK_SIZE + 12)
                    .min(section.end)
                    .min(chunk_start.saturating_add(MAX_ARM64_SCAN_BYTES - scanned_bytes));
                let Ok(bytes) = self.read_code(chunk_start, chunk_end - chunk_start) else {
                    chunk_start = chunk_start.saturating_add(CHUNK_SIZE) & !3;
                    continue;
                };
                scanned_bytes = scanned_bytes.saturating_add(bytes.len() as u64);
                let words = bytes.len() / 4;
                for index in 0..words {
                    let offset = index * 4;
                    let word = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
                    if word & STP_FP_LR_PREINDEX_MASK == STP_FP_LR_PREINDEX {
                        if candidates.len() < MAX_ARM64_PROLOGUE_CANDIDATES {
                            candidates.push(chunk_start + offset as u64);
                        }
                        continue;
                    }
                    if word != PACIASP && word != BTI_C {
                        continue;
                    }
                    // PAC/BTI may precede the frame setup. Only accept the
                    // sequence when an FP/LR save follows within three instructions.
                    let has_frame_setup = (1..=3).any(|lookahead| {
                        let next = index + lookahead;
                        if next >= words {
                            return false;
                        }
                        let start = next * 4;
                        let following = u32::from_le_bytes(bytes[start..start + 4].try_into().unwrap());
                        following & STP_FP_LR_PREINDEX_MASK == STP_FP_LR_PREINDEX
                    });
                    if has_frame_setup {
                        if candidates.len() < MAX_ARM64_PROLOGUE_CANDIDATES {
                            candidates.push(chunk_start + offset as u64);
                        }
                    }
                }
                chunk_start = (chunk_start + CHUNK_SIZE) & !3;
            }
        }
        Ok(candidates)
    }

    fn discover_from(&mut self, seeds: Vec<u64>) -> Result<()> {
        let mut pending = seeds;
        let mut visited = BTreeSet::new();
        let mut logged = 0usize;
        let trust_constants = self.start_hints.len() < MIN_STRUCTURED_HINTS;
        let mut create_time = std::time::Duration::ZERO;
        let mut flow_time = std::time::Duration::ZERO;
        while let Some(address) = pending.pop() {
            if visited.len() >= MAX_DISCOVERED_FUNCTIONS {
                break;
            }
            if !visited.insert(address) || !self.is_code_address(address) {
                continue;
            }
            if visited.len() >= logged + 2000 && std::env::var_os("REVERSEPP_STAGE_LOG").is_some() {
                logged = visited.len();
                let resident = std::fs::read_to_string("/proc/self/status")
                    .ok()
                    .and_then(|status| {
                        status
                            .lines()
                            .find(|line| line.starts_with("VmRSS:"))
                            .map(|line| line.trim_start_matches("VmRSS:").trim().to_string())
                    })
                    .unwrap_or_default();
                eprintln!(
                    "[discover] visited={} pending={} rss={resident} create={:.1}s flow={:.1}s",
                    visited.len(),
                    pending.len(),
                    create_time.as_secs_f64(),
                    flow_time.as_secs_f64()
                );
            }
            let started = std::time::Instant::now();
            let sym = self.discovered_function(address)?;
            create_time += started.elapsed();
            let started = std::time::Instant::now();
            let facts = self.flow_facts(sym)?;
            flow_time += started.elapsed();
            let Some(mut facts) = facts else {
                continue;
            };
            self.call_cache.insert(address, std::mem::take(&mut facts.calls));
            let string_constants: Vec<u64> = facts
                .constants
                .iter()
                .copied()
                .filter(|constant| self.string_sections.iter().any(|section| section.contains(constant)))
                .collect();
            self.string_cache.insert(address, string_constants);
            pending.extend(facts.call_targets);
            if trust_constants {
                pending.extend(
                    facts
                        .constants
                        .into_iter()
                        .filter(|constant| !facts.body.contains(constant)),
                );
            }
        }
        Ok(())
    }

    pub(super) fn discovered_function(&mut self, address: u64) -> Result<SymbolId> {
        let code_address = self.code_address(address)?;
        let scope = self.global_scope()?;
        if let Some(sym) = self.symbol_table()?.scope_query_function(scope, &code_address) {
            return Ok(sym);
        }
        let mut name = String::new();
        self.architecture.name_function(&code_address, &mut name);
        self.add_named_function(&name, None, &code_address, FunctionSource::Discovered)
    }
}
