#![forbid(unsafe_code)]

use crate::analysis::cfg::{build_call_graph, build_cfg};
use crate::analysis::fast_scan::{CompactXref, count_xrefs_to, full_code_scan};
use crate::analysis::sigs::{scan_signatures, search_aob, search_text};
use crate::analysis::strings::{count_string_xrefs_compact, extract_strings_with_progress};
use crate::db;
use crate::debugger::GdbClient;
use crate::decompiler::decompile_function;
use crate::disasm::{disasm_function, disasm_linear_enriched, discover_functions};
use crate::loader::{LoadedBinary, list_apk_entries, load_binary};
use crate::model::{
    Arch, Bookmark, FunctionInfo, GdbState, HexDumpRow, InlineXref, Instruction, ProgressEvent,
    RpcRequest, RpcResponse, StringItem, StructDef, UserOverlay, Xref, parse_hex_addr,
};
use crate::patcher::{
    apply_patch, quick_patch_bytes, revert_all_patches, revert_patch, save_patched_binary,
};
use crate::script::run_script;
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::Path;

pub struct Session {
    pub bin: Option<LoadedBinary>,
    pub overlay: UserOverlay,
    pub functions: Vec<FunctionInfo>,
    pub func_addrs: std::collections::BTreeSet<u64>,
    pub func_sizes: BTreeMap<u64, u64>,
    pub export_addrs: std::collections::BTreeSet<u64>,
    pub strings: Vec<StringItem>,
    pub str_map: BTreeMap<u64, String>,
    pub compact_xrefs: Vec<CompactXref>,
    pub sym_names: BTreeMap<u64, String>,
    pub gdb: Option<GdbClient>,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Session {
    pub fn new() -> Self {
        Self {
            bin: None,
            overlay: UserOverlay::default(),
            functions: Vec::new(),
            func_addrs: std::collections::BTreeSet::new(),
            func_sizes: BTreeMap::new(),
            export_addrs: std::collections::BTreeSet::new(),
            strings: Vec::new(),
            str_map: BTreeMap::new(),
            compact_xrefs: Vec::new(),
            sym_names: BTreeMap::new(),
            gdb: None,
        }
    }

    pub fn load_fast_only<F>(
        &mut self,
        path: &Path,
        raw_arch: Option<Arch>,
        raw_base: Option<u64>,
        apk_entry: Option<&str>,
        mut on_progress: F,
    ) -> Result<()>
    where
        F: FnMut(u8, &str, &str),
    {
        on_progress(
            15,
            "Loading headers (Auto-Analysis OFF)",
            &path.display().to_string(),
        );
        let mut loaded = load_binary(path, raw_arch, raw_base, apk_entry)?;
        self.overlay = UserOverlay::default();
        self.sym_names.clear();
        for s in &loaded.symbols {
            if s.addr > 0 {
                self.sym_names.insert(s.addr, s.demangled.clone());
            }
        }
        for e in &loaded.exports {
            if e.addr > 0 {
                self.sym_names
                    .entry(e.addr)
                    .or_insert_with(|| e.demangled.clone());
            }
        }
        let mut funcs = Vec::new();
        for sym in &loaded.symbols {
            if sym.addr > 0 && sym.kind == "func" && loaded.is_va_executable(sym.addr) {
                funcs.push(FunctionInfo {
                    addr: sym.addr,
                    end_addr: sym.addr.saturating_add(sym.size),
                    size: sym.size,
                    name: sym.name.clone(),
                    demangled: sym.demangled.clone(),
                    segment: loaded.segment_for_va(sym.addr),
                    block_count: 1,
                    insn_count: 0,
                    xref_in_count: 0,
                    xref_out_count: 0,
                    is_import: false,
                    is_auto: false,
                });
            }
        }
        funcs.sort_by_key(|f| f.addr);
        funcs.dedup_by_key(|f| f.addr);
        self.functions = funcs;
        self.func_addrs = self.functions.iter().map(|f| f.addr).collect();
        self.func_sizes = self.functions.iter().map(|f| (f.addr, f.size)).collect();
        self.export_addrs = loaded
            .exports
            .iter()
            .filter(|e| e.addr > 0)
            .map(|e| e.addr)
            .collect();
        self.strings.clear();
        self.str_map.clear();
        self.compact_xrefs.clear();
        loaded.info.function_count = self.functions.len();
        loaded.info.string_count = 0;
        loaded.info.xref_count = 0;
        self.bin = Some(loaded);
        on_progress(100, "Loaded (Auto-Analysis OFF)", "Tap AU:OFF to analyze");
        Ok(())
    }

    pub fn run_full_analysis_on_loaded<F>(&mut self, mut on_progress: F) -> Result<()>
    where
        F: FnMut(u8, &str, &str),
    {
        let mut loaded = self
            .bin
            .take()
            .ok_or_else(|| anyhow::anyhow!("No binary loaded"))?;
        let (scanned_funcs, compact_xrefs) = full_code_scan(&loaded, |pct, stage, detail| {
            on_progress(pct, stage, detail);
        });
        let mut func_map: BTreeMap<u64, FunctionInfo> =
            self.functions.drain(..).map(|f| (f.addr, f)).collect();
        for addr in scanned_funcs {
            if loaded.is_va_executable(addr) {
                let seg = loaded.segment_for_va(addr);
                func_map.entry(addr).or_insert_with(|| FunctionInfo {
                    addr,
                    end_addr: addr,
                    size: 0,
                    name: format!("sub_{:x}", addr),
                    demangled: format!("sub_{:x}", addr),
                    segment: seg,
                    block_count: 1,
                    insn_count: 0,
                    xref_in_count: 0,
                    xref_out_count: 0,
                    is_import: false,
                    is_auto: true,
                });
            }
        }
        let mut funcs: Vec<FunctionInfo> = func_map.into_values().collect();
        for i in 0..funcs.len() {
            if funcs[i].size == 0 {
                let start = funcs[i].addr;
                let next_start = funcs
                    .get(i + 1)
                    .map(|f| f.addr)
                    .unwrap_or(start.saturating_add(0x400));
                let est = next_start.saturating_sub(start).min(0x4000);
                funcs[i].end_addr = start.saturating_add(est);
                funcs[i].size = est;
            }
            funcs[i].xref_in_count = count_xrefs_to(&compact_xrefs, funcs[i].addr);
        }
        self.functions = funcs;
        self.func_addrs = self.functions.iter().map(|f| f.addr).collect();
        self.func_sizes = self.functions.iter().map(|f| (f.addr, f.size)).collect();
        for f in &self.functions {
            self.sym_names
                .entry(f.addr)
                .or_insert_with(|| f.name.clone());
        }
        self.strings = extract_strings_with_progress(&loaded, 4, 100_000, |pct, stage, detail| {
            on_progress(pct, stage, detail);
        });
        count_string_xrefs_compact(&mut self.strings, &compact_xrefs);
        self.str_map = self
            .strings
            .iter()
            .map(|s| (s.addr, s.value.clone()))
            .collect();
        loaded.info.function_count = self.functions.len();
        loaded.info.string_count = self.strings.len();
        loaded.info.xref_count = compact_xrefs.len();
        self.compact_xrefs = compact_xrefs;
        self.bin = Some(loaded);
        on_progress(
            100,
            "Analysis complete",
            &format!(
                "{} funcs · {} xrefs · {} strings",
                self.functions.len(),
                self.compact_xrefs.len(),
                self.strings.len()
            ),
        );
        Ok(())
    }

    pub fn load(
        &mut self,
        path: &Path,
        raw_arch: Option<Arch>,
        raw_base: Option<u64>,
        apk_entry: Option<&str>,
    ) -> Result<()> {
        self.load_with_progress(path, raw_arch, raw_base, apk_entry, |_, _, _| {})
    }

    pub fn load_with_progress<F>(
        &mut self,
        path: &Path,
        raw_arch: Option<Arch>,
        raw_base: Option<u64>,
        apk_entry: Option<&str>,
        mut on_progress: F,
    ) -> Result<()>
    where
        F: FnMut(u8, &str, &str),
    {
        on_progress(5, "Parsing binary headers", &path.display().to_string());
        let mut loaded = load_binary(path, raw_arch, raw_base, apk_entry)?;
        self.overlay = UserOverlay::default();
        self.sym_names.clear();
        for s in &loaded.symbols {
            if s.addr > 0 {
                self.sym_names.insert(s.addr, s.demangled.clone());
            }
        }
        for i in &loaded.imports {
            if i.addr > 0 {
                self.sym_names
                    .entry(i.addr)
                    .or_insert_with(|| i.demangled.clone());
            }
        }
        for e in &loaded.exports {
            if e.addr > 0 {
                self.sym_names
                    .entry(e.addr)
                    .or_insert_with(|| e.demangled.clone());
            }
        }

        on_progress(
            12,
            "Indexing symbols",
            &format!("{} symbols mapped", self.sym_names.len()),
        );

        // Full-binary fast scan (100% of executable code on ARM64 with live %)
        let (scanned_funcs, compact_xrefs) = full_code_scan(&loaded, |pct, stage, detail| {
            on_progress(pct, stage, detail);
        });

        // Build unified sorted function table from symbols + full scan
        let mut func_map: BTreeMap<u64, FunctionInfo> = BTreeMap::new();
        for sym in &loaded.symbols {
            if sym.addr > 0 && sym.kind == "func" && loaded.is_va_executable(sym.addr) {
                let seg = loaded.segment_for_va(sym.addr);
                func_map.entry(sym.addr).or_insert_with(|| FunctionInfo {
                    addr: sym.addr,
                    end_addr: sym.addr.saturating_add(sym.size),
                    size: sym.size,
                    name: sym.name.clone(),
                    demangled: sym.demangled.clone(),
                    segment: seg,
                    block_count: 1,
                    insn_count: 0,
                    xref_in_count: 0,
                    xref_out_count: 0,
                    is_import: false,
                    is_auto: false,
                });
            }
        }
        for candidate in [loaded.info.entry_point, loaded.info.default_code_addr] {
            if candidate > 0 && loaded.is_va_executable(candidate) {
                let seg = loaded.segment_for_va(candidate);
                let name = if candidate == loaded.info.entry_point {
                    "_start"
                } else {
                    "entry_code"
                };
                func_map.entry(candidate).or_insert_with(|| FunctionInfo {
                    addr: candidate,
                    end_addr: candidate,
                    size: 0,
                    name: name.to_string(),
                    demangled: name.to_string(),
                    segment: seg,
                    block_count: 1,
                    insn_count: 0,
                    xref_in_count: 0,
                    xref_out_count: 0,
                    is_import: false,
                    is_auto: false,
                });
            }
        }
        if loaded.dex.is_some() {
            for f in discover_functions(&loaded, Some(&self.overlay)) {
                func_map.insert(f.addr, f);
            }
        } else {
            for addr in scanned_funcs {
                if loaded.is_va_executable(addr) {
                    let seg = loaded.segment_for_va(addr);
                    func_map.entry(addr).or_insert_with(|| FunctionInfo {
                        addr,
                        end_addr: addr,
                        size: 0,
                        name: format!("sub_{:x}", addr),
                        demangled: format!("sub_{:x}", addr),
                        segment: seg,
                        block_count: 1,
                        insn_count: 0,
                        xref_in_count: 0,
                        xref_out_count: 0,
                        is_import: false,
                        is_auto: true,
                    });
                }
            }
        }

        let mut funcs: Vec<FunctionInfo> = func_map.into_values().collect();
        for i in 0..funcs.len() {
            if funcs[i].size == 0 {
                let start = funcs[i].addr;
                let next_start = funcs
                    .get(i + 1)
                    .map(|f| f.addr)
                    .unwrap_or(start.saturating_add(0x400));
                let est = next_start.saturating_sub(start).min(0x4000);
                funcs[i].end_addr = start.saturating_add(est);
                funcs[i].size = est;
            }
            funcs[i].xref_in_count = count_xrefs_to(&compact_xrefs, funcs[i].addr);
        }

        self.functions = funcs;
        self.func_addrs = self.functions.iter().map(|f| f.addr).collect();
        self.func_sizes = self.functions.iter().map(|f| (f.addr, f.size)).collect();
        self.export_addrs = loaded
            .exports
            .iter()
            .filter(|e| e.addr > 0)
            .map(|e| e.addr)
            .collect();
        for f in &self.functions {
            self.sym_names
                .entry(f.addr)
                .or_insert_with(|| f.name.clone());
        }

        self.strings = extract_strings_with_progress(&loaded, 4, 100_000, |pct, stage, detail| {
            on_progress(pct, stage, detail);
        });
        on_progress(
            92,
            "Linking string & code XRefs",
            &format!("{} xrefs", compact_xrefs.len()),
        );
        count_string_xrefs_compact(&mut self.strings, &compact_xrefs);
        self.str_map = self
            .strings
            .iter()
            .map(|s| (s.addr, s.value.clone()))
            .collect();

        loaded.info.function_count = self.functions.len();
        loaded.info.string_count = self.strings.len();
        loaded.info.xref_count = compact_xrefs.len();

        self.compact_xrefs = compact_xrefs;
        self.bin = Some(loaded);
        on_progress(
            100,
            "Analysis complete",
            &format!(
                "{} funcs · {} xrefs · {} strings",
                self.functions.len(),
                self.compact_xrefs.len(),
                self.strings.len()
            ),
        );
        Ok(())
    }

    fn enrich_instructions(&self, insns: &mut [Instruction]) {
        let func_label_for = |addr: u64| -> String {
            let idx = self.functions.partition_point(|f| f.addr <= addr);
            if idx > 0 {
                let f = &self.functions[idx - 1];
                if addr >= f.addr && addr.saturating_sub(f.addr) < 0x10000 {
                    let off = addr - f.addr;
                    if off == 0 {
                        return f.name.clone();
                    }
                    return format!("{}+0x{:X}", f.name, off);
                }
            }
            format!("0x{:X}", addr)
        };

        for insn in insns.iter_mut() {
            let start = self.compact_xrefs.partition_point(|x| x.to < insn.addr);
            let end = self.compact_xrefs.partition_point(|x| x.to <= insn.addr);
            insn.xref_count = end.saturating_sub(start);
            if insn.xref_count > 0 {
                let mut has_jump = false;
                let mut inline = Vec::with_capacity(insn.xref_count.min(6));
                for cx in self.compact_xrefs[start..end].iter().take(6) {
                    let kind = match cx.kind {
                        0 => "p",
                        1 => {
                            has_jump = true;
                            "j"
                        }
                        _ => "r",
                    };
                    let dir = if cx.from < insn.addr { "up" } else { "down" };
                    inline.push(InlineXref {
                        addr: cx.from,
                        label: func_label_for(cx.from),
                        kind: kind.to_string(),
                        dir: dir.to_string(),
                    });
                }
                insn.inline_xrefs = inline;
                if has_jump && !insn.func_start {
                    insn.is_branch_target = true;
                }
            }
            if insn.func_start {
                insn.is_export = self.export_addrs.contains(&insn.addr);
                insn.func_size = self.func_sizes.get(&insn.addr).copied();
            }
        }
    }

    fn materialize_xrefs(&self, filter_addr: Option<u64>, limit: usize) -> Vec<Xref> {
        let func_name_for = |addr: u64| -> String {
            let idx = self.functions.partition_point(|f| f.addr <= addr);
            if idx > 0 {
                let f = &self.functions[idx - 1];
                if addr.saturating_sub(f.addr) < 0x10000 {
                    return f.name.clone();
                }
            }
            format!("0x{:x}", addr)
        };
        let to_xref = |cx: &CompactXref| -> Xref {
            let to_name = if let Some(s) = self.str_map.get(&cx.to) {
                format!("\"{}\"", s.chars().take(40).collect::<String>())
            } else {
                self.sym_names
                    .get(&cx.to)
                    .cloned()
                    .unwrap_or_else(|| format!("sub_{:x}", cx.to))
            };
            Xref {
                from_addr: cx.from,
                to_addr: cx.to,
                kind: if self.str_map.contains_key(&cx.to) {
                    crate::model::XrefKind::StringRef
                } else {
                    cx.kind_enum()
                },
                from_func: func_name_for(cx.from),
                to_name,
                preview: format!("0x{:x} -> 0x{:x}", cx.from, cx.to),
            }
        };

        let mut out = Vec::new();
        if let Some(target) = filter_addr {
            let s = self.compact_xrefs.partition_point(|x| x.to < target);
            let e = self.compact_xrefs.partition_point(|x| x.to <= target);
            for cx in self.compact_xrefs[s..e].iter().take(limit) {
                out.push(to_xref(cx));
            }
        } else {
            for cx in self.compact_xrefs.iter().take(limit) {
                out.push(to_xref(cx));
            }
        }
        out
    }

    pub fn hex_rows(&self, start_addr: u64, row_count: usize, width: usize) -> Vec<HexDumpRow> {
        let Some(bin) = &self.bin else {
            return Vec::new();
        };
        let row_w = width.clamp(4, 16);
        let patched: std::collections::BTreeSet<u64> = self
            .overlay
            .patches
            .iter()
            .flat_map(|p| {
                let len = (p.new_hex.len() / 2) as u64;
                p.addr..p.addr.saturating_add(len)
            })
            .collect();

        let mut rows = Vec::new();
        for r in 0..row_count.clamp(1, 256) {
            let addr = start_addr.saturating_add((r * row_w) as u64);
            let Some(slice) = bin.read_va(addr, row_w) else {
                break;
            };
            let mut hex_bytes = Vec::with_capacity(slice.len());
            let mut ascii = String::with_capacity(slice.len());
            let mut patched_offsets = Vec::new();
            for (idx, &b) in slice.iter().enumerate() {
                hex_bytes.push(format!("{:02X}", b));
                ascii.push(if (0x20..=0x7e).contains(&b) {
                    b as char
                } else {
                    '.'
                });
                if patched.contains(&addr.saturating_add(idx as u64)) {
                    patched_offsets.push(idx);
                }
            }
            rows.push(HexDumpRow {
                addr,
                hex_bytes,
                ascii,
                patched_offsets,
            });
        }
        rows
    }

    fn snap_func_start(&self, addr: u64) -> u64 {
        let idx = self.functions.partition_point(|f| f.addr <= addr);
        if idx > 0 {
            let f = &self.functions[idx - 1];
            if addr >= f.addr && addr < f.end_addr {
                return f.addr;
            }
        }
        addr
    }

    fn parse_addr_param(&self, raw: &str) -> Result<u64> {
        let trimmed = raw.trim();
        if let Some(off_s) = trimmed
            .strip_prefix("off:")
            .or_else(|| trimmed.strip_prefix("OFF:"))
        {
            let off = parse_hex_addr(off_s)?;
            let bin = self.require_bin()?;
            return Ok(bin.offset_to_va(off).unwrap_or(off));
        }
        parse_hex_addr(trimmed)
    }

    fn require_bin(&self) -> Result<&LoadedBinary> {
        self.bin
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("No binary loaded"))
    }

    fn require_bin_mut(&mut self) -> Result<&mut LoadedBinary> {
        self.bin
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("No binary loaded"))
    }

    fn resolve_func_name(&self, addr: u64) -> String {
        self.overlay
            .renames
            .get(&addr)
            .or_else(|| self.sym_names.get(&addr))
            .cloned()
            .unwrap_or_else(|| format!("sub_{:x}", addr))
    }

    #[allow(dead_code)]
    pub fn handle_rpc(&mut self, req: &RpcRequest) -> RpcResponse {
        self.handle_rpc_with_progress(req, |_, _, _| {})
    }

    pub fn handle_rpc_with_progress<F>(&mut self, req: &RpcRequest, on_progress: F) -> RpcResponse
    where
        F: FnMut(u8, &str, &str),
    {
        match self.dispatch(&req.method, &req.params, on_progress) {
            Ok(v) => RpcResponse::ok(req.id, v),
            Err(e) => RpcResponse::err(req.id, e.to_string()),
        }
    }

    fn dispatch<F>(&mut self, method: &str, params: &Value, on_progress: F) -> Result<Value>
    where
        F: FnMut(u8, &str, &str),
    {
        match method {
            "ping" => Ok(json!({
                "status": "ok",
                "version": env!("CARGO_PKG_VERSION"),
                "loaded": self.bin.is_some()
            })),
            "apk_list" => {
                let path = params
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("Missing path"))?;
                let entries = list_apk_entries(Path::new(path))?;
                Ok(serde_json::to_value(entries)?)
            }
            "load" => {
                let path = params
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("Missing path"))?;
                let raw_arch = params
                    .get("arch")
                    .and_then(|v| v.as_str())
                    .and_then(Arch::parse);
                let raw_base = params
                    .get("base")
                    .and_then(|v| v.as_str())
                    .and_then(|s| parse_hex_addr(s).ok());
                let apk_entry = params.get("apk_entry").and_then(|v| v.as_str());
                let auto_analyze = params
                    .get("auto_analyze")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                if auto_analyze {
                    self.load_with_progress(
                        Path::new(path),
                        raw_arch,
                        raw_base,
                        apk_entry,
                        on_progress,
                    )?;
                } else {
                    self.load_fast_only(
                        Path::new(path),
                        raw_arch,
                        raw_base,
                        apk_entry,
                        on_progress,
                    )?;
                }
                Ok(serde_json::to_value(&self.require_bin()?.info)?)
            }
            "run_analysis" => {
                self.run_full_analysis_on_loaded(on_progress)?;
                Ok(serde_json::to_value(&self.require_bin()?.info)?)
            }
            "dump_sdk" => {
                let bin = self.require_bin()?;
                let filter = params.get("filter").and_then(|v| v.as_str()).unwrap_or("");
                let out_dir = params
                    .get("out_dir")
                    .and_then(|v| v.as_str())
                    .map(Path::new);
                let res =
                    crate::sdk_dump::generate_sdk_dump(bin, &self.functions, filter, out_dir)?;
                Ok(serde_json::to_value(res)?)
            }
            "info" => Ok(serde_json::to_value(&self.require_bin()?.info)?),
            "segments" => Ok(serde_json::to_value(&self.require_bin()?.info.segments)?),
            "sections" => Ok(serde_json::to_value(&self.require_bin()?.info.sections)?),
            "functions" => {
                let q = params
                    .get("filter")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let offset = params.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let limit = params.get("limit").and_then(|v| v.as_u64()).unwrap_or(500) as usize;
                let list: Vec<_> = self
                    .functions
                    .iter()
                    .filter(|f| {
                        q.is_empty()
                            || f.name.to_ascii_lowercase().contains(&q)
                            || f.demangled.to_ascii_lowercase().contains(&q)
                            || format!("0x{:x}", f.addr).contains(&q)
                    })
                    .skip(offset)
                    .take(limit.clamp(1, 2000))
                    .cloned()
                    .collect();
                Ok(serde_json::to_value(list)?)
            }
            "strings" => {
                let q = params
                    .get("filter")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let offset = params.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let limit = params.get("limit").and_then(|v| v.as_u64()).unwrap_or(500) as usize;
                let list: Vec<_> = self
                    .strings
                    .iter()
                    .filter(|s| {
                        q.is_empty()
                            || s.value.to_ascii_lowercase().contains(&q)
                            || format!("0x{:x}", s.addr).contains(&q)
                    })
                    .skip(offset)
                    .take(limit.clamp(1, 2000))
                    .cloned()
                    .collect();
                Ok(serde_json::to_value(list)?)
            }
            "imports" => {
                let q = params
                    .get("filter")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let list: Vec<_> = self
                    .require_bin()?
                    .imports
                    .iter()
                    .filter(|i| {
                        q.is_empty()
                            || i.name.to_ascii_lowercase().contains(&q)
                            || i.demangled.to_ascii_lowercase().contains(&q)
                            || i.library.to_ascii_lowercase().contains(&q)
                    })
                    .take(1000)
                    .cloned()
                    .collect();
                Ok(serde_json::to_value(list)?)
            }
            "exports" => {
                let q = params
                    .get("filter")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let list: Vec<_> = self
                    .require_bin()?
                    .exports
                    .iter()
                    .filter(|e| {
                        q.is_empty()
                            || e.name.to_ascii_lowercase().contains(&q)
                            || e.demangled.to_ascii_lowercase().contains(&q)
                            || format!("0x{:x}", e.addr).contains(&q)
                    })
                    .take(1000)
                    .cloned()
                    .collect();
                Ok(serde_json::to_value(list)?)
            }
            "disasm" => {
                let bin = self.require_bin()?;
                let addr = params
                    .get("addr")
                    .and_then(|v| v.as_str())
                    .map(|s| self.parse_addr_param(s))
                    .transpose()?
                    .unwrap_or(bin.info.default_code_addr);
                let count = params.get("count").and_then(|v| v.as_u64()).unwrap_or(120) as usize;
                let func_mode = params
                    .get("func")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let mut insns = if func_mode {
                    disasm_function(
                        bin,
                        self.snap_func_start(addr),
                        count,
                        Some(&self.overlay),
                        &self.sym_names,
                    )?
                } else {
                    disasm_linear_enriched(
                        bin,
                        addr,
                        count,
                        Some(&self.overlay),
                        &self.sym_names,
                        &self.func_addrs,
                        &self.str_map,
                    )?
                };
                self.enrich_instructions(&mut insns);
                Ok(serde_json::to_value(insns)?)
            }
            "disasm_window" => {
                let bin = self.require_bin()?;
                let center = params
                    .get("addr")
                    .and_then(|v| v.as_str())
                    .map(|s| self.parse_addr_param(s))
                    .transpose()?
                    .unwrap_or(bin.info.default_code_addr);
                let before = params.get("before").and_then(|v| v.as_u64()).unwrap_or(60) as usize;
                let after = params.get("after").and_then(|v| v.as_u64()).unwrap_or(300) as usize;
                let step: u64 = match bin.info.arch {
                    Arch::Arm64
                    | Arch::Arm
                    | Arch::Mips32
                    | Arch::Mips64
                    | Arch::Riscv32
                    | Arch::Riscv64 => 4,
                    Arch::Thumb => 2,
                    _ => 1,
                };
                let min_addr = bin.info.base_addr;
                let mut start = center.saturating_sub((before as u64).saturating_mul(step));
                if step > 1 {
                    start &= !(step - 1);
                }
                if start < min_addr || bin.va_to_offset(start).is_none() {
                    start = center;
                }
                let mut insns = disasm_linear_enriched(
                    bin,
                    start,
                    (before + after).clamp(1, 1000),
                    Some(&self.overlay),
                    &self.sym_names,
                    &self.func_addrs,
                    &self.str_map,
                )?;
                self.enrich_instructions(&mut insns);
                Ok(serde_json::to_value(insns)?)
            }
            "cfg" => {
                let bin = self.require_bin()?;
                let raw_addr = params
                    .get("addr")
                    .and_then(|v| v.as_str())
                    .map(|s| self.parse_addr_param(s))
                    .transpose()?
                    .unwrap_or(bin.info.default_code_addr);
                let addr = self.snap_func_start(raw_addr);
                let fname = self.resolve_func_name(addr);
                let cfg = build_cfg(bin, addr, &fname, Some(&self.overlay), &self.sym_names)?;
                Ok(serde_json::to_value(cfg)?)
            }
            "callgraph" => {
                let bin = self.require_bin()?;
                let raw_addr = params
                    .get("addr")
                    .and_then(|v| v.as_str())
                    .map(|s| self.parse_addr_param(s))
                    .transpose()?
                    .unwrap_or(bin.info.default_code_addr);
                let addr = self.snap_func_start(raw_addr);
                let cg = build_call_graph(
                    bin,
                    addr,
                    &self.functions,
                    Some(&self.overlay),
                    &self.sym_names,
                )?;
                Ok(serde_json::to_value(cg)?)
            }
            "decompile" => {
                let bin = self.require_bin()?;
                let raw_addr = params
                    .get("addr")
                    .and_then(|v| v.as_str())
                    .map(|s| self.parse_addr_param(s))
                    .transpose()?
                    .unwrap_or(bin.info.default_code_addr);
                let addr = self.snap_func_start(raw_addr);
                let fname = self.resolve_func_name(addr);
                let dec = decompile_function(
                    bin,
                    addr,
                    &fname,
                    Some(&self.overlay),
                    &self.sym_names,
                    &self.strings,
                )?;
                Ok(serde_json::to_value(dec)?)
            }
            "resolve_addr" => {
                let raw = params
                    .get("addr")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("Missing addr"))?;
                let va = self.parse_addr_param(raw)?;
                Ok(json!({ "va": va }))
            }
            "xrefs" => {
                let addr = params
                    .get("addr")
                    .and_then(|v| v.as_str())
                    .map(|s| self.parse_addr_param(s))
                    .transpose()?;
                let q = params
                    .get("filter")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let mut list = self.materialize_xrefs(addr, if q.is_empty() { 400 } else { 2000 });
                if !q.is_empty() {
                    list.retain(|x| {
                        x.from_func.to_ascii_lowercase().contains(&q)
                            || x.to_name.to_ascii_lowercase().contains(&q)
                            || format!("0x{:x}", x.from_addr).contains(&q)
                            || format!("0x{:x}", x.to_addr).contains(&q)
                    });
                    list.truncate(400);
                }
                Ok(serde_json::to_value(list)?)
            }
            "hex" => {
                let bin = self.require_bin()?;
                let addr = params
                    .get("addr")
                    .and_then(|v| v.as_str())
                    .map(|s| self.parse_addr_param(s))
                    .transpose()?
                    .unwrap_or(bin.info.base_addr);
                let rows = params.get("rows").and_then(|v| v.as_u64()).unwrap_or(64) as usize;
                let width = params.get("width").and_then(|v| v.as_u64()).unwrap_or(16) as usize;
                Ok(serde_json::to_value(self.hex_rows(addr, rows, width))?)
            }
            "patch" => {
                let addr = parse_hex_addr(
                    params
                        .get("addr")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| anyhow::anyhow!("Missing addr"))?,
                )?;
                let note = params.get("note").and_then(|v| v.as_str()).unwrap_or("");
                let hex_bytes = if let Some(q) = params.get("quick").and_then(|v| v.as_str()) {
                    let arch = self.require_bin()?.info.arch;
                    quick_patch_bytes(arch, q)?.to_string()
                } else {
                    params
                        .get("hex")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| anyhow::anyhow!("Missing hex or quick"))?
                        .to_string()
                };
                let bin = self
                    .bin
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("No binary loaded"))?;
                let entry = apply_patch(bin, &mut self.overlay, addr, &hex_bytes, note)?;
                Ok(serde_json::to_value(entry)?)
            }
            "patches" => Ok(serde_json::to_value(&self.overlay.patches)?),
            "revert_patch" => {
                let all = params.get("all").and_then(|v| v.as_bool()).unwrap_or(false);
                let bin = self
                    .bin
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("No binary loaded"))?;
                if all {
                    revert_all_patches(bin, &mut self.overlay);
                } else {
                    let idx = params
                        .get("index")
                        .and_then(|v| v.as_u64())
                        .ok_or_else(|| anyhow::anyhow!("Missing index"))?
                        as usize;
                    revert_patch(bin, &mut self.overlay, idx)?;
                }
                Ok(serde_json::to_value(&self.overlay.patches)?)
            }
            "save_patched" => {
                let out = params
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("Missing path"))?;
                save_patched_binary(self.require_bin()?, Path::new(out))?;
                Ok(json!({ "saved": out }))
            }
            "rename" => {
                let addr = parse_hex_addr(
                    params
                        .get("addr")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| anyhow::anyhow!("Missing addr"))?,
                )?;
                let name = params
                    .get("name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("Missing name"))?
                    .to_string();
                self.overlay.renames.insert(addr, name.clone());
                self.sym_names.insert(addr, name.clone());
                for f in &mut self.functions {
                    if f.addr == addr {
                        f.name = name.clone();
                        f.demangled = name.clone();
                    }
                }
                Ok(json!({ "addr": addr, "name": name }))
            }
            "comment" => {
                let addr = parse_hex_addr(
                    params
                        .get("addr")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| anyhow::anyhow!("Missing addr"))?,
                )?;
                let text = params
                    .get("text")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let rep = params
                    .get("repeatable")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if rep {
                    self.overlay.repeatable_comments.insert(addr, text.clone());
                } else {
                    self.overlay.comments.insert(addr, text.clone());
                }
                Ok(json!({ "addr": addr, "text": text }))
            }
            "make_function" => {
                let addr = parse_hex_addr(
                    params
                        .get("addr")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| anyhow::anyhow!("Missing addr"))?,
                )?;
                if !self.overlay.forced_funcs.contains(&addr) {
                    self.overlay.forced_funcs.push(addr);
                }
                let bin = self.require_bin()?;
                self.functions = discover_functions(bin, Some(&self.overlay));
                Ok(serde_json::to_value(&self.functions)?)
            }
            "bookmarks" => Ok(serde_json::to_value(&self.overlay.bookmarks)?),
            "add_bookmark" => {
                let addr = parse_hex_addr(
                    params
                        .get("addr")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| anyhow::anyhow!("Missing addr"))?,
                )?;
                let label = params
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or("bookmark")
                    .to_string();
                let note = params
                    .get("note")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                self.overlay.bookmarks.push(Bookmark { addr, label, note });
                Ok(serde_json::to_value(&self.overlay.bookmarks)?)
            }
            "structs" => Ok(serde_json::to_value(&self.overlay.structs)?),
            "add_struct" => {
                let sd: StructDef = serde_json::from_value(
                    params
                        .get("struct")
                        .cloned()
                        .ok_or_else(|| anyhow::anyhow!("Missing struct"))?,
                )?;
                self.overlay.structs.push(sd);
                Ok(serde_json::to_value(&self.overlay.structs)?)
            }
            "search" => {
                let bin = self.require_bin()?;
                let mode = params
                    .get("mode")
                    .and_then(|v| v.as_str())
                    .unwrap_or("text");
                let query = params
                    .get("query")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("Missing query"))?;
                let hits = if mode == "aob" || mode == "hex" {
                    search_aob(bin, query, 100)?
                } else {
                    search_text(bin, query, 100)
                };
                Ok(serde_json::to_value(hits)?)
            }
            "sig_scan" => {
                let bin = self.require_bin()?;
                let sig_path = params
                    .get("sig_path")
                    .and_then(|v| v.as_str())
                    .map(Path::new);
                let hits = scan_signatures(bin, sig_path)?;
                Ok(serde_json::to_value(hits)?)
            }
            "script" => {
                let code = params
                    .get("code")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("Missing code"))?;
                let script_xrefs = self.materialize_xrefs(None, 5000);
                let bin = self
                    .bin
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("No binary loaded"))?;
                let res = run_script(
                    code,
                    bin,
                    &mut self.overlay,
                    &self.functions,
                    &script_xrefs,
                    &mut self.sym_names,
                );
                Ok(serde_json::to_value(res)?)
            }
            "save_db" => {
                let path = params
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("Missing path"))?;
                let sha = self.require_bin()?.info.sha256.clone();
                db::save_ridb(Path::new(path), &sha, &self.overlay)?;
                Ok(json!({ "saved": path }))
            }
            "load_db" => {
                let path = params
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("Missing path"))?;
                let (sha, ov) = db::load_ridb(Path::new(path))?;
                for (addr, name) in &ov.renames {
                    self.sym_names.insert(*addr, name.clone());
                }
                self.overlay = ov;
                Ok(
                    json!({ "sha256": sha, "renames": self.overlay.renames.len(), "comments": self.overlay.comments.len() }),
                )
            }
            "export_idc" => {
                let path = params
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("Missing path"))?;
                db::export_idc(Path::new(path), &self.overlay)?;
                Ok(json!({ "exported": path }))
            }
            "export_json" => {
                let path = params
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("Missing path"))?;
                db::export_json(Path::new(path), &self.overlay)?;
                Ok(json!({ "exported": path }))
            }
            "import_json" => {
                let path = params
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("Missing path"))?;
                let ov = db::import_json(Path::new(path))?;
                self.overlay = ov;
                Ok(json!({ "imported": path }))
            }
            "load_pdb" => {
                let path = params
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("Missing path"))?;
                let syms = crate::loader::pdb_loader::load_pdb_symbols(Path::new(path))?;
                let base = self.require_bin()?.info.base_addr;
                for s in &syms {
                    let va = base.saturating_add(s.addr);
                    self.sym_names.insert(va, s.demangled.clone());
                }
                Ok(json!({ "loaded_symbols": syms.len() }))
            }
            "gdb_connect" => {
                let ep = params
                    .get("endpoint")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("Missing endpoint host:port"))?;
                let mut client = GdbClient::connect(ep)?;
                let state = client.state();
                self.gdb = Some(client);
                Ok(serde_json::to_value(state)?)
            }
            "gdb_disconnect" => {
                self.gdb = None;
                Ok(serde_json::to_value(GdbState {
                    connected: false,
                    endpoint: String::new(),
                    stop_reason: "disconnected".to_string(),
                    registers: BTreeMap::new(),
                    breakpoints: Vec::new(),
                })?)
            }
            "gdb_cmd" => {
                let client = self
                    .gdb
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("GDB not connected"))?;
                let action = params
                    .get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("regs");
                match action {
                    "regs" => Ok(serde_json::to_value(client.state())?),
                    "step" => {
                        let _ = client.step()?;
                        Ok(serde_json::to_value(client.state())?)
                    }
                    "cont" => {
                        let _ = client.cont()?;
                        Ok(serde_json::to_value(client.state())?)
                    }
                    "set_bp" => {
                        let addr = parse_hex_addr(
                            params.get("addr").and_then(|v| v.as_str()).unwrap_or("0"),
                        )?;
                        client.set_bp(addr)?;
                        Ok(serde_json::to_value(client.state())?)
                    }
                    "del_bp" => {
                        let addr = parse_hex_addr(
                            params.get("addr").and_then(|v| v.as_str()).unwrap_or("0"),
                        )?;
                        client.del_bp(addr)?;
                        Ok(serde_json::to_value(client.state())?)
                    }
                    "read_mem" => {
                        let addr = parse_hex_addr(
                            params.get("addr").and_then(|v| v.as_str()).unwrap_or("0"),
                        )?;
                        let size =
                            params.get("size").and_then(|v| v.as_u64()).unwrap_or(64) as usize;
                        let hex_s = client.read_mem(addr, size)?;
                        Ok(json!({ "addr": addr, "hex": hex_s }))
                    }
                    "write_mem" => {
                        let addr = parse_hex_addr(
                            params.get("addr").and_then(|v| v.as_str()).unwrap_or("0"),
                        )?;
                        let hex_s = params.get("hex").and_then(|v| v.as_str()).unwrap_or("");
                        client.write_mem(addr, hex_s)?;
                        Ok(json!({ "ok": true }))
                    }
                    _ => bail!("Unknown GDB action: {}", action),
                }
            }
            "raw_read" => {
                let bin = self.require_bin_mut()?;
                let addr =
                    parse_hex_addr(params.get("addr").and_then(|v| v.as_str()).unwrap_or("0"))?;
                let len = params.get("len").and_then(|v| v.as_u64()).unwrap_or(64) as usize;
                let h = bin
                    .read_va(addr, len.min(4096))
                    .map(hex::encode)
                    .unwrap_or_default();
                Ok(json!({ "addr": addr, "hex": h }))
            }
            _ => bail!("Unknown RPC method: {}", method),
        }
    }
}

pub fn serve_stdio() -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut session = Session::new();

    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<RpcRequest>(trimmed) {
            Ok(req) => session.handle_rpc_with_progress(&req, |percent, stage, detail| {
                let ev = ProgressEvent {
                    progress: true,
                    percent,
                    stage: stage.to_string(),
                    detail: detail.to_string(),
                };
                if serde_json::to_writer(&mut out, &ev).is_ok() {
                    let _ = out.write_all(b"\n");
                    let _ = out.flush();
                }
            }),
            Err(e) => RpcResponse::err(0, format!("Invalid JSON-RPC request: {}", e)),
        };
        serde_json::to_writer(&mut out, &resp)?;
        out.write_all(b"\n")?;
        out.flush()?;
    }
    Ok(())
}
