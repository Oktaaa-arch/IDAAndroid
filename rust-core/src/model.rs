#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Arch {
    Arm64,
    Arm,
    Thumb,
    X86,
    X86_64,
    Riscv32,
    Riscv64,
    Mips32,
    Mips64,
    Dalvik,
    Unknown,
}

impl Arch {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "arm64" | "aarch64" => Some(Self::Arm64),
            "arm" | "arm32" => Some(Self::Arm),
            "thumb" => Some(Self::Thumb),
            "x86" | "i386" | "i686" => Some(Self::X86),
            "x86_64" | "x64" | "amd64" => Some(Self::X86_64),
            "riscv32" | "rv32" => Some(Self::Riscv32),
            "riscv64" | "rv64" => Some(Self::Riscv64),
            "mips" | "mips32" => Some(Self::Mips32),
            "mips64" => Some(Self::Mips64),
            "dalvik" | "dex" => Some(Self::Dalvik),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Arm64 => "arm64",
            Self::Arm => "arm",
            Self::Thumb => "thumb",
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
            Self::Riscv32 => "riscv32",
            Self::Riscv64 => "riscv64",
            Self::Mips32 => "mips32",
            Self::Mips64 => "mips64",
            Self::Dalvik => "dalvik",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BinaryFormat {
    Elf32,
    Elf64,
    Pe32,
    Pe64,
    MachO32,
    MachO64,
    Dex,
    Raw,
}

impl BinaryFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Elf32 => "elf32",
            Self::Elf64 => "elf64",
            Self::Pe32 => "pe32",
            Self::Pe64 => "pe64",
            Self::MachO32 => "macho32",
            Self::MachO64 => "macho64",
            Self::Dex => "dex",
            Self::Raw => "raw",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Segment {
    pub name: String,
    pub vaddr: u64,
    pub vsize: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub perms: String,
    pub entropy: f64,
    pub is_exec: bool,
    pub is_write: bool,
    pub is_read: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Section {
    pub name: String,
    pub vaddr: u64,
    pub size: u64,
    pub file_offset: u64,
    pub flags: String,
    pub entropy: f64,
    pub is_code: bool,
    pub is_data: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Symbol {
    pub name: String,
    pub demangled: String,
    pub addr: u64,
    pub size: u64,
    pub kind: String,
    pub section: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportItem {
    pub name: String,
    pub demangled: String,
    pub library: String,
    pub addr: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportItem {
    pub name: String,
    pub demangled: String,
    pub addr: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DwarfInfo {
    pub compile_units: Vec<String>,
    pub subprograms: Vec<DwarfSymbol>,
    pub line_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DwarfSymbol {
    pub name: String,
    pub addr: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NavBandSegment {
    pub name: String,
    pub vaddr: u64,
    pub size: u64,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressEvent {
    pub progress: bool,
    pub percent: u8,
    pub stage: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryInfo {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub format: BinaryFormat,
    pub arch: Arch,
    pub big_endian: bool,
    pub entry_point: u64,
    pub base_addr: u64,
    pub default_code_addr: u64,
    pub total_code_bytes: u64,
    pub bitness: u8,
    pub is_pie: bool,
    pub is_stripped: bool,
    pub nx_enabled: bool,
    pub canary_hint: bool,
    pub segments: Vec<Segment>,
    pub sections: Vec<Section>,
    pub nav_band: Vec<NavBandSegment>,
    pub libraries: Vec<String>,
    pub dwarf: DwarfInfo,
    pub function_count: usize,
    pub string_count: usize,
    pub import_count: usize,
    pub export_count: usize,
    pub xref_count: usize,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InsnKind {
    Normal,
    Call,
    Jump,
    CondJump,
    Return,
    Syscall,
    Load,
    Store,
    Nop,
    Data,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InlineXref {
    pub addr: u64,
    pub label: String,
    pub kind: String, // "p" call, "j" jump, "r" data/string
    pub dir: String,  // "up" | "down"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackVar {
    pub name: String,
    pub offset: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Instruction {
    pub addr: u64,
    pub file_offset: Option<u64>,
    pub section: String,
    pub bytes: String,
    pub mnemonic: String,
    pub op_str: String,
    pub size: usize,
    pub kind: InsnKind,
    pub target: Option<u64>,
    pub target_name: Option<String>,
    pub sp_delta: Option<i64>,
    pub comment: Option<String>,
    pub auto_comment: Option<String>,
    pub xref_count: usize,
    pub inline_xrefs: Vec<InlineXref>,
    pub label: Option<String>,
    pub func_start: bool,
    pub func_end: bool,
    pub func_size: Option<u64>,
    pub is_export: bool,
    pub is_branch_target: bool,
    pub stack_vars: Vec<StackVar>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionInfo {
    pub addr: u64,
    pub end_addr: u64,
    pub size: u64,
    pub name: String,
    pub demangled: String,
    pub segment: String,
    pub block_count: usize,
    pub insn_count: usize,
    pub xref_in_count: usize,
    pub xref_out_count: usize,
    pub is_import: bool,
    pub is_auto: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasicBlock {
    pub id: usize,
    pub start_addr: u64,
    pub end_addr: u64,
    pub instructions: Vec<Instruction>,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    pub layer: usize,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    TrueBranch,
    FalseBranch,
    Unconditional,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfgEdge {
    pub from_block: usize,
    pub to_block: usize,
    pub kind: EdgeKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfgGraph {
    pub func_addr: u64,
    pub func_name: String,
    pub blocks: Vec<BasicBlock>,
    pub edges: Vec<CfgEdge>,
    pub total_width: f32,
    pub total_height: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallGraphNode {
    pub addr: u64,
    pub name: String,
    pub x: f32,
    pub y: f32,
    pub is_root: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallGraphEdge {
    pub from_addr: u64,
    pub to_addr: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallGraph {
    pub root_addr: u64,
    pub nodes: Vec<CallGraphNode>,
    pub edges: Vec<CallGraphEdge>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum XrefKind {
    Call,
    Jump,
    DataRef,
    StringRef,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Xref {
    pub from_addr: u64,
    pub to_addr: u64,
    pub kind: XrefKind,
    pub from_func: String,
    pub to_name: String,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringItem {
    pub addr: u64,
    pub file_offset: u64,
    pub value: String,
    pub encoding: String,
    pub section: String,
    pub xref_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchEntry {
    pub addr: u64,
    pub file_offset: u64,
    pub orig_hex: String,
    pub new_hex: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bookmark {
    pub addr: u64,
    pub label: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructField {
    pub name: String,
    pub field_type: String,
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructDef {
    pub name: String,
    pub is_enum: bool,
    pub fields: Vec<StructField>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecompileLine {
    pub line_no: usize,
    pub text: String,
    pub addr: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecompileResult {
    pub func_addr: u64,
    pub func_name: String,
    pub arch: Arch,
    pub fidelity: String,
    pub signature: String,
    pub code: String,
    pub lines: Vec<DecompileLine>,
    pub locals: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub addr: u64,
    pub file_offset: u64,
    pub section: String,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureMatch {
    pub name: String,
    pub addr: u64,
    pub source: String,
    pub pattern: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HexDumpRow {
    pub addr: u64,
    pub hex_bytes: Vec<String>,
    pub ascii: String,
    pub patched_offsets: Vec<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptResult {
    pub output: Vec<String>,
    pub modified: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApkEntry {
    pub name: String,
    pub size: u64,
    pub compressed_size: u64,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GdbState {
    pub connected: bool,
    pub endpoint: String,
    pub stop_reason: String,
    pub registers: BTreeMap<String, String>,
    pub breakpoints: Vec<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserOverlay {
    pub renames: BTreeMap<u64, String>,
    pub comments: BTreeMap<u64, String>,
    pub repeatable_comments: BTreeMap<u64, String>,
    pub bookmarks: Vec<Bookmark>,
    pub patches: Vec<PatchEntry>,
    pub structs: Vec<StructDef>,
    pub forced_code: Vec<u64>,
    pub forced_data: Vec<u64>,
    pub forced_funcs: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcRequest {
    pub id: u64,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcResponse {
    pub id: u64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl RpcResponse {
    pub fn ok(id: u64, value: serde_json::Value) -> Self {
        Self {
            id,
            ok: true,
            result: Some(value),
            error: None,
        }
    }

    pub fn err(id: u64, msg: impl Into<String>) -> Self {
        Self {
            id,
            ok: false,
            result: None,
            error: Some(msg.into()),
        }
    }
}

pub fn parse_hex_addr(s: &str) -> anyhow::Result<u64> {
    let trimmed = s.trim();
    if let Some(rest) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        Ok(u64::from_str_radix(rest, 16)?)
    } else if trimmed.chars().all(|c| c.is_ascii_hexdigit())
        && trimmed.chars().any(|c| matches!(c, 'a'..='f' | 'A'..='F'))
    {
        Ok(u64::from_str_radix(trimmed, 16)?)
    } else {
        Ok(trimmed.parse::<u64>()?)
    }
}
