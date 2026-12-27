#![forbid(unsafe_code)]

use crate::model::{BinaryInfo, InsnKind, Instruction};
use anyhow::{Result, bail};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct DexMethodCode {
    pub addr: u64,
    pub insns_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct DexData {
    pub strings: Vec<String>,
    pub methods: Vec<(String, String, u64)>, // (class, name, code_addr)
    pub method_codes: BTreeMap<u64, DexMethodCode>,
}

fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_uleb128(data: &[u8], pos: &mut usize) -> Option<u32> {
    let mut result = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let byte = *data.get(*pos)?;
        *pos += 1;
        result |= u32::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

fn read_mutf8(data: &[u8], off: usize) -> String {
    let mut pos = off;
    let _utf16_len = read_uleb128(data, &mut pos).unwrap_or(0);
    let start = pos;
    while pos < data.len() && data[pos] != 0 && (pos - start) < 4096 {
        pos += 1;
    }
    String::from_utf8_lossy(&data[start..pos]).into_owned()
}

pub fn is_dex(data: &[u8]) -> bool {
    data.len() >= 112 && &data[0..4] == b"dex\n" && data[7] == 0
}

pub fn parse_dex(data: &[u8]) -> Result<DexData> {
    if !is_dex(data) {
        bail!("Not a valid DEX file");
    }

    let string_ids_size = read_u32(data, 56).unwrap_or(0) as usize;
    let string_ids_off = read_u32(data, 60).unwrap_or(0) as usize;
    let type_ids_size = read_u32(data, 64).unwrap_or(0) as usize;
    let type_ids_off = read_u32(data, 68).unwrap_or(0) as usize;
    let method_ids_size = read_u32(data, 88).unwrap_or(0) as usize;
    let method_ids_off = read_u32(data, 92).unwrap_or(0) as usize;
    let class_defs_size = read_u32(data, 96).unwrap_or(0) as usize;
    let class_defs_off = read_u32(data, 100).unwrap_or(0) as usize;

    let mut strings = Vec::with_capacity(string_ids_size.min(100_000));
    for i in 0..string_ids_size.min(100_000) {
        if let Some(str_off) = read_u32(data, string_ids_off + i * 4) {
            strings.push(read_mutf8(data, str_off as usize));
        }
    }

    let mut types = Vec::with_capacity(type_ids_size.min(100_000));
    for i in 0..type_ids_size.min(100_000) {
        if let Some(desc_idx) = read_u32(data, type_ids_off + i * 4) {
            let name = strings
                .get(desc_idx as usize)
                .cloned()
                .unwrap_or_else(|| format!("T{}", desc_idx));
            types.push(name);
        }
    }

    let mut raw_methods: Vec<(String, String)> = Vec::with_capacity(method_ids_size.min(100_000));
    for i in 0..method_ids_size.min(100_000) {
        let base = method_ids_off + i * 8;
        let class_idx = read_u16(data, base).unwrap_or(0) as usize;
        let name_idx = read_u32(data, base + 4).unwrap_or(0) as usize;
        let cname = types
            .get(class_idx)
            .cloned()
            .unwrap_or_else(|| "LUnknown;".to_string());
        let mname = strings
            .get(name_idx)
            .cloned()
            .unwrap_or_else(|| format!("m_{}", i));
        raw_methods.push((cname, mname));
    }

    let mut methods = Vec::new();
    let mut method_codes = BTreeMap::new();

    for i in 0..class_defs_size.min(50_000) {
        let base = class_defs_off + i * 32;
        let class_idx = read_u32(data, base).unwrap_or(0) as usize;
        let class_data_off = read_u32(data, base + 24).unwrap_or(0) as usize;
        if class_data_off == 0 || class_data_off >= data.len() {
            continue;
        }
        let class_name = types
            .get(class_idx)
            .cloned()
            .unwrap_or_else(|| format!("LClass_{};", i));

        let mut pos = class_data_off;
        let static_fields = read_uleb128(data, &mut pos).unwrap_or(0);
        let instance_fields = read_uleb128(data, &mut pos).unwrap_or(0);
        let direct_methods = read_uleb128(data, &mut pos).unwrap_or(0);
        let virtual_methods = read_uleb128(data, &mut pos).unwrap_or(0);

        for _ in 0..(static_fields + instance_fields) {
            let _ = read_uleb128(data, &mut pos);
            let _ = read_uleb128(data, &mut pos);
        }

        for count in [direct_methods, virtual_methods] {
            let mut method_idx_acc = 0u32;
            for _ in 0..count {
                let diff = match read_uleb128(data, &mut pos) {
                    Some(v) => v,
                    None => break,
                };
                let _access_flags = read_uleb128(data, &mut pos).unwrap_or(0);
                let code_off = read_uleb128(data, &mut pos).unwrap_or(0) as usize;
                method_idx_acc = method_idx_acc.saturating_add(diff);

                let (cname, mname) = raw_methods
                    .get(method_idx_acc as usize)
                    .cloned()
                    .unwrap_or_else(|| (class_name.clone(), format!("method_{}", method_idx_acc)));

                if code_off != 0 && code_off + 16 <= data.len() {
                    let insns_size_u16 = read_u32(data, code_off + 12).unwrap_or(0) as usize;
                    let insns_off = code_off + 16;
                    let insns_byte_len = insns_size_u16.saturating_mul(2);
                    if insns_off + insns_byte_len <= data.len() {
                        let addr = insns_off as u64;
                        let full_name = format!("{}->{}", cname, mname);
                        methods.push((cname.clone(), full_name.clone(), addr));
                        method_codes.insert(
                            addr,
                            DexMethodCode {
                                addr,
                                insns_bytes: data[insns_off..insns_off + insns_byte_len].to_vec(),
                            },
                        );
                    }
                }
            }
        }
    }

    Ok(DexData {
        strings,
        methods,
        method_codes,
    })
}

pub fn dalvik_insn_info(op: u8) -> (&'static str, usize, InsnKind) {
    match op {
        0x00 => ("nop", 2, InsnKind::Nop),
        0x01 => ("move", 2, InsnKind::Normal),
        0x02 => ("move/from16", 4, InsnKind::Normal),
        0x04 => ("move-wide", 2, InsnKind::Normal),
        0x07 => ("move-object", 2, InsnKind::Normal),
        0x0a => ("move-result", 2, InsnKind::Normal),
        0x0c => ("move-result-object", 2, InsnKind::Normal),
        0x0e => ("return-void", 2, InsnKind::Return),
        0x0f => ("return", 2, InsnKind::Return),
        0x10 => ("return-wide", 2, InsnKind::Return),
        0x11 => ("return-object", 2, InsnKind::Return),
        0x12 => ("const/4", 2, InsnKind::Normal),
        0x13 => ("const/16", 4, InsnKind::Normal),
        0x14 => ("const", 6, InsnKind::Normal),
        0x1a => ("const-string", 4, InsnKind::Load),
        0x1b => ("const-string/jumbo", 6, InsnKind::Load),
        0x1c => ("const-class", 4, InsnKind::Load),
        0x22 => ("new-instance", 4, InsnKind::Normal),
        0x23 => ("new-array", 4, InsnKind::Normal),
        0x27 => ("throw", 2, InsnKind::Return),
        0x28 => ("goto", 2, InsnKind::Jump),
        0x29 => ("goto/16", 4, InsnKind::Jump),
        0x2a => ("goto/32", 6, InsnKind::Jump),
        0x32..=0x37 => ("if-cmp", 4, InsnKind::CondJump),
        0x38..=0x3d => ("if-z", 4, InsnKind::CondJump),
        0x44..=0x4a => ("aget", 4, InsnKind::Load),
        0x4b..=0x51 => ("aput", 4, InsnKind::Store),
        0x52..=0x58 => ("iget", 4, InsnKind::Load),
        0x59..=0x5f => ("iput", 4, InsnKind::Store),
        0x60..=0x66 => ("sget", 4, InsnKind::Load),
        0x67..=0x6d => ("sput", 4, InsnKind::Store),
        0x6e => ("invoke-virtual", 6, InsnKind::Call),
        0x6f => ("invoke-super", 6, InsnKind::Call),
        0x70 => ("invoke-direct", 6, InsnKind::Call),
        0x71 => ("invoke-static", 6, InsnKind::Call),
        0x72 => ("invoke-interface", 6, InsnKind::Call),
        0x74..=0x78 => ("invoke/range", 6, InsnKind::Call),
        0x90..=0xaf => ("binop", 4, InsnKind::Normal),
        0xb0..=0xcf => ("binop/2addr", 2, InsnKind::Normal),
        0xd0..=0xd7 => ("binop/lit16", 4, InsnKind::Normal),
        0xd8..=0xe2 => ("binop/lit8", 4, InsnKind::Normal),
        _ => ("op", 2, InsnKind::Normal),
    }
}

pub fn disasm_dalvik(
    data: &[u8],
    start_addr: u64,
    max_insns: usize,
    dex: Option<&DexData>,
) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = start_addr as usize;
    let end = data.len();

    while off < end && out.len() < max_insns {
        let op = data[off];
        let (mnemonic, size, kind) = dalvik_insn_info(op);
        let actual_size = size.min(end - off);
        let bytes = &data[off..off + actual_size];
        let mut op_str = String::new();
        let mut target = None;

        match op {
            0x12 => {
                let b1 = bytes.get(1).copied().unwrap_or(0);
                let v = b1 & 0x0f;
                let lit = ((b1 >> 4) as i8) << 4 >> 4;
                op_str = format!("v{}, #{}", v, lit);
            }
            0x1a => {
                let v = bytes.get(1).copied().unwrap_or(0);
                let idx = read_u16(bytes, 2).unwrap_or(0) as usize;
                let preview = dex
                    .and_then(|d| d.strings.get(idx))
                    .map(|s| format!("\"{}\"", s.chars().take(40).collect::<String>()))
                    .unwrap_or_else(|| format!("string@{}", idx));
                op_str = format!("v{}, {}", v, preview);
            }
            0x28 => {
                let delta = bytes.get(1).copied().unwrap_or(0) as i8 as i64 * 2;
                let t = (off as i64 + delta).max(0) as u64;
                target = Some(t);
                op_str = format!("0x{:x}", t);
            }
            0x29 => {
                let delta = read_u16(bytes, 2).unwrap_or(0) as i16 as i64 * 2;
                let t = (off as i64 + delta).max(0) as u64;
                target = Some(t);
                op_str = format!("0x{:x}", t);
            }
            0x32..=0x3d => {
                let regs = bytes.get(1).copied().unwrap_or(0);
                let delta = read_u16(bytes, 2).unwrap_or(0) as i16 as i64 * 2;
                let t = (off as i64 + delta).max(0) as u64;
                target = Some(t);
                if op <= 0x37 {
                    op_str = format!("v{}, v{}, 0x{:x}", regs & 0xf, regs >> 4, t);
                } else {
                    op_str = format!("v{}, 0x{:x}", regs, t);
                }
            }
            0x6e..=0x72 => {
                let idx = read_u16(bytes, 2).unwrap_or(0);
                op_str = format!("method@{}", idx);
            }
            _ => {
                if bytes.len() >= 2 {
                    op_str = format!("v{}", bytes[1] & 0x0f);
                }
            }
        }

        out.push(Instruction {
            addr: off as u64,
            file_offset: Some(off as u64),
            section: "classes.dex".to_string(),
            bytes: hex::encode(bytes),
            mnemonic: if mnemonic == "op" {
                format!("op_{:02x}", op)
            } else {
                mnemonic.to_string()
            },
            op_str,
            size: actual_size,
            kind,
            target,
            target_name: None,
            sp_delta: None,
            comment: None,
            auto_comment: None,
            xref_count: 0,
            inline_xrefs: Vec::new(),
            label: None,
            func_start: false,
            func_end: false,
            func_size: None,
            is_export: false,
            is_branch_target: false,
            stack_vars: Vec::new(),
        });

        off += actual_size.max(2);
    }

    out
}

pub fn populate_dex_info(info: &mut BinaryInfo, dex: &DexData) {
    info.entry_point = dex.methods.first().map(|m| m.2).unwrap_or(0);
    info.function_count = dex.methods.len();
    info.string_count = dex.strings.len();
}
