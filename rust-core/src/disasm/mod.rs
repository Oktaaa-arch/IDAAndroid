#![forbid(unsafe_code)]

use crate::loader::LoadedBinary;
use crate::loader::dex::disasm_dalvik;
use crate::model::{Arch, FunctionInfo, InsnKind, Instruction, StackVar, UserOverlay};
use anyhow::{Result, anyhow};
use capstone::prelude::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub fn build_capstone(arch: Arch, big_endian: bool) -> Result<Capstone> {
    let endian = if big_endian {
        capstone::Endian::Big
    } else {
        capstone::Endian::Little
    };
    let cs = match arch {
        Arch::Arm64 => Capstone::new()
            .arm64()
            .mode(arch::arm64::ArchMode::Arm)
            .endian(endian)
            .detail(false)
            .build()
            .map_err(|e| anyhow!("capstone arm64 init failed: {e}"))?,
        Arch::Arm => Capstone::new()
            .arm()
            .mode(arch::arm::ArchMode::Arm)
            .endian(endian)
            .detail(false)
            .build()
            .map_err(|e| anyhow!("capstone arm init failed: {e}"))?,
        Arch::Thumb => Capstone::new()
            .arm()
            .mode(arch::arm::ArchMode::Thumb)
            .endian(endian)
            .detail(false)
            .build()
            .map_err(|e| anyhow!("capstone thumb init failed: {e}"))?,
        Arch::X86 => Capstone::new()
            .x86()
            .mode(arch::x86::ArchMode::Mode32)
            .syntax(arch::x86::ArchSyntax::Intel)
            .detail(false)
            .build()
            .map_err(|e| anyhow!("capstone x86 init failed: {e}"))?,
        Arch::X86_64 => Capstone::new()
            .x86()
            .mode(arch::x86::ArchMode::Mode64)
            .syntax(arch::x86::ArchSyntax::Intel)
            .detail(false)
            .build()
            .map_err(|e| anyhow!("capstone x86_64 init failed: {e}"))?,
        Arch::Riscv32 => Capstone::new()
            .riscv()
            .mode(arch::riscv::ArchMode::RiscV32)
            .detail(false)
            .build()
            .map_err(|e| anyhow!("capstone riscv32 init failed: {e}"))?,
        Arch::Riscv64 => Capstone::new()
            .riscv()
            .mode(arch::riscv::ArchMode::RiscV64)
            .detail(false)
            .build()
            .map_err(|e| anyhow!("capstone riscv64 init failed: {e}"))?,
        Arch::Mips32 => Capstone::new()
            .mips()
            .mode(arch::mips::ArchMode::Mips32)
            .endian(endian)
            .detail(false)
            .build()
            .map_err(|e| anyhow!("capstone mips32 init failed: {e}"))?,
        Arch::Mips64 => Capstone::new()
            .mips()
            .mode(arch::mips::ArchMode::Mips64)
            .endian(endian)
            .detail(false)
            .build()
            .map_err(|e| anyhow!("capstone mips64 init failed: {e}"))?,
        _ => return Err(anyhow!("Unsupported architecture for capstone: {:?}", arch)),
    };
    Ok(cs)
}

pub fn auto_comment_for(arch: Arch, mnemonic: &str) -> Option<&'static str> {
    let m = mnemonic.trim().to_ascii_lowercase();
    match arch {
        Arch::Arm64 => match m.as_str() {
            "stp" => Some("Store pair of registers"),
            "ldp" => Some("Load pair of registers"),
            "str" | "stur" => Some("Store register to memory"),
            "ldr" | "ldur" => Some("Load register from memory"),
            "strb" => Some("Store byte to memory"),
            "ldrb" => Some("Load byte (zero-extend)"),
            "mov" => Some("Copy register or immediate"),
            "movz" => Some("Move wide with zero"),
            "movk" => Some("Move wide keeping other bits"),
            "adrp" => Some("Load 4KB page address"),
            "adr" => Some("Compute PC-relative address"),
            "add" => Some("Add"),
            "sub" => Some("Subtract"),
            "cmp" => Some("Compare (update flags)"),
            "tst" => Some("Test bits (AND flags)"),
            "bl" => Some("Call subroutine"),
            "blr" => Some("Indirect call via register"),
            "b" => Some("Unconditional branch"),
            "br" => Some("Indirect branch via register"),
            "cbz" => Some("Branch if zero"),
            "cbnz" => Some("Branch if non-zero"),
            "tbz" => Some("Test bit and branch if zero"),
            "tbnz" => Some("Test bit and branch if non-zero"),
            "b.eq" => Some("Branch if equal"),
            "b.ne" => Some("Branch if not equal"),
            "b.lt" | "b.lo" => Some("Branch if less than"),
            "b.gt" | "b.hi" => Some("Branch if greater than"),
            "b.le" | "b.ls" => Some("Branch if less or equal"),
            "b.ge" | "b.hs" => Some("Branch if greater or equal"),
            "ret" | "retaa" | "retab" => Some("Return from subroutine"),
            "svc" => Some("Supervisor call (syscall)"),
            "hint" => Some("Branch target / PAC hint"),
            "nop" => Some("No operation"),
            "eor" => Some("Bitwise XOR"),
            "orr" => Some("Bitwise OR"),
            "and" => Some("Bitwise AND"),
            "lsl" => Some("Logical shift left"),
            "lsr" => Some("Logical shift right"),
            "asr" => Some("Arithmetic shift right"),
            "cset" => Some("Set register from condition"),
            "csel" => Some("Conditional select"),
            _ => None,
        },
        Arch::X86 | Arch::X86_64 => match m.as_str() {
            "push" => Some("Push onto stack"),
            "pop" => Some("Pop from stack"),
            "mov" => Some("Move value"),
            "lea" => Some("Load effective address"),
            "call" => Some("Call procedure"),
            "ret" | "retn" => Some("Return from procedure"),
            "jmp" => Some("Unconditional jump"),
            "je" | "jz" => Some("Jump if equal / zero"),
            "jne" | "jnz" => Some("Jump if not equal"),
            "cmp" => Some("Compare operands"),
            "test" => Some("Bitwise test"),
            "xor" => Some("Bitwise XOR"),
            "add" => Some("Add"),
            "sub" => Some("Subtract"),
            "syscall" => Some("System call"),
            "nop" => Some("No operation"),
            "endbr64" | "endbr32" => Some("Indirect branch tracking"),
            _ => None,
        },
        _ => match m.as_str() {
            "nop" => Some("No operation"),
            "ret" => Some("Return"),
            "call" | "jal" | "bl" => Some("Call subroutine"),
            "syscall" | "ecall" | "svc" => Some("System call"),
            _ => None,
        },
    }
}

pub fn classify_insn(arch: Arch, mnemonic: &str, op_str: &str) -> (InsnKind, Option<u64>) {
    let m = mnemonic.trim().to_ascii_lowercase();
    let target = parse_branch_target(op_str);

    match arch {
        Arch::Arm64 => {
            if m == "nop" {
                return (InsnKind::Nop, None);
            }
            if m == "ret" || m == "retaa" || m == "retab" || m == "eret" {
                return (InsnKind::Return, None);
            }
            if m == "bl" || m == "blr" || m == "blraa" || m == "blrab" {
                return (InsnKind::Call, if m == "bl" { target } else { None });
            }
            if m == "b" || m == "br" || m == "braa" {
                return (InsnKind::Jump, if m == "b" { target } else { None });
            }
            if m.starts_with("b.") || m == "cbz" || m == "cbnz" || m == "tbz" || m == "tbnz" {
                return (InsnKind::CondJump, target);
            }
            if m == "svc" || m == "hvc" || m == "smc" {
                return (InsnKind::Syscall, None);
            }
            if m.starts_with("ld") {
                return (InsnKind::Load, None);
            }
            if m.starts_with("st") {
                return (InsnKind::Store, None);
            }
            (InsnKind::Normal, None)
        }
        Arch::Arm | Arch::Thumb => {
            if m == "nop" {
                return (InsnKind::Nop, None);
            }
            if m == "bl" || m == "blx" {
                return (InsnKind::Call, target);
            }
            if m == "b" || m == "bx" || m == "b.w" {
                if op_str.trim().eq_ignore_ascii_case("lr") {
                    return (InsnKind::Return, None);
                }
                return (InsnKind::Jump, target);
            }
            if m == "pop" && op_str.to_ascii_lowercase().contains("pc") {
                return (InsnKind::Return, None);
            }
            if m.starts_with('b') && m.len() >= 3 && m.len() <= 5 {
                return (InsnKind::CondJump, target);
            }
            if m == "svc" || m == "swi" {
                return (InsnKind::Syscall, None);
            }
            if m.starts_with("ldr") || m.starts_with("ldm") {
                return (InsnKind::Load, None);
            }
            if m.starts_with("str") || m.starts_with("stm") {
                return (InsnKind::Store, None);
            }
            (InsnKind::Normal, None)
        }
        Arch::X86 | Arch::X86_64 => {
            if m == "nop" || m == "endbr64" || m == "endbr32" {
                return (InsnKind::Nop, None);
            }
            if m == "ret" || m == "retn" || m == "retf" {
                return (InsnKind::Return, None);
            }
            if m == "call" {
                return (InsnKind::Call, target);
            }
            if m == "jmp" {
                return (InsnKind::Jump, target);
            }
            if m.starts_with('j') || m == "loop" || m == "loope" || m == "loopne" {
                return (InsnKind::CondJump, target);
            }
            if m == "syscall" || m == "sysenter" || m == "int" {
                return (InsnKind::Syscall, None);
            }
            (InsnKind::Normal, None)
        }
        Arch::Riscv32 | Arch::Riscv64 => {
            if m == "nop" {
                return (InsnKind::Nop, None);
            }
            if m == "ret" || (m == "jalr" && op_str.contains("ra")) {
                return (InsnKind::Return, None);
            }
            if m == "call" || m == "jal" {
                return (InsnKind::Call, target);
            }
            if m == "j" || m == "jr" || m == "jalr" {
                return (InsnKind::Jump, target);
            }
            if m.starts_with('b') {
                return (InsnKind::CondJump, target);
            }
            if m == "ecall" {
                return (InsnKind::Syscall, None);
            }
            if m.starts_with('l') {
                return (InsnKind::Load, None);
            }
            if m.starts_with('s') {
                return (InsnKind::Store, None);
            }
            (InsnKind::Normal, None)
        }
        Arch::Mips32 | Arch::Mips64 => {
            if m == "nop" {
                return (InsnKind::Nop, None);
            }
            if m == "jr" && op_str.contains("$ra") {
                return (InsnKind::Return, None);
            }
            if m == "jal" || m == "jalr" || m == "bal" {
                return (InsnKind::Call, target);
            }
            if m == "j" || m == "b" || m == "jr" {
                return (InsnKind::Jump, target);
            }
            if m.starts_with('b') {
                return (InsnKind::CondJump, target);
            }
            if m == "syscall" {
                return (InsnKind::Syscall, None);
            }
            if m.starts_with('l') {
                return (InsnKind::Load, None);
            }
            if m.starts_with('s') {
                return (InsnKind::Store, None);
            }
            (InsnKind::Normal, None)
        }
        _ => (InsnKind::Normal, None),
    }
}

pub fn parse_branch_target(op_str: &str) -> Option<u64> {
    let last = op_str.rsplit(',').next().unwrap_or(op_str).trim();
    let tok = last.strip_prefix('#').unwrap_or(last).trim();
    if let Some(hex_part) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
        let clean = hex_part
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .collect::<String>();
        if !clean.is_empty() {
            return u64::from_str_radix(&clean, 16).ok();
        }
    }
    None
}

fn parse_signed_imm(tok: &str) -> Option<i64> {
    let t = tok
        .trim()
        .trim_start_matches('#')
        .trim_end_matches(']')
        .trim_end_matches('!');
    let (neg, rest) = if let Some(r) = t.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = t.strip_prefix('+') {
        (false, r)
    } else {
        (false, t)
    };
    let val = if let Some(h) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        i64::from_str_radix(h, 16).ok()?
    } else {
        rest.parse::<i64>().ok()?
    };
    Some(if neg { -val } else { val })
}

fn parse_sp_change(arch: Arch, mnemonic: &str, op_str: &str) -> i64 {
    let m = mnemonic.to_ascii_lowercase();
    let lower = op_str.to_ascii_lowercase();
    match arch {
        Arch::Arm64 => {
            if (m == "stp" || m == "str")
                && lower.contains("[sp,")
                && lower.contains("]!")
                && let Some(idx) = lower.rfind(',')
                && let Some(v) = parse_signed_imm(&lower[idx + 1..])
            {
                return v.abs();
            }
            if (((m == "ldp" || m == "ldr") && lower.contains("[sp],"))
                || (m == "add" && lower.starts_with("sp, sp,")))
                && let Some(idx) = lower.rfind(',')
                && let Some(v) = parse_signed_imm(&lower[idx + 1..])
            {
                return -v.abs();
            }
            if m == "sub"
                && lower.starts_with("sp, sp,")
                && let Some(idx) = lower.rfind(',')
                && let Some(v) = parse_signed_imm(&lower[idx + 1..])
            {
                return v.abs();
            }
            0
        }
        Arch::X86_64 => {
            if m == "push" {
                8
            } else if m == "pop" {
                -8
            } else if m == "sub" && lower.starts_with("rsp,") {
                lower
                    .rsplit(',')
                    .next()
                    .and_then(parse_signed_imm)
                    .unwrap_or(0)
            } else if m == "add" && lower.starts_with("rsp,") {
                -lower
                    .rsplit(',')
                    .next()
                    .and_then(parse_signed_imm)
                    .unwrap_or(0)
            } else {
                0
            }
        }
        Arch::X86 => {
            if m == "push" {
                4
            } else if m == "pop" {
                -4
            } else if m == "sub" && lower.starts_with("esp,") {
                lower
                    .rsplit(',')
                    .next()
                    .and_then(parse_signed_imm)
                    .unwrap_or(0)
            } else if m == "add" && lower.starts_with("esp,") {
                -lower
                    .rsplit(',')
                    .next()
                    .and_then(parse_signed_imm)
                    .unwrap_or(0)
            } else {
                0
            }
        }
        _ => 0,
    }
}

fn extract_stack_slot(op_str: &str) -> Option<StackVar> {
    let lower = op_str.to_ascii_lowercase();
    let start = lower.find('[')?;
    let end = lower[start..].find(']')? + start;
    let inner = &lower[start + 1..end];
    if !(inner.contains("sp")
        || inner.contains("x29")
        || inner.contains("rbp")
        || inner.contains("ebp"))
    {
        return None;
    }
    let off = if let Some((_, rhs)) = inner.split_once(',') {
        parse_signed_imm(rhs)?
    } else if let Some((_, rhs)) = inner.split_once('-') {
        -parse_signed_imm(rhs)?
    } else {
        return None;
    };
    if off == 0 {
        return None;
    }
    let abs = off.unsigned_abs();
    let name = if off < 0 {
        format!("var_{:X}", abs)
    } else {
        format!("arg_{:X}", abs)
    };
    Some(StackVar { name, offset: off })
}

fn data_step_for_arch(arch: Arch, addr: u64, available: usize) -> usize {
    let want = match arch {
        Arch::Arm64 | Arch::Arm | Arch::Mips32 | Arch::Mips64 | Arch::Riscv32 | Arch::Riscv64 => {
            if addr.is_multiple_of(4) && available >= 4 {
                4
            } else if addr.is_multiple_of(2) && available >= 2 {
                2
            } else {
                1
            }
        }
        Arch::Thumb if addr.is_multiple_of(2) && available >= 2 => 2,
        _ => 1,
    };
    want.min(available.max(1))
}

fn make_data_insn(bin: &LoadedBinary, addr: u64, big_endian: bool) -> Option<Instruction> {
    let avail = bin.read_va(addr, 4)?;
    let step = data_step_for_arch(bin.info.arch, addr, avail.len());
    let chunk = &avail[..step];
    let (mnem, op_str) = match step {
        4 => {
            let v = if big_endian {
                u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
            } else {
                u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
            };
            ("DCD", format!("0x{:08X}", v))
        }
        2 => {
            let v = if big_endian {
                u16::from_be_bytes([chunk[0], chunk[1]])
            } else {
                u16::from_le_bytes([chunk[0], chunk[1]])
            };
            ("DCW", format!("0x{:04X}", v))
        }
        _ => ("DB", format!("0x{:02X}", chunk[0])),
    };
    let ascii: String = chunk
        .iter()
        .map(|&b| {
            if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect();
    Some(Instruction {
        addr,
        file_offset: bin.va_to_offset(addr).map(|o| o as u64),
        section: bin.segment_for_va(addr),
        bytes: hex::encode(chunk),
        mnemonic: mnem.to_string(),
        op_str,
        size: step,
        kind: InsnKind::Data,
        target: None,
        target_name: None,
        sp_delta: None,
        comment: Some(format!("data \"{}\"", ascii)),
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
    })
}

pub fn disasm_linear(
    bin: &LoadedBinary,
    start_addr: u64,
    count: usize,
    overlay: Option<&UserOverlay>,
    sym_names: &BTreeMap<u64, String>,
) -> Result<Vec<Instruction>> {
    disasm_linear_enriched(
        bin,
        start_addr,
        count,
        overlay,
        sym_names,
        &BTreeSet::new(),
        &BTreeMap::new(),
    )
}

pub fn disasm_linear_enriched(
    bin: &LoadedBinary,
    start_addr: u64,
    count: usize,
    overlay: Option<&UserOverlay>,
    sym_names: &BTreeMap<u64, String>,
    func_addrs: &BTreeSet<u64>,
    str_map: &BTreeMap<u64, String>,
) -> Result<Vec<Instruction>> {
    let max_count = count.clamp(1, 2000);

    if bin.info.arch == Arch::Dalvik {
        let mut insns = disasm_dalvik(&bin.bytes, start_addr, max_count, bin.dex.as_ref());
        apply_overlay(
            &mut insns,
            overlay,
            sym_names,
            func_addrs,
            str_map,
            bin.info.arch,
        );
        return Ok(insns);
    }

    let cs = build_capstone(bin.info.arch, bin.info.big_endian)?;
    let mut out = Vec::with_capacity(max_count);
    let mut cur_addr = start_addr;
    let mut guard = 0usize;

    while out.len() < max_count && guard < max_count.saturating_mul(2).max(64) {
        guard += 1;
        let Some(slice) = bin.read_va(
            cur_addr,
            (max_count - out.len()).saturating_mul(16).min(16384),
        ) else {
            break;
        };
        let remaining = max_count - out.len();
        let decoded = cs.disasm_count(slice, cur_addr, remaining).ok();
        let mut emitted = 0usize;

        if let Some(raw) = decoded {
            for insn in raw.iter() {
                let mnemonic = insn.mnemonic().unwrap_or("").to_string();
                let op_str = insn.op_str().unwrap_or("").to_string();
                let (kind, target) = classify_insn(bin.info.arch, &mnemonic, &op_str);
                let addr = insn.address();
                let size = insn.bytes().len();
                out.push(Instruction {
                    addr,
                    file_offset: bin.va_to_offset(addr).map(|o| o as u64),
                    section: bin.segment_for_va(addr),
                    bytes: hex::encode(insn.bytes()),
                    auto_comment: auto_comment_for(bin.info.arch, &mnemonic).map(|s| s.to_string()),
                    mnemonic,
                    op_str,
                    size,
                    kind,
                    target,
                    target_name: None,
                    sp_delta: None,
                    comment: None,
                    xref_count: 0,
                    inline_xrefs: Vec::new(),
                    label: None,
                    func_start: func_addrs.contains(&addr),
                    func_end: false,
                    func_size: None,
                    is_export: false,
                    is_branch_target: false,
                    stack_vars: Vec::new(),
                });
                cur_addr = addr.saturating_add(size as u64);
                emitted += 1;
                if out.len() >= max_count {
                    break;
                }
            }
        }

        if emitted == 0 {
            let Some(data_insn) = make_data_insn(bin, cur_addr, bin.info.big_endian) else {
                break;
            };
            let step = data_insn.size as u64;
            out.push(data_insn);
            cur_addr = cur_addr.saturating_add(step.max(1));
        }
    }

    apply_overlay(
        &mut out,
        overlay,
        sym_names,
        func_addrs,
        str_map,
        bin.info.arch,
    );
    Ok(out)
}

fn apply_overlay(
    insns: &mut [Instruction],
    overlay: Option<&UserOverlay>,
    sym_names: &BTreeMap<u64, String>,
    func_addrs: &BTreeSet<u64>,
    str_map: &BTreeMap<u64, String>,
    arch: Arch,
) {
    let mut page_regs: BTreeMap<String, u64> = BTreeMap::new();
    let mut branch_targets: BTreeSet<u64> = BTreeSet::new();
    let mut sp_cur: i64 = 0;
    let mut cur_func_idx: Option<usize> = None;
    let mut cur_vars: BTreeMap<String, i64> = BTreeMap::new();

    for i in 0..insns.len() {
        let addr = insns[i].addr;
        if func_addrs.contains(&addr) || insns[i].func_start {
            // Commit collected stack vars to previous function start
            if let Some(fi) = cur_func_idx {
                insns[fi].stack_vars = cur_vars
                    .iter()
                    .take(8)
                    .map(|(n, &o)| StackVar {
                        name: n.clone(),
                        offset: o,
                    })
                    .collect();
            }
            insns[i].func_start = true;
            sp_cur = 0;
            cur_func_idx = Some(i);
            cur_vars.clear();
        }

        if let Some(var) = extract_stack_slot(&insns[i].op_str) {
            cur_vars.entry(var.name).or_insert(var.offset);
        }

        let delta = parse_sp_change(arch, &insns[i].mnemonic, &insns[i].op_str);
        if cur_func_idx.is_some() {
            insns[i].sp_delta = Some(sp_cur);
            sp_cur = sp_cur.saturating_add(delta).clamp(-0x10000, 0x10000);
        }

        if let Some(t) = insns[i].target {
            if matches!(insns[i].kind, InsnKind::Jump | InsnKind::CondJump) {
                branch_targets.insert(t);
            }
            if let Some(name) = sym_names.get(&t) {
                insns[i].target_name = Some(name.clone());
            }
        }

        if let Some(ov) = overlay {
            if let Some(name) = ov.renames.get(&addr) {
                insns[i].label = Some(name.clone());
            } else if let Some(name) = sym_names.get(&addr) {
                insns[i].label = Some(name.clone());
            }
            if let Some(cmt) = ov.comments.get(&addr) {
                insns[i].comment = Some(cmt.clone());
            } else if let Some(rcmt) = ov.repeatable_comments.get(&addr) {
                insns[i].comment = Some(rcmt.clone());
            }
        } else if let Some(name) = sym_names.get(&addr) {
            insns[i].label = Some(name.clone());
        }

        if insns[i].comment.is_none()
            && let Some(ref tname) = insns[i].target_name
        {
            insns[i].comment = Some(format!("-> {}", tname));
        }

        if arch == Arch::Arm64 {
            if insns[i].mnemonic == "adrp" {
                let parts: Vec<&str> = insns[i].op_str.split(',').collect();
                if parts.len() == 2
                    && let Some(hex_s) = parts[1].trim().strip_prefix("#0x")
                    && let Ok(page) = u64::from_str_radix(hex_s, 16)
                {
                    page_regs.insert(parts[0].trim().to_string(), page);
                }
            } else if insns[i].comment.is_none()
                && (insns[i].mnemonic == "add" || insns[i].mnemonic == "ldr")
            {
                let parts: Vec<&str> = insns[i].op_str.split(',').collect();
                if parts.len() >= 3 {
                    let src_reg = parts[1].trim().trim_start_matches('[');
                    if let Some(&page) = page_regs.get(src_reg) {
                        let imm_tok = parts[2]
                            .trim()
                            .trim_end_matches(']')
                            .trim_start_matches('#');
                        if let Some(hex_s) = imm_tok.strip_prefix("0x")
                            && let Ok(off) = u64::from_str_radix(hex_s, 16)
                        {
                            let va = page.saturating_add(off);
                            if let Some(s) = str_map.get(&va) {
                                let preview: String = s.chars().take(48).collect();
                                insns[i].comment = Some(format!("\"{}\"", preview));
                            } else if let Some(sym) = sym_names.get(&va) {
                                insns[i].comment = Some(format!("&{}", sym));
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(fi) = cur_func_idx {
        insns[fi].stack_vars = cur_vars
            .iter()
            .take(8)
            .map(|(n, &o)| StackVar {
                name: n.clone(),
                offset: o,
            })
            .collect();
    }

    for i in 0..insns.len() {
        if branch_targets.contains(&insns[i].addr) && !insns[i].func_start {
            insns[i].is_branch_target = true;
        }
        if insns[i].kind == InsnKind::Return
            && insns.get(i + 1).map(|n| n.func_start).unwrap_or(false)
        {
            insns[i].func_end = true;
        }
    }
}

pub fn disasm_function(
    bin: &LoadedBinary,
    func_addr: u64,
    max_insns: usize,
    overlay: Option<&UserOverlay>,
    sym_names: &BTreeMap<u64, String>,
) -> Result<Vec<Instruction>> {
    let empty_funcs = BTreeSet::new();
    let empty_strs = BTreeMap::new();
    if bin.info.arch == Arch::Dalvik {
        if let Some(dex) = &bin.dex
            && let Some(mc) = dex.method_codes.get(&func_addr)
        {
            let mut insns = disasm_dalvik(
                &bin.bytes,
                mc.addr,
                (mc.insns_bytes.len() / 2).min(max_insns).max(1),
                Some(dex),
            );
            apply_overlay(
                &mut insns,
                overlay,
                sym_names,
                &empty_funcs,
                &empty_strs,
                bin.info.arch,
            );
            return Ok(insns);
        }
        return disasm_linear(bin, func_addr, max_insns.min(200), overlay, sym_names);
    }

    let cs = build_capstone(bin.info.arch, bin.info.big_endian)?;
    let mut visited: BTreeMap<u64, Instruction> = BTreeMap::new();
    let mut queue = VecDeque::new();
    queue.push_back(func_addr);

    while let Some(mut addr) = queue.pop_front() {
        if visited.len() >= max_insns {
            break;
        }
        let mut steps = 0usize;
        while steps < 512 && visited.len() < max_insns {
            if visited.contains_key(&addr) {
                break;
            }
            let Some(slice) = bin.read_va(addr, 16) else {
                break;
            };
            let Ok(raw) = cs.disasm_count(slice, addr, 1) else {
                break;
            };
            let Some(insn) = raw.iter().next() else {
                break;
            };
            let mnemonic = insn.mnemonic().unwrap_or("").to_string();
            let op_str = insn.op_str().unwrap_or("").to_string();
            let size = insn.bytes().len();
            let (kind, target) = classify_insn(bin.info.arch, &mnemonic, &op_str);

            visited.insert(
                addr,
                Instruction {
                    addr,
                    file_offset: bin.va_to_offset(addr).map(|o| o as u64),
                    section: bin.segment_for_va(addr),
                    bytes: hex::encode(insn.bytes()),
                    auto_comment: auto_comment_for(bin.info.arch, &mnemonic).map(|s| s.to_string()),
                    mnemonic,
                    op_str,
                    size,
                    kind,
                    target,
                    target_name: None,
                    sp_delta: None,
                    comment: None,
                    xref_count: 0,
                    inline_xrefs: Vec::new(),
                    label: None,
                    func_start: addr == func_addr,
                    func_end: kind == InsnKind::Return,
                    func_size: None,
                    is_export: false,
                    is_branch_target: false,
                    stack_vars: Vec::new(),
                },
            );
            steps += 1;

            match kind {
                InsnKind::Return => break,
                InsnKind::Jump => {
                    if let Some(t) = target
                        && t >= func_addr.saturating_sub(0x4000)
                        && t <= func_addr.saturating_add(0x4000)
                        && bin.is_va_executable(t)
                    {
                        queue.push_back(t);
                    }
                    break;
                }
                InsnKind::CondJump => {
                    if let Some(t) = target
                        && t >= func_addr.saturating_sub(0x4000)
                        && t <= func_addr.saturating_add(0x4000)
                        && bin.is_va_executable(t)
                    {
                        queue.push_back(t);
                    }
                    addr = addr.saturating_add(size as u64);
                }
                _ => {
                    addr = addr.saturating_add(size as u64);
                }
            }
        }
    }

    let mut out: Vec<Instruction> = visited.into_values().collect();
    apply_overlay(
        &mut out,
        overlay,
        sym_names,
        &empty_funcs,
        &empty_strs,
        bin.info.arch,
    );
    Ok(out)
}

pub fn discover_functions(bin: &LoadedBinary, overlay: Option<&UserOverlay>) -> Vec<FunctionInfo> {
    let mut map: BTreeMap<u64, FunctionInfo> = BTreeMap::new();

    if let Some(dex) = &bin.dex {
        for (_cls, full, addr) in &dex.methods {
            let size = dex
                .method_codes
                .get(addr)
                .map(|m| m.insns_bytes.len() as u64)
                .unwrap_or(0);
            map.insert(
                *addr,
                FunctionInfo {
                    addr: *addr,
                    end_addr: addr.saturating_add(size),
                    size,
                    name: full.clone(),
                    demangled: full.clone(),
                    segment: "classes.dex".to_string(),
                    block_count: 1,
                    insn_count: (size / 2) as usize,
                    xref_in_count: 0,
                    xref_out_count: 0,
                    is_import: false,
                    is_auto: false,
                },
            );
        }
        return map.into_values().collect();
    }

    for sym in &bin.symbols {
        if sym.addr > 0 && sym.kind == "func" && bin.is_va_executable(sym.addr) {
            let seg = bin.segment_for_va(sym.addr);
            map.entry(sym.addr).or_insert_with(|| FunctionInfo {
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

    for candidate in [bin.info.entry_point, bin.info.default_code_addr] {
        if candidate > 0 && bin.is_va_executable(candidate) {
            let seg = bin.segment_for_va(candidate);
            let default_name = if candidate == bin.info.entry_point {
                "_start"
            } else {
                "entry_code"
            };
            map.entry(candidate).or_insert_with(|| FunctionInfo {
                addr: candidate,
                end_addr: candidate,
                size: 0,
                name: default_name.to_string(),
                demangled: default_name.to_string(),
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

    if let Some(ov) = overlay {
        for &fa in &ov.forced_funcs {
            let seg = bin.segment_for_va(fa);
            let name = ov
                .renames
                .get(&fa)
                .cloned()
                .unwrap_or_else(|| format!("sub_{:x}", fa));
            map.entry(fa).or_insert_with(|| FunctionInfo {
                addr: fa,
                end_addr: fa,
                size: 0,
                demangled: name.clone(),
                name,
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

    let mut auto_addrs = BTreeSet::new();
    let max_scan_bytes = 512 * 1024;
    if let Ok(cs) = build_capstone(bin.info.arch, bin.info.big_endian) {
        for sec in &bin.info.sections {
            if !sec.is_code || sec.size == 0 {
                continue;
            }
            let scan_len = (sec.size as usize).min(max_scan_bytes);
            if let Some(slice) = bin.read_va(sec.vaddr, scan_len)
                && let Ok(insns) = cs.disasm_count(slice, sec.vaddr, 8192)
            {
                for insn in insns.iter() {
                    let m = insn.mnemonic().unwrap_or("");
                    let ops = insn.op_str().unwrap_or("");
                    let (kind, target) = classify_insn(bin.info.arch, m, ops);
                    if kind == InsnKind::Call
                        && let Some(t) = target
                        && bin.is_va_executable(t)
                    {
                        auto_addrs.insert(t);
                    }
                    let is_prologue = match bin.info.arch {
                        Arch::Arm64 => m == "stp" && ops.contains("x29, x30"),
                        Arch::X86_64 => m == "endbr64" || (m == "push" && ops == "rbp"),
                        Arch::X86 => m == "push" && ops == "ebp",
                        _ => false,
                    };
                    if is_prologue {
                        auto_addrs.insert(insn.address());
                    }
                }
            }
            if auto_addrs.len() > 8000 {
                break;
            }
        }
    }

    for addr in auto_addrs {
        if map.len() >= 25_000 {
            break;
        }
        let seg = bin.segment_for_va(addr);
        map.entry(addr).or_insert_with(|| FunctionInfo {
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

    if let Some(ov) = overlay {
        for (addr, func) in map.iter_mut() {
            if let Some(rn) = ov.renames.get(addr) {
                func.name = rn.clone();
                func.demangled = rn.clone();
            }
        }
    }

    let mut funcs: Vec<FunctionInfo> = map.into_values().collect();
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
    }

    funcs
}
