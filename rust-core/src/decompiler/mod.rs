#![forbid(unsafe_code)]

use crate::analysis::cfg::build_cfg;
use crate::loader::LoadedBinary;
use crate::model::{
    Arch, DecompileLine, DecompileResult, EdgeKind, InsnKind, Instruction, StringItem, UserOverlay,
};
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};

fn arg_regs_for_arch(arch: Arch) -> &'static [&'static str] {
    match arch {
        Arch::Arm64 => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        Arch::Arm | Arch::Thumb => &["r0", "r1", "r2", "r3"],
        Arch::X86_64 => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        Arch::X86 => &["arg0", "arg1", "arg2", "arg3"],
        Arch::Riscv32 | Arch::Riscv64 => &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"],
        Arch::Mips32 | Arch::Mips64 => &["$a0", "$a1", "$a2", "$a3"],
        _ => &[],
    }
}

fn ret_reg_for_arch(arch: Arch) -> &'static str {
    match arch {
        Arch::Arm64 => "x0",
        Arch::Arm | Arch::Thumb => "r0",
        Arch::X86_64 => "rax",
        Arch::X86 => "eax",
        Arch::Riscv32 | Arch::Riscv64 => "a0",
        Arch::Mips32 | Arch::Mips64 => "$v0",
        _ => "v0",
    }
}

fn map_operand(op: &str, locals: &mut BTreeSet<String>) -> String {
    let t = op.trim();
    if let Some(inner) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let lower = inner.to_ascii_lowercase();
        if lower.contains("sp")
            || lower.contains("x29")
            || lower.contains("rbp")
            || lower.contains("ebp")
        {
            let var = sanitize_var_name(inner);
            locals.insert(format!("int64_t {};", var));
            return var;
        }
        return format!("*({})", inner);
    }
    t.strip_prefix('#').unwrap_or(t).to_string()
}

fn sanitize_var_name(expr: &str) -> String {
    let clean: String = expr
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let trimmed = clean.trim_matches('_');
    if trimmed.is_empty() {
        "var_local".to_string()
    } else {
        format!("var_{}", trimmed.to_ascii_lowercase())
    }
}

fn lift_arm64(
    insn: &Instruction,
    locals: &mut BTreeSet<String>,
    sym_names: &BTreeMap<u64, String>,
    str_map: &BTreeMap<u64, &str>,
) -> String {
    let m = insn.mnemonic.as_str();
    let ops: Vec<&str> = insn.op_str.split(',').map(|s| s.trim()).collect();

    match m {
        "nop" => "// nop".to_string(),
        "hint" => match ops.first().copied().unwrap_or("") {
            "#0x22" | "#0x24" | "#0x26" => "// bti".to_string(),
            "#0x19" | "#0x1d" => "// pac".to_string(),
            _ => format!("// hint {}", insn.op_str),
        },
        "ret" | "retaa" | "retab" => "return x0;".to_string(),
        "mov" | "movz" | "movk" if ops.len() >= 2 => {
            format!("{} = {};", ops[0], map_operand(ops[1], locals))
        }
        "add" if ops.len() >= 3 => {
            format!("{} = {} + {};", ops[0], ops[1], map_operand(ops[2], locals))
        }
        "sub" if ops.len() >= 3 => {
            format!("{} = {} - {};", ops[0], ops[1], map_operand(ops[2], locals))
        }
        "mul" if ops.len() >= 3 => {
            format!("{} = {} * {};", ops[0], ops[1], map_operand(ops[2], locals))
        }
        "udiv" | "sdiv" if ops.len() >= 3 => {
            format!("{} = {} / {};", ops[0], ops[1], map_operand(ops[2], locals))
        }
        "and" if ops.len() >= 3 => {
            format!("{} = {} & {};", ops[0], ops[1], map_operand(ops[2], locals))
        }
        "orr" if ops.len() >= 3 => {
            format!("{} = {} | {};", ops[0], ops[1], map_operand(ops[2], locals))
        }
        "eor" if ops.len() >= 3 => {
            format!("{} = {} ^ {};", ops[0], ops[1], map_operand(ops[2], locals))
        }
        "lsl" if ops.len() >= 3 => {
            format!(
                "{} = {} << {};",
                ops[0],
                ops[1],
                map_operand(ops[2], locals)
            )
        }
        "lsr" | "asr" if ops.len() >= 3 => {
            format!(
                "{} = {} >> {};",
                ops[0],
                ops[1],
                map_operand(ops[2], locals)
            )
        }
        "cmp" if ops.len() >= 2 => {
            format!(
                "flags = compare({}, {});",
                ops[0],
                map_operand(ops[1], locals)
            )
        }
        "adrp" if ops.len() >= 2 => {
            let val = ops[1].strip_prefix('#').unwrap_or(ops[1]);
            if let Some(hex_s) = val.strip_prefix("0x")
                && let Ok(addr) = u64::from_str_radix(hex_s, 16)
                && let Some(s) = str_map.get(&addr)
            {
                return format!(
                    "{} = \"{}\";",
                    ops[0],
                    s.chars().take(48).collect::<String>()
                );
            }
            format!("{} = page({});", ops[0], val)
        }
        "ldr" | "ldrb" | "ldrh" | "ldur" if ops.len() >= 2 => {
            let rhs = ops[1..].join(", ");
            format!("{} = {};", ops[0], map_operand(&rhs, locals))
        }
        "str" | "strb" | "strh" | "stur" if ops.len() >= 2 => {
            let rhs = ops[1..].join(", ");
            format!("{} = {};", map_operand(&rhs, locals), ops[0])
        }
        "stp" if ops.len() >= 3 => {
            let mem = ops[2..].join(", ");
            let var = map_operand(&mem, locals);
            format!("{} = {{ {}, {} }};", var, ops[0], ops[1])
        }
        "ldp" if ops.len() >= 3 => {
            let mem = ops[2..].join(", ");
            let var = map_operand(&mem, locals);
            format!("{{ {}, {} }} = {};", ops[0], ops[1], var)
        }
        "bl" => {
            let name = insn
                .target
                .and_then(|t| sym_names.get(&t))
                .cloned()
                .unwrap_or_else(|| ops.first().copied().unwrap_or("func").to_string());
            format!("x0 = {}(x0, x1, x2, x3);", name)
        }
        "blr" => format!(
            "x0 = (*{})(x0, x1, x2, x3);",
            ops.first().copied().unwrap_or("fn")
        ),
        "svc" => format!("syscall({});", ops.first().copied().unwrap_or("0")),
        "cbz" if ops.len() >= 2 => format!(
            "if ({} == 0) goto loc_{};",
            ops[0],
            ops[1].trim_start_matches('#')
        ),
        "cbnz" if ops.len() >= 2 => format!(
            "if ({} != 0) goto loc_{};",
            ops[0],
            ops[1].trim_start_matches('#')
        ),
        "b.eq" => format!("if (EQ) goto loc_{};", insn.op_str.trim_start_matches('#')),
        "b.ne" => format!("if (NE) goto loc_{};", insn.op_str.trim_start_matches('#')),
        "b.lt" | "b.lo" => format!("if (LT) goto loc_{};", insn.op_str.trim_start_matches('#')),
        "b.gt" | "b.hi" => format!("if (GT) goto loc_{};", insn.op_str.trim_start_matches('#')),
        "b.le" | "b.ls" => format!("if (LE) goto loc_{};", insn.op_str.trim_start_matches('#')),
        "b.ge" | "b.hs" => format!("if (GE) goto loc_{};", insn.op_str.trim_start_matches('#')),
        "b" => format!("goto loc_{};", insn.op_str.trim_start_matches('#')),
        _ => format!("/* {} {} */", insn.mnemonic, insn.op_str),
    }
}

fn lift_x86(
    insn: &Instruction,
    locals: &mut BTreeSet<String>,
    sym_names: &BTreeMap<u64, String>,
    is_64: bool,
) -> String {
    let m = insn.mnemonic.as_str();
    let ops: Vec<&str> = insn.op_str.split(',').map(|s| s.trim()).collect();
    let ret_r = if is_64 { "rax" } else { "eax" };

    match m {
        "nop" | "endbr64" | "endbr32" => "// nop".to_string(),
        "ret" | "retn" => format!("return {};", ret_r),
        "push" => format!("// push {}", insn.op_str),
        "pop" => format!("// pop {}", insn.op_str),
        "mov" | "movzx" | "movsx" | "movsxd" if ops.len() >= 2 => {
            format!(
                "{} = {};",
                map_operand(ops[0], locals),
                map_operand(ops[1], locals)
            )
        }
        "lea" if ops.len() >= 2 => {
            format!("{} = &{};", ops[0], map_operand(ops[1], locals))
        }
        "add" if ops.len() >= 2 => {
            format!(
                "{} += {};",
                map_operand(ops[0], locals),
                map_operand(ops[1], locals)
            )
        }
        "sub" if ops.len() >= 2 => {
            format!(
                "{} -= {};",
                map_operand(ops[0], locals),
                map_operand(ops[1], locals)
            )
        }
        "imul" if ops.len() == 2 => {
            format!(
                "{} *= {};",
                map_operand(ops[0], locals),
                map_operand(ops[1], locals)
            )
        }
        "xor" if ops.len() >= 2 && ops[0] == ops[1] => format!("{} = 0;", ops[0]),
        "xor" if ops.len() >= 2 => {
            format!(
                "{} ^= {};",
                map_operand(ops[0], locals),
                map_operand(ops[1], locals)
            )
        }
        "and" if ops.len() >= 2 => {
            format!(
                "{} &= {};",
                map_operand(ops[0], locals),
                map_operand(ops[1], locals)
            )
        }
        "or" if ops.len() >= 2 => {
            format!(
                "{} |= {};",
                map_operand(ops[0], locals),
                map_operand(ops[1], locals)
            )
        }
        "shl" if ops.len() >= 2 => {
            format!(
                "{} <<= {};",
                map_operand(ops[0], locals),
                map_operand(ops[1], locals)
            )
        }
        "shr" | "sar" if ops.len() >= 2 => {
            format!(
                "{} >>= {};",
                map_operand(ops[0], locals),
                map_operand(ops[1], locals)
            )
        }
        "cmp" | "test" if ops.len() >= 2 => {
            format!(
                "flags = {}({}, {});",
                m,
                map_operand(ops[0], locals),
                map_operand(ops[1], locals)
            )
        }
        "call" => {
            let name = insn
                .target
                .and_then(|t| sym_names.get(&t))
                .cloned()
                .unwrap_or_else(|| insn.op_str.clone());
            if is_64 {
                format!("rax = {}(rdi, rsi, rdx, rcx);", name)
            } else {
                format!("eax = {}();", name)
            }
        }
        "syscall" | "int" => format!("syscall({});", insn.op_str),
        "je" | "jz" => format!("if (EQ) goto loc_{};", insn.op_str),
        "jne" | "jnz" => format!("if (NE) goto loc_{};", insn.op_str),
        "jl" | "jb" => format!("if (LT) goto loc_{};", insn.op_str),
        "jg" | "ja" => format!("if (GT) goto loc_{};", insn.op_str),
        "jle" | "jbe" => format!("if (LE) goto loc_{};", insn.op_str),
        "jge" | "jae" => format!("if (GE) goto loc_{};", insn.op_str),
        "jmp" => format!("goto loc_{};", insn.op_str),
        _ => format!("/* {} {} */", insn.mnemonic, insn.op_str),
    }
}

fn lift_generic(
    insn: &Instruction,
    locals: &mut BTreeSet<String>,
    sym_names: &BTreeMap<u64, String>,
    ret_r: &str,
) -> String {
    let m = insn.mnemonic.as_str();
    let ops: Vec<&str> = insn.op_str.split(',').map(|s| s.trim()).collect();
    match insn.kind {
        InsnKind::Nop => "// nop".to_string(),
        InsnKind::Return => format!("return {};", ret_r),
        InsnKind::Call => {
            let name = insn
                .target
                .and_then(|t| sym_names.get(&t))
                .cloned()
                .unwrap_or_else(|| ops.last().copied().unwrap_or("func").to_string());
            format!("{} = {}();", ret_r, name)
        }
        InsnKind::Jump => format!("goto loc_{};", ops.last().copied().unwrap_or("0")),
        InsnKind::CondJump => format!("if (cond) goto loc_{};", ops.last().copied().unwrap_or("0")),
        InsnKind::Syscall => format!("syscall({});", insn.op_str),
        InsnKind::Load if ops.len() >= 2 => {
            format!("{} = {};", ops[0], map_operand(ops[1], locals))
        }
        InsnKind::Store if ops.len() >= 2 => {
            format!("{} = {};", map_operand(ops[1], locals), ops[0])
        }
        _ => {
            if (m == "mov" || m == "li" || m == "mv") && ops.len() >= 2 {
                format!("{} = {};", ops[0], map_operand(ops[1], locals))
            } else if (m == "add" || m == "addi" || m == "addiu") && ops.len() >= 3 {
                format!("{} = {} + {};", ops[0], ops[1], map_operand(ops[2], locals))
            } else if (m == "sub" || m == "subi") && ops.len() >= 3 {
                format!("{} = {} - {};", ops[0], ops[1], map_operand(ops[2], locals))
            } else {
                format!("/* {} {} */", insn.mnemonic, insn.op_str)
            }
        }
    }
}

pub fn decompile_function(
    bin: &LoadedBinary,
    func_addr: u64,
    func_name: &str,
    overlay: Option<&UserOverlay>,
    sym_names: &BTreeMap<u64, String>,
    strings: &[StringItem],
) -> Result<DecompileResult> {
    let cfg = build_cfg(bin, func_addr, func_name, overlay, sym_names)?;
    let str_map: BTreeMap<u64, &str> = strings.iter().map(|s| (s.addr, s.value.as_str())).collect();
    let arch = bin.info.arch;

    let fidelity = match arch {
        Arch::Arm64 | Arch::Arm | Arch::Thumb | Arch::X86_64 | Arch::X86 => "full-ir-lift",
        Arch::Riscv32 | Arch::Riscv64 | Arch::Mips32 | Arch::Mips64 => "basic-lift",
        Arch::Dalvik => "dalvik-pseudo",
        Arch::Unknown => "raw-comments",
    }
    .to_string();

    let display_name = overlay
        .and_then(|ov| ov.renames.get(&func_addr))
        .cloned()
        .unwrap_or_else(|| func_name.to_string());

    let arg_regs = arg_regs_for_arch(arch);
    let ret_r = ret_reg_for_arch(arch);

    // Detect used argument registers
    let mut used_args = Vec::new();
    for reg in arg_regs.iter().take(4) {
        let used = cfg
            .blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .any(|i| i.op_str.to_ascii_lowercase().contains(reg));
        if used {
            used_args.push(format!("int64_t {}", reg));
        }
    }

    let signature = format!(
        "int64_t {}({})",
        display_name,
        if used_args.is_empty() {
            "void".to_string()
        } else {
            used_args.join(", ")
        }
    );

    let mut locals: BTreeSet<String> = BTreeSet::new();
    let mut body_lines: Vec<(String, Option<u64>)> = Vec::new();
    let mut warnings = Vec::new();

    if cfg.blocks.is_empty() {
        warnings.push("No instructions decoded at target address".to_string());
    }

    // Track back-edges to mark simple loops
    let mut loop_headers = BTreeSet::new();
    for edge in &cfg.edges {
        if edge.to_block <= edge.from_block {
            loop_headers.insert(edge.to_block);
        }
    }

    for blk in &cfg.blocks {
        if loop_headers.contains(&blk.id) {
            body_lines.push((
                format!("    // loop header (block {})", blk.id),
                Some(blk.start_addr),
            ));
        }
        if blk.id > 0 || !cfg.edges.is_empty() {
            body_lines.push((format!("loc_0x{:x}:", blk.start_addr), Some(blk.start_addr)));
        }

        let has_cond_edge = cfg
            .edges
            .iter()
            .any(|e| e.from_block == blk.id && e.kind == EdgeKind::TrueBranch);

        for insn in &blk.instructions {
            let lifted = match arch {
                Arch::Arm64 => lift_arm64(insn, &mut locals, sym_names, &str_map),
                Arch::X86_64 => lift_x86(insn, &mut locals, sym_names, true),
                Arch::X86 => lift_x86(insn, &mut locals, sym_names, false),
                _ => lift_generic(insn, &mut locals, sym_names, ret_r),
            };
            let cmt = overlay
                .and_then(|ov| ov.comments.get(&insn.addr))
                .map(|c| format!("  // {}", c))
                .unwrap_or_default();
            body_lines.push((format!("    {}{}", lifted, cmt), Some(insn.addr)));
        }

        if has_cond_edge
            && let Some(true_e) = cfg
                .edges
                .iter()
                .find(|e| e.from_block == blk.id && e.kind == EdgeKind::TrueBranch)
            && let Some(target_blk) = cfg.blocks.get(true_e.to_block)
        {
            body_lines.push((
                format!("    // branch -> loc_0x{:x}", target_blk.start_addr),
                Some(target_blk.start_addr),
            ));
        }
    }

    let mut lines: Vec<DecompileLine> = Vec::new();
    let mut push = |text: String, addr: Option<u64>| {
        let no = lines.len() + 1;
        lines.push(DecompileLine {
            line_no: no,
            text,
            addr,
        });
    };

    push(
        format!(
            "// Function: {} @ 0x{:x} [{} | {}]",
            display_name,
            func_addr,
            arch.as_str(),
            fidelity
        ),
        Some(func_addr),
    );
    push(format!("{} {{", signature), Some(func_addr));
    for loc in &locals {
        push(format!("    {}", loc), None);
    }
    if !locals.is_empty() {
        push(String::new(), None);
    }
    for (txt, addr) in body_lines {
        push(txt, addr);
    }
    push("}".to_string(), None);

    let code = lines
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    Ok(DecompileResult {
        func_addr,
        func_name: display_name,
        arch,
        fidelity,
        signature,
        code,
        lines,
        locals: locals.into_iter().collect(),
        warnings,
    })
}
