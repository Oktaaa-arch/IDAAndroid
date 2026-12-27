#![forbid(unsafe_code)]

use crate::disasm::{build_capstone, classify_insn};
use crate::loader::LoadedBinary;
use crate::model::{Arch, FunctionInfo, InsnKind, StringItem, Xref, XrefKind};
use std::collections::BTreeMap;

pub fn build_xrefs(
    bin: &LoadedBinary,
    functions: &[FunctionInfo],
    strings: &[StringItem],
    sym_names: &BTreeMap<u64, String>,
) -> Vec<Xref> {
    let mut out = Vec::new();
    if bin.info.arch == Arch::Dalvik {
        return out;
    }

    let str_map: BTreeMap<u64, &str> = strings.iter().map(|s| (s.addr, s.value.as_str())).collect();
    let func_name_for = |addr: u64| -> String {
        let idx = functions.partition_point(|f| f.addr <= addr);
        if idx > 0 {
            let f = &functions[idx - 1];
            if addr.saturating_sub(f.addr) < 0x10000 {
                return f.name.clone();
            }
        }
        format!("0x{:x}", addr)
    };

    let Ok(cs) = build_capstone(bin.info.arch, bin.info.big_endian) else {
        return out;
    };

    let mut page_regs: BTreeMap<String, u64> = BTreeMap::new();
    for sec in &bin.info.sections {
        if !sec.is_code || sec.size == 0 {
            continue;
        }
        // Scan up to 1 MB of code; center near default_code_addr if section is massive
        let max_scan = 1024 * 1024u64;
        let scan_start = if bin.info.default_code_addr >= sec.vaddr
            && bin.info.default_code_addr < sec.vaddr.saturating_add(sec.size)
            && sec.size > max_scan
        {
            bin.info
                .default_code_addr
                .saturating_sub(max_scan / 4)
                .max(sec.vaddr)
        } else {
            sec.vaddr
        };
        let scan_len = sec
            .vaddr
            .saturating_add(sec.size)
            .saturating_sub(scan_start)
            .min(max_scan) as usize;

        let Some(slice) = bin.read_va(scan_start, scan_len) else {
            continue;
        };
        let Ok(insns) = cs.disasm_count(slice, scan_start, 16384) else {
            continue;
        };
        for insn in insns.iter() {
            if out.len() >= 15_000 {
                return out;
            }
            let addr = insn.address();
            let m = insn.mnemonic().unwrap_or("");
            let ops = insn.op_str().unwrap_or("");
            let (kind, target) = classify_insn(bin.info.arch, m, ops);

            if matches!(kind, InsnKind::Call | InsnKind::Jump | InsnKind::CondJump)
                && let Some(t) = target
                && bin.va_to_offset(t).is_some()
            {
                let to_name = sym_names
                    .get(&t)
                    .cloned()
                    .unwrap_or_else(|| format!("sub_{:x}", t));
                out.push(Xref {
                    from_addr: addr,
                    to_addr: t,
                    kind: if kind == InsnKind::Call {
                        XrefKind::Call
                    } else {
                        XrefKind::Jump
                    },
                    from_func: func_name_for(addr),
                    to_name,
                    preview: format!("{} {}", m, ops),
                });
            }

            if bin.info.arch == Arch::Arm64 {
                if m == "adrp" {
                    let parts: Vec<&str> = ops.split(',').collect();
                    if parts.len() == 2 {
                        let reg = parts[0].trim().to_string();
                        if let Some(hex_s) = parts[1].trim().strip_prefix("#0x")
                            && let Ok(page) = u64::from_str_radix(hex_s, 16)
                        {
                            page_regs.insert(reg, page);
                        }
                    }
                } else if m == "add" || m == "ldr" {
                    let parts: Vec<&str> = ops.split(',').collect();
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
                                let target_va = page.saturating_add(off);
                                if let Some(s) = str_map.get(&target_va) {
                                    out.push(Xref {
                                        from_addr: addr,
                                        to_addr: target_va,
                                        kind: XrefKind::StringRef,
                                        from_func: func_name_for(addr),
                                        to_name: format!(
                                            "\"{}\"",
                                            s.chars().take(48).collect::<String>()
                                        ),
                                        preview: format!("{} {}", m, ops),
                                    });
                                } else if bin.va_to_offset(target_va).is_some() {
                                    out.push(Xref {
                                        from_addr: addr,
                                        to_addr: target_va,
                                        kind: XrefKind::DataRef,
                                        from_func: func_name_for(addr),
                                        to_name: sym_names
                                            .get(&target_va)
                                            .cloned()
                                            .unwrap_or_else(|| format!("unk_{:x}", target_va)),
                                        preview: format!("{} {}", m, ops),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    out
}
