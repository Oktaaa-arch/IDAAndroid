#![forbid(unsafe_code)]

use crate::disasm::{build_capstone, classify_insn};
use crate::loader::LoadedBinary;
use crate::model::{Arch, InsnKind, XrefKind};

/// Ultra-compact XRef record (24 bytes) so 1M+ XRefs across giant .so files stay well under RAM limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactXref {
    pub from: u64,
    pub to: u64,
    pub kind: u8, // 0=Call, 1=Jump, 2=DataRef, 3=StringRef
}

impl CompactXref {
    pub fn kind_enum(self) -> XrefKind {
        match self.kind {
            0 => XrefKind::Call,
            1 => XrefKind::Jump,
            3 => XrefKind::StringRef,
            _ => XrefKind::DataRef,
        }
    }
}

pub const MAX_XREFS: usize = 1_500_000;
pub const MAX_FUNCS: usize = 150_000;

/// Full-binary fast scanner with live percentage progress callbacks.
/// - ARM64: pure-Rust 32-bit word decoder + per-section bitset deduplication scanning 100% of every executable section (>100 MB/s).
/// - Other arches: chunked Capstone sweep with progress reporting.
pub fn full_code_scan<F>(bin: &LoadedBinary, mut on_progress: F) -> (Vec<u64>, Vec<CompactXref>)
where
    F: FnMut(u8, &str, &str),
{
    let mut func_addrs: Vec<u64> = Vec::with_capacity(16_384);
    let mut xrefs: Vec<CompactXref> = Vec::with_capacity(32_768);

    if bin.info.arch == Arch::Dalvik {
        return (func_addrs, xrefs);
    }

    let exec_secs: Vec<_> = bin
        .info
        .sections
        .iter()
        .filter(|s| s.is_code && s.size > 0)
        .cloned()
        .collect();

    if exec_secs.is_empty() {
        return (func_addrs, xrefs);
    }

    let total_bytes: u64 = exec_secs.iter().map(|s| s.size).sum::<u64>().max(1);
    let mut scanned_bytes: u64 = 0;

    if bin.info.arch == Arch::Arm64 && !bin.info.big_endian {
        let mut adrp_pages = [0u64; 32];
        let mut adrp_valid = [false; 32];
        let chunk_bytes: usize = 2 * 1024 * 1024;

        // Compact bitsets (1 bit per 4-byte slot) so duplicates never exhaust MAX_FUNCS early
        let mut sec_bitsets: Vec<(u64, u64, Vec<u64>)> = exec_secs
            .iter()
            .map(|s| {
                let slots = (s.size / 4) as usize + 1;
                let words = slots.div_ceil(64);
                (s.vaddr, s.vaddr.saturating_add(s.size), vec![0u64; words])
            })
            .collect();

        let mark_func = |va: u64, bitsets: &mut [(u64, u64, Vec<u64>)], out: &mut Vec<u64>| {
            if out.len() >= MAX_FUNCS {
                return;
            }
            for (sv, ev, bs) in bitsets.iter_mut() {
                if va >= *sv && va < *ev && (va - *sv).is_multiple_of(4) {
                    let bit = ((va - *sv) / 4) as usize;
                    let w = bit / 64;
                    let mask = 1u64 << (bit % 64);
                    if let Some(cell) = bs.get_mut(w)
                        && (*cell & mask) == 0
                    {
                        *cell |= mask;
                        out.push(va);
                    }
                    break;
                }
            }
        };

        for sec in &exec_secs {
            let start_off = sec.file_offset as usize;
            let end_off = start_off
                .saturating_add(sec.size as usize)
                .min(bin.bytes.len());
            let mut off = start_off;

            while off < end_off {
                let c_end = (off + chunk_bytes).min(end_off);
                let slice = &bin.bytes[off..c_end];
                let base_va = sec.vaddr.saturating_add((off - start_off) as u64);

                let words = slice.len() / 4;
                for i in 0..words {
                    let b = &slice[i * 4..i * 4 + 4];
                    let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                    let va = base_va.saturating_add((i * 4) as u64);

                    // BL imm26
                    if (w & 0xFC00_0000) == 0x9400_0000 {
                        let imm26 = (w & 0x03FF_FFFF) as i32;
                        let signed = ((imm26 << 6) >> 6) as i64;
                        let target = (va as i64).saturating_add(signed * 4) as u64;
                        if bin.is_va_executable(target) {
                            mark_func(target, &mut sec_bitsets, &mut func_addrs);
                            if xrefs.len() < MAX_XREFS {
                                xrefs.push(CompactXref {
                                    from: va,
                                    to: target,
                                    kind: 0,
                                });
                            }
                        }
                        continue;
                    }

                    // B imm26
                    if (w & 0xFC00_0000) == 0x1400_0000 {
                        if xrefs.len() < MAX_XREFS {
                            let imm26 = (w & 0x03FF_FFFF) as i32;
                            let signed = ((imm26 << 6) >> 6) as i64;
                            let target = (va as i64).saturating_add(signed * 4) as u64;
                            if bin.is_va_executable(target) {
                                xrefs.push(CompactXref {
                                    from: va,
                                    to: target,
                                    kind: 1,
                                });
                            }
                        }
                        continue;
                    }

                    // B.cond
                    if (w & 0xFF00_0010) == 0x5400_0000 {
                        if xrefs.len() < MAX_XREFS {
                            let imm19 = ((w >> 5) & 0x0007_FFFF) as i32;
                            let signed = ((imm19 << 13) >> 13) as i64;
                            let target = (va as i64).saturating_add(signed * 4) as u64;
                            if bin.is_va_executable(target) {
                                xrefs.push(CompactXref {
                                    from: va,
                                    to: target,
                                    kind: 1,
                                });
                            }
                        }
                        continue;
                    }

                    // CBZ / CBNZ
                    if (w & 0x7E00_0000) == 0x3400_0000 {
                        if xrefs.len() < MAX_XREFS {
                            let imm19 = ((w >> 5) & 0x0007_FFFF) as i32;
                            let signed = ((imm19 << 13) >> 13) as i64;
                            let target = (va as i64).saturating_add(signed * 4) as u64;
                            if bin.is_va_executable(target) {
                                xrefs.push(CompactXref {
                                    from: va,
                                    to: target,
                                    kind: 1,
                                });
                            }
                        }
                        continue;
                    }

                    // Prologues: STP x29, x30, [sp, #-imm]! / [sp, #imm] or BTI c / PACIASP
                    if (w & 0xFFC0_7FFF) == 0xA980_7BFD
                        || (w & 0xFFC0_7FFF) == 0xA900_7BFD
                        || w == 0xD503_245F
                        || w == 0xD503_233F
                    {
                        mark_func(va, &mut sec_bitsets, &mut func_addrs);
                        continue;
                    }

                    // ADRP Xd, #page
                    if (w & 0x9F00_0000) == 0x9000_0000 {
                        let rd = (w & 0x1F) as usize;
                        let immlo = ((w >> 29) & 0x3) as i64;
                        let immhi = ((w >> 5) & 0x0007_FFFF) as i64;
                        let imm21 = (immhi << 2) | immlo;
                        let signed = (imm21 << 43) >> 43;
                        let page = ((va & !0xFFF) as i64).saturating_add(signed << 12) as u64;
                        adrp_pages[rd] = page;
                        adrp_valid[rd] = true;
                        continue;
                    }

                    // ADD Xd, Xn, #imm12
                    if (w & 0xFFC0_0000) == 0x9100_0000 {
                        let rn = ((w >> 5) & 0x1F) as usize;
                        if adrp_valid[rn] {
                            let imm12 = ((w >> 10) & 0xFFF) as u64;
                            let target = adrp_pages[rn].saturating_add(imm12);
                            if xrefs.len() < MAX_XREFS && bin.va_to_offset(target).is_some() {
                                xrefs.push(CompactXref {
                                    from: va,
                                    to: target,
                                    kind: 2,
                                });
                            }
                            let rd = (w & 0x1F) as usize;
                            if rd == rn {
                                adrp_valid[rn] = false;
                            }
                        }
                    }
                }

                scanned_bytes = scanned_bytes.saturating_add((c_end - off) as u64);
                off = c_end;

                let frac = (scanned_bytes as f64 / total_bytes as f64).clamp(0.0, 1.0);
                let pct = 15 + (frac * 50.0) as u8;
                on_progress(
                    pct,
                    "Disassembling code sections",
                    &format!(
                        "{:.1} / {:.1} MB · {} unique funcs · {} xrefs",
                        scanned_bytes as f64 / (1024.0 * 1024.0),
                        total_bytes as f64 / (1024.0 * 1024.0),
                        func_addrs.len(),
                        xrefs.len()
                    ),
                );
            }
        }
    } else if let Ok(cs) = build_capstone(bin.info.arch, bin.info.big_endian) {
        let cap_per_sec = 4 * 1024 * 1024usize;
        let chunk_bytes = 128 * 1024usize;
        for sec in &exec_secs {
            let start_off = sec.file_offset as usize;
            let end_off = start_off
                .saturating_add((sec.size as usize).min(cap_per_sec))
                .min(bin.bytes.len());
            let mut off = start_off;
            while off < end_off {
                let c_end = (off + chunk_bytes).min(end_off);
                let base_va = sec.vaddr.saturating_add((off - start_off) as u64);
                if let Ok(insns) = cs.disasm_all(&bin.bytes[off..c_end], base_va) {
                    for insn in insns.iter() {
                        let m = insn.mnemonic().unwrap_or("");
                        let ops = insn.op_str().unwrap_or("");
                        let (kind, target) = classify_insn(bin.info.arch, m, ops);
                        if kind == InsnKind::Call
                            && let Some(t) = target
                            && bin.is_va_executable(t)
                        {
                            if func_addrs.len() < MAX_FUNCS {
                                func_addrs.push(t);
                            }
                            if xrefs.len() < MAX_XREFS {
                                xrefs.push(CompactXref {
                                    from: insn.address(),
                                    to: t,
                                    kind: 0,
                                });
                            }
                        } else if matches!(kind, InsnKind::Jump | InsnKind::CondJump)
                            && let Some(t) = target
                            && bin.is_va_executable(t)
                            && xrefs.len() < MAX_XREFS
                        {
                            xrefs.push(CompactXref {
                                from: insn.address(),
                                to: t,
                                kind: 1,
                            });
                        }
                        let is_prologue = match bin.info.arch {
                            Arch::X86_64 => m == "endbr64" || (m == "push" && ops == "rbp"),
                            Arch::X86 => m == "push" && ops == "ebp",
                            _ => false,
                        };
                        if is_prologue && func_addrs.len() < MAX_FUNCS {
                            func_addrs.push(insn.address());
                        }
                    }
                }
                scanned_bytes = scanned_bytes.saturating_add((c_end - off) as u64);
                off = c_end;
                let frac = (scanned_bytes as f64 / total_bytes as f64).clamp(0.0, 1.0);
                let pct = 15 + (frac * 50.0) as u8;
                on_progress(
                    pct,
                    "Disassembling code sections",
                    &format!(
                        "{:.1} / {:.1} MB · {} funcs · {} xrefs",
                        scanned_bytes as f64 / (1024.0 * 1024.0),
                        total_bytes as f64 / (1024.0 * 1024.0),
                        func_addrs.len(),
                        xrefs.len()
                    ),
                );
            }
        }
    }

    func_addrs.sort_unstable();
    func_addrs.dedup();
    xrefs.sort_unstable_by_key(|x| (x.to, x.from));
    xrefs.dedup_by_key(|x| (x.to, x.from));

    (func_addrs, xrefs)
}

pub fn count_xrefs_to(xrefs_by_to: &[CompactXref], addr: u64) -> usize {
    let start = xrefs_by_to.partition_point(|x| x.to < addr);
    let end = xrefs_by_to.partition_point(|x| x.to <= addr);
    end.saturating_sub(start)
}
