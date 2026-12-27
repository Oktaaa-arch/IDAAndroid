#![forbid(unsafe_code)]

use crate::analysis::fast_scan::CompactXref;
use crate::loader::LoadedBinary;
use crate::model::{StringItem, Xref, XrefKind};
use std::collections::{BTreeMap, BTreeSet};

fn scan_range_strings(
    bin: &LoadedBinary,
    start_off: usize,
    end_off: usize,
    min_l: usize,
    max_count: usize,
    items: &mut Vec<StringItem>,
    seen: &mut BTreeSet<u64>,
) {
    let data = &bin.bytes;
    let end = end_off.min(data.len());
    let mut i = start_off.min(end);
    while i < end && items.len() < max_count {
        if (0x20..=0x7e).contains(&data[i]) || data[i] == b'\t' {
            let start = i;
            while i < end && ((0x20..=0x7e).contains(&data[i]) || data[i] == b'\t') {
                i += 1;
            }
            if i - start >= min_l
                && i - start <= 512
                && let Ok(s) = std::str::from_utf8(&data[start..i])
            {
                let va = bin.offset_to_va(start as u64).unwrap_or(start as u64);
                if seen.insert(va) {
                    let section = bin.segment_for_va(va);
                    items.push(StringItem {
                        addr: va,
                        file_offset: start as u64,
                        value: s.to_string(),
                        encoding: "ascii".to_string(),
                        section,
                        xref_count: 0,
                    });
                }
            }
            continue;
        }
        i += 1;
    }
}

pub fn extract_strings(bin: &LoadedBinary, min_len: usize, max_count: usize) -> Vec<StringItem> {
    extract_strings_with_progress(bin, min_len, max_count, |_, _, _| {})
}

pub fn extract_strings_with_progress<F>(
    bin: &LoadedBinary,
    min_len: usize,
    max_count: usize,
    mut on_progress: F,
) -> Vec<StringItem>
where
    F: FnMut(u8, &str, &str),
{
    let min_l = min_len.max(4);
    let cap = max_count.max(4000);
    let mut items = Vec::new();
    let mut seen = BTreeSet::new();

    if let Some(dex) = &bin.dex {
        for (idx, s) in dex.strings.iter().enumerate() {
            if s.len() >= min_l && items.len() < cap {
                items.push(StringItem {
                    addr: idx as u64,
                    file_offset: idx as u64,
                    value: s.chars().take(160).collect(),
                    encoding: "mutf8".to_string(),
                    section: "string_ids".to_string(),
                    xref_count: 0,
                });
            }
        }
        on_progress(
            85,
            "Extracting strings",
            &format!("{} DEX strings", items.len()),
        );
        return items;
    }

    let mut data_secs: Vec<_> = bin
        .info
        .sections
        .iter()
        .filter(|s| s.is_data && s.size > 0)
        .collect();
    data_secs.sort_by_key(|s| match s.name.as_str() {
        ".rodata" | "__cstring" | ".rdata" => 0,
        ".data.rel.ro" | ".data" => 1,
        ".dynstr" | ".strtab" => 2,
        _ => 3,
    });

    let total_sec = data_secs.len().max(1);
    for (idx, sec) in data_secs.iter().enumerate() {
        if items.len() >= cap {
            break;
        }
        let start = sec.file_offset as usize;
        let end = start.saturating_add(sec.size as usize).min(bin.bytes.len());
        let capped_end = end.min(start.saturating_add(24 * 1024 * 1024));
        scan_range_strings(bin, start, capped_end, min_l, cap, &mut items, &mut seen);
        let pct = 65 + (((idx + 1) as f64 / total_sec as f64) * 18.0) as u8;
        on_progress(
            pct,
            "Extracting strings",
            &format!("{} · {} strings", sec.name, items.len()),
        );
    }

    if items.len() < 64 {
        let end = bin.bytes.len().min(4 * 1024 * 1024);
        scan_range_strings(bin, 0, end, min_l, cap, &mut items, &mut seen);
    }

    let limit = bin.bytes.len().min(1024 * 1024);
    let data = &bin.bytes;
    let mut j = 0usize;
    while j + 1 < limit && items.len() < cap {
        if (0x20..=0x7e).contains(&data[j]) && data[j + 1] == 0 {
            let start = j;
            let mut s = String::new();
            while j + 1 < limit && (0x20..=0x7e).contains(&data[j]) && data[j + 1] == 0 {
                s.push(data[j] as char);
                j += 2;
                if s.len() >= 256 {
                    break;
                }
            }
            if s.len() >= min_l {
                let va = bin.offset_to_va(start as u64).unwrap_or(start as u64);
                if seen.insert(va) {
                    let section = bin.segment_for_va(va);
                    items.push(StringItem {
                        addr: va,
                        file_offset: start as u64,
                        value: s,
                        encoding: "utf16le".to_string(),
                        section,
                        xref_count: 0,
                    });
                }
            }
            continue;
        }
        j += 2;
    }

    items.sort_by_key(|it| it.addr);
    on_progress(
        85,
        "Extracting strings",
        &format!("{} strings indexed", items.len()),
    );
    items
}

pub fn count_string_xrefs_compact(strings: &mut [StringItem], xrefs_by_to: &[CompactXref]) {
    for s in strings.iter_mut() {
        let start = xrefs_by_to.partition_point(|x| x.to < s.addr);
        let end = xrefs_by_to.partition_point(|x| x.to <= s.addr);
        s.xref_count = end.saturating_sub(start);
    }
}

#[allow(dead_code)]
pub fn count_string_xrefs(strings: &mut [StringItem], xrefs: &[Xref]) {
    let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
    for xr in xrefs {
        if matches!(xr.kind, XrefKind::StringRef | XrefKind::DataRef) {
            *counts.entry(xr.to_addr).or_insert(0) += 1;
        }
    }
    for s in strings.iter_mut() {
        if let Some(&c) = counts.get(&s.addr) {
            s.xref_count = c;
        }
    }
}
