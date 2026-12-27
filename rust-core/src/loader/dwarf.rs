#![forbid(unsafe_code)]

use crate::model::{DwarfInfo, DwarfSymbol};
use gimli::{EndianSlice, LittleEndian, Reader, SectionId};
use goblin::elf::Elf;
use std::collections::HashMap;

pub fn parse_elf_dwarf(data: &[u8], elf: &Elf<'_>) -> DwarfInfo {
    let mut section_map: HashMap<&str, &[u8]> = HashMap::new();
    for sh in &elf.section_headers {
        if let Some(name) = elf.shdr_strtab.get_at(sh.sh_name)
            && name.starts_with(".debug_")
        {
            let start = sh.sh_offset as usize;
            let end = start.saturating_add(sh.sh_size as usize).min(data.len());
            if start < end {
                section_map.insert(name, &data[start..end]);
            }
        }
    }

    if !section_map.contains_key(".debug_info") {
        return DwarfInfo {
            compile_units: Vec::new(),
            subprograms: Vec::new(),
            line_count: 0,
        };
    }

    let load_section = |id: SectionId| -> Result<EndianSlice<'_, LittleEndian>, gimli::Error> {
        let bytes = section_map.get(id.name()).copied().unwrap_or(&[]);
        Ok(EndianSlice::new(bytes, LittleEndian))
    };

    let Ok(dwarf) = gimli::Dwarf::load(load_section) else {
        return DwarfInfo {
            compile_units: Vec::new(),
            subprograms: Vec::new(),
            line_count: 0,
        };
    };

    let mut compile_units = Vec::new();
    let mut subprograms = Vec::new();
    let mut line_count = 0usize;

    let mut iter = dwarf.units();
    while let Ok(Some(header)) = iter.next() {
        let Ok(unit) = dwarf.unit(header) else {
            continue;
        };
        if let Some(ref lp) = unit.line_program {
            let mut rows = lp.clone().rows();
            while let Ok(Some(_)) = rows.next_row() {
                line_count += 1;
                if line_count > 100_000 {
                    break;
                }
            }
        }

        let mut entries = unit.entries();
        while let Ok(Some((_, entry))) = entries.next_dfs() {
            match entry.tag() {
                gimli::DW_TAG_compile_unit => {
                    if let Ok(Some(attr)) = entry.attr(gimli::DW_AT_name)
                        && let Ok(val) = dwarf.attr_string(&unit, attr.value())
                        && compile_units.len() < 128
                    {
                        compile_units.push(val.to_string_lossy().into_owned());
                    }
                }
                gimli::DW_TAG_subprogram => {
                    if subprograms.len() >= 2000 {
                        continue;
                    }
                    let name = entry
                        .attr(gimli::DW_AT_name)
                        .ok()
                        .flatten()
                        .and_then(|a| dwarf.attr_string(&unit, a.value()).ok())
                        .map(|s| s.to_string_lossy().into_owned());
                    let low_pc = entry
                        .attr(gimli::DW_AT_low_pc)
                        .ok()
                        .flatten()
                        .and_then(|a| {
                            a.udata_value().or_else(|| {
                                if let gimli::AttributeValue::Addr(v) = a.value() {
                                    Some(v)
                                } else {
                                    None
                                }
                            })
                        });
                    let size = entry
                        .attr(gimli::DW_AT_high_pc)
                        .ok()
                        .flatten()
                        .and_then(|a| match a.value() {
                            gimli::AttributeValue::Udata(s) => Some(s),
                            gimli::AttributeValue::Data4(s) => Some(u64::from(s)),
                            gimli::AttributeValue::Data8(s) => Some(s),
                            gimli::AttributeValue::Addr(hi) => {
                                low_pc.map(|lo| hi.saturating_sub(lo))
                            }
                            _ => None,
                        })
                        .unwrap_or(0);

                    if let (Some(n), Some(addr)) = (name, low_pc)
                        && addr > 0
                    {
                        subprograms.push(DwarfSymbol {
                            name: n,
                            addr,
                            size,
                        });
                    }
                }
                _ => {}
            }
        }
    }

    // Touch Reader trait to prevent warnings on some gimli builds
    let _ = EndianSlice::new(&[], LittleEndian).len();

    DwarfInfo {
        compile_units,
        subprograms,
        line_count,
    }
}
