#![forbid(unsafe_code)]

pub mod dex;
pub mod dwarf;
pub mod pdb_loader;

use crate::model::{
    ApkEntry, Arch, BinaryFormat, BinaryInfo, DwarfInfo, ExportItem, ImportItem, NavBandSegment,
    Section, Segment, Symbol,
};
use anyhow::{Context, Result, bail};
use goblin::Object;
use goblin::elf::header::{EM_386, EM_AARCH64, EM_ARM, EM_MIPS, EM_RISCV, EM_X86_64};
use goblin::mach::Mach;
use goblin::mach::cputype::{CPU_TYPE_ARM, CPU_TYPE_ARM64, CPU_TYPE_X86, CPU_TYPE_X86_64};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use zip::ZipArchive;

#[derive(Debug, Clone)]
pub struct LoadedBinary {
    pub info: BinaryInfo,
    pub bytes: Vec<u8>,
    pub orig_bytes: Vec<u8>,
    pub symbols: Vec<Symbol>,
    pub imports: Vec<ImportItem>,
    pub exports: Vec<ExportItem>,
    pub dex: Option<dex::DexData>,
}

impl LoadedBinary {
    pub fn va_to_offset(&self, va: u64) -> Option<usize> {
        if self.info.format == BinaryFormat::Raw || self.info.format == BinaryFormat::Dex {
            let rel = va.checked_sub(self.info.base_addr)? as usize;
            return if rel < self.bytes.len() {
                Some(rel)
            } else {
                None
            };
        }
        for seg in &self.info.segments {
            if seg.file_size > 0 && va >= seg.vaddr && va < seg.vaddr.saturating_add(seg.file_size)
            {
                let off = seg.file_offset.saturating_add(va - seg.vaddr) as usize;
                if off < self.bytes.len() {
                    return Some(off);
                }
            }
        }
        for sec in &self.info.sections {
            if sec.size > 0 && va >= sec.vaddr && va < sec.vaddr.saturating_add(sec.size) {
                let off = sec.file_offset.saturating_add(va - sec.vaddr) as usize;
                if off < self.bytes.len() {
                    return Some(off);
                }
            }
        }
        None
    }

    pub fn offset_to_va(&self, offset: u64) -> Option<u64> {
        if self.info.format == BinaryFormat::Raw || self.info.format == BinaryFormat::Dex {
            return Some(self.info.base_addr.saturating_add(offset));
        }
        for seg in &self.info.segments {
            if seg.file_size > 0
                && offset >= seg.file_offset
                && offset < seg.file_offset.saturating_add(seg.file_size)
            {
                return Some(seg.vaddr.saturating_add(offset - seg.file_offset));
            }
        }
        for sec in &self.info.sections {
            if sec.size > 0
                && offset >= sec.file_offset
                && offset < sec.file_offset.saturating_add(sec.size)
            {
                return Some(sec.vaddr.saturating_add(offset - sec.file_offset));
            }
        }
        None
    }

    pub fn read_va(&self, va: u64, len: usize) -> Option<&[u8]> {
        let off = self.va_to_offset(va)?;
        let end = off.saturating_add(len).min(self.bytes.len());
        if off < end {
            Some(&self.bytes[off..end])
        } else {
            None
        }
    }

    pub fn segment_for_va(&self, va: u64) -> String {
        for sec in &self.info.sections {
            if va >= sec.vaddr && va < sec.vaddr.saturating_add(sec.size) {
                return sec.name.clone();
            }
        }
        for seg in &self.info.segments {
            if va >= seg.vaddr && va < seg.vaddr.saturating_add(seg.vsize) {
                return seg.name.clone();
            }
        }
        "UNKNOWN".to_string()
    }

    pub fn is_va_executable(&self, va: u64) -> bool {
        if self.info.format == BinaryFormat::Raw || self.info.format == BinaryFormat::Dex {
            return self.va_to_offset(va).is_some();
        }
        if !self.info.sections.is_empty() {
            return self.info.sections.iter().any(|s| {
                s.is_code && s.size > 0 && va >= s.vaddr && va < s.vaddr.saturating_add(s.size)
            });
        }
        self.info.segments.iter().any(|s| {
            s.is_exec
                && s.file_size > 0
                && va >= s.vaddr
                && va < s.vaddr.saturating_add(s.file_size)
        })
    }
}

fn is_exec_addr(info: &BinaryInfo, va: u64) -> bool {
    if !info.sections.is_empty() {
        info.sections.iter().any(|s| {
            s.is_code && s.size > 0 && va >= s.vaddr && va < s.vaddr.saturating_add(s.size)
        })
    } else {
        info.segments.iter().any(|s| {
            s.is_exec
                && s.file_size > 0
                && va >= s.vaddr
                && va < s.vaddr.saturating_add(s.file_size)
        })
    }
}

pub fn compute_nav_band(info: &mut BinaryInfo) {
    let mut band = Vec::new();
    let mut code_total = 0u64;
    let mut secs: Vec<_> = info
        .sections
        .iter()
        .filter(|s| s.size > 0 && s.vaddr > 0)
        .collect();
    secs.sort_by_key(|s| s.vaddr);

    for s in secs {
        let kind = if s.name.contains("plt") {
            "plt"
        } else if s.is_code {
            code_total = code_total.saturating_add(s.size);
            "code"
        } else if s.name.contains("rodata")
            || s.name.contains("cstring")
            || s.name.contains("rdata")
        {
            "rodata"
        } else if s.is_data {
            "data"
        } else {
            "other"
        };
        if kind != "other" {
            band.push(NavBandSegment {
                name: s.name.clone(),
                vaddr: s.vaddr,
                size: s.size,
                kind: kind.to_string(),
            });
        }
    }
    if band.is_empty() {
        for seg in &info.segments {
            if seg.vsize > 0 {
                let kind = if seg.is_exec {
                    code_total = code_total.saturating_add(seg.vsize);
                    "code"
                } else {
                    "data"
                };
                band.push(NavBandSegment {
                    name: seg.name.clone(),
                    vaddr: seg.vaddr,
                    size: seg.vsize,
                    kind: kind.to_string(),
                });
            }
        }
    }
    info.nav_band = band;
    info.total_code_bytes = code_total;
}

pub fn compute_default_code_addr(info: &BinaryInfo, symbols: &[Symbol]) -> u64 {
    if info.entry_point > 0 && is_exec_addr(info, info.entry_point) {
        return info.entry_point;
    }
    for priority in ["JNI_OnLoad", "main", "android_main", "_start"] {
        if let Some(sym) = symbols.iter().find(|s| {
            s.name == priority && s.kind == "func" && s.addr > 0 && is_exec_addr(info, s.addr)
        }) {
            return sym.addr;
        }
    }
    if let Some(text) = info
        .sections
        .iter()
        .find(|s| s.name == ".text" && s.size > 0 && s.is_code)
    {
        return text.vaddr;
    }
    if let Some(sec) = info.sections.iter().find(|s| s.is_code && s.size > 0) {
        return sec.vaddr;
    }
    if let Some(seg) = info.segments.iter().find(|s| s.is_exec && s.file_size > 0) {
        return seg.vaddr;
    }
    info.base_addr
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    (ent * 1000.0).round() / 1000.0
}

pub fn demangle_symbol(name: &str) -> String {
    if name.starts_with("_R") || name.starts_with("_ZN") && name.contains("17h") {
        let d = rustc_demangle::demangle(name).to_string();
        if d != name {
            return d;
        }
    }
    if name.starts_with("_Z")
        && let Ok(sym) = cpp_demangle::Symbol::new(name)
    {
        return sym.to_string();
    }
    if let Some(rest) = name.strip_prefix("$s").or_else(|| name.strip_prefix("_T")) {
        return format!("swift::{}", rest);
    }
    name.to_string()
}

pub fn list_apk_entries(path: &Path) -> Result<Vec<ApkEntry>> {
    let f = File::open(path).with_context(|| format!("Failed to open APK/ZIP: {:?}", path))?;
    let mut archive = ZipArchive::new(f).context("Not a valid APK/ZIP archive")?;
    let mut entries = Vec::new();
    for i in 0..archive.len() {
        let entry = archive.by_index(i)?;
        let name = entry.name().to_string();
        let kind = if name.ends_with(".dex") {
            "dex"
        } else if name.ends_with(".so") {
            "native_lib"
        } else if name == "AndroidManifest.xml" {
            "manifest"
        } else {
            "other"
        };
        if kind != "other" {
            entries.push(ApkEntry {
                name,
                size: entry.size(),
                compressed_size: entry.compressed_size(),
                kind: kind.to_string(),
            });
        }
    }
    Ok(entries)
}

pub fn extract_apk_entry(apk_path: &Path, entry_name: &str) -> Result<Vec<u8>> {
    let f = File::open(apk_path)?;
    let mut archive = ZipArchive::new(f)?;
    let mut entry = archive
        .by_name(entry_name)
        .with_context(|| format!("Entry not found in APK: {}", entry_name))?;
    let mut buf = Vec::with_capacity(entry.size() as usize);
    entry.read_to_end(&mut buf)?;
    Ok(buf)
}

pub fn load_binary(
    path: &Path,
    raw_arch: Option<Arch>,
    raw_base: Option<u64>,
    apk_entry: Option<&str>,
) -> Result<LoadedBinary> {
    let (display_path, bytes) = if let Some(entry) = apk_entry {
        let b = extract_apk_entry(path, entry)?;
        (format!("{}!/{}", path.display(), entry), b)
    } else {
        let b = fs::read(path).with_context(|| format!("Cannot read binary: {:?}", path))?;
        (path.display().to_string(), b)
    };
    load_bytes(&display_path, bytes, raw_arch, raw_base)
}

pub fn load_bytes(
    display_path: &str,
    bytes: Vec<u8>,
    raw_arch: Option<Arch>,
    raw_base: Option<u64>,
) -> Result<LoadedBinary> {
    if bytes.is_empty() {
        bail!("Binary is empty");
    }

    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let sha256 = hex::encode(hasher.finalize());

    if let Some(arch) = raw_arch {
        return Ok(load_raw(
            display_path,
            sha256,
            bytes,
            arch,
            raw_base.unwrap_or(0),
        ));
    }

    if dex::is_dex(&bytes) {
        return load_dex(display_path, sha256, bytes);
    }

    if let Ok(obj) = Object::parse(&bytes) {
        match obj {
            Object::Elf(elf) => return Ok(load_elf(display_path, sha256, &bytes, &elf)),
            Object::PE(pe) => return Ok(load_pe(display_path, sha256, &bytes, &pe)),
            Object::Mach(Mach::Binary(macho)) => {
                return Ok(load_macho(display_path, sha256, &bytes, &macho, 0));
            }
            Object::Mach(Mach::Fat(fat)) => {
                let arches = fat.arches()?;
                if let Some(chosen) = arches
                    .iter()
                    .find(|a| a.cputype() == CPU_TYPE_ARM64)
                    .or_else(|| arches.first())
                {
                    let start = chosen.offset as usize;
                    let end = start.saturating_add(chosen.size as usize).min(bytes.len());
                    let slice = &bytes[start..end];
                    if let Ok(Object::Mach(Mach::Binary(macho))) = Object::parse(slice) {
                        return Ok(load_macho(display_path, sha256, slice, &macho, start));
                    }
                }
            }
            _ => {}
        }
    }

    Ok(load_raw(
        display_path,
        sha256,
        bytes,
        Arch::Arm64,
        raw_base.unwrap_or(0),
    ))
}

fn load_raw(
    path: &str,
    sha256: String,
    bytes: Vec<u8>,
    arch: Arch,
    base_addr: u64,
) -> LoadedBinary {
    let size = bytes.len() as u64;
    let entropy = shannon_entropy(&bytes);
    let bitness = match arch {
        Arch::Arm64 | Arch::X86_64 | Arch::Riscv64 | Arch::Mips64 => 64,
        _ => 32,
    };
    let mut info = BinaryInfo {
        path: path.to_string(),
        sha256,
        size,
        format: BinaryFormat::Raw,
        arch,
        big_endian: false,
        entry_point: base_addr,
        base_addr,
        default_code_addr: base_addr,
        total_code_bytes: size,
        bitness,
        is_pie: false,
        is_stripped: true,
        nx_enabled: false,
        canary_hint: false,
        segments: vec![Segment {
            name: "ROM".to_string(),
            vaddr: base_addr,
            vsize: size,
            file_offset: 0,
            file_size: size,
            perms: "rwx".to_string(),
            entropy,
            is_exec: true,
            is_write: true,
            is_read: true,
        }],
        sections: vec![Section {
            name: ".text".to_string(),
            vaddr: base_addr,
            size,
            file_offset: 0,
            flags: "ax".to_string(),
            entropy,
            is_code: true,
            is_data: false,
        }],
        nav_band: Vec::new(),
        libraries: Vec::new(),
        dwarf: DwarfInfo {
            compile_units: Vec::new(),
            subprograms: Vec::new(),
            line_count: 0,
        },
        function_count: 0,
        string_count: 0,
        import_count: 0,
        export_count: 0,
        xref_count: 0,
    };
    compute_nav_band(&mut info);
    LoadedBinary {
        orig_bytes: bytes.clone(),
        bytes,
        info,
        symbols: Vec::new(),
        imports: Vec::new(),
        exports: Vec::new(),
        dex: None,
    }
}

fn load_dex(path: &str, sha256: String, bytes: Vec<u8>) -> Result<LoadedBinary> {
    let dex_data = dex::parse_dex(&bytes)?;
    let size = bytes.len() as u64;
    let entropy = shannon_entropy(&bytes);

    let mut symbols = Vec::new();
    let mut exports = Vec::new();
    for (_cls, full, addr) in &dex_data.methods {
        symbols.push(Symbol {
            name: full.clone(),
            demangled: full.clone(),
            addr: *addr,
            size: 0,
            kind: "method".to_string(),
            section: "code".to_string(),
        });
        exports.push(ExportItem {
            name: full.clone(),
            demangled: full.clone(),
            addr: *addr,
            size: 0,
        });
    }

    let mut info = BinaryInfo {
        path: path.to_string(),
        sha256,
        size,
        format: BinaryFormat::Dex,
        arch: Arch::Dalvik,
        big_endian: false,
        entry_point: 0,
        base_addr: 0,
        default_code_addr: 0,
        total_code_bytes: size,
        bitness: 32,
        is_pie: false,
        is_stripped: false,
        nx_enabled: true,
        canary_hint: false,
        segments: vec![Segment {
            name: "DEX".to_string(),
            vaddr: 0,
            vsize: size,
            file_offset: 0,
            file_size: size,
            perms: "rx".to_string(),
            entropy,
            is_exec: true,
            is_write: false,
            is_read: true,
        }],
        sections: vec![Section {
            name: "classes.dex".to_string(),
            vaddr: 0,
            size,
            file_offset: 0,
            flags: "ax".to_string(),
            entropy,
            is_code: true,
            is_data: true,
        }],
        nav_band: Vec::new(),
        libraries: Vec::new(),
        dwarf: DwarfInfo {
            compile_units: Vec::new(),
            subprograms: Vec::new(),
            line_count: 0,
        },
        function_count: dex_data.methods.len(),
        string_count: dex_data.strings.len(),
        import_count: 0,
        export_count: exports.len(),
        xref_count: 0,
    };
    dex::populate_dex_info(&mut info, &dex_data);
    info.default_code_addr = info.entry_point;
    compute_nav_band(&mut info);

    Ok(LoadedBinary {
        orig_bytes: bytes.clone(),
        bytes,
        info,
        symbols,
        imports: Vec::new(),
        exports,
        dex: Some(dex_data),
    })
}

fn load_elf(path: &str, sha256: String, bytes: &[u8], elf: &goblin::elf::Elf<'_>) -> LoadedBinary {
    let arch = match elf.header.e_machine {
        EM_AARCH64 => Arch::Arm64,
        EM_ARM => Arch::Arm,
        EM_386 => Arch::X86,
        EM_X86_64 => Arch::X86_64,
        EM_RISCV => {
            if elf.is_64 {
                Arch::Riscv64
            } else {
                Arch::Riscv32
            }
        }
        EM_MIPS => {
            if elf.is_64 {
                Arch::Mips64
            } else {
                Arch::Mips32
            }
        }
        _ => Arch::Unknown,
    };

    let mut nx_enabled = false;
    let mut segments = Vec::new();
    let mut base_addr = u64::MAX;

    for (i, ph) in elf.program_headers.iter().enumerate() {
        if ph.p_type == goblin::elf::program_header::PT_GNU_STACK {
            nx_enabled = !ph.is_executable();
        }
        if ph.p_type == goblin::elf::program_header::PT_LOAD {
            if ph.p_vaddr < base_addr {
                base_addr = ph.p_vaddr;
            }
            let off = ph.p_offset as usize;
            let end = off.saturating_add(ph.p_filesz as usize).min(bytes.len());
            let ent = if off < end {
                shannon_entropy(&bytes[off..end])
            } else {
                0.0
            };
            let perms = format!(
                "{}{}{}",
                if ph.is_read() { "r" } else { "-" },
                if ph.is_write() { "w" } else { "-" },
                if ph.is_executable() { "x" } else { "-" }
            );
            segments.push(Segment {
                name: format!("LOAD_{}", i),
                vaddr: ph.p_vaddr,
                vsize: ph.p_memsz,
                file_offset: ph.p_offset,
                file_size: ph.p_filesz,
                perms,
                entropy: ent,
                is_exec: ph.is_executable(),
                is_write: ph.is_write(),
                is_read: ph.is_read(),
            });
        }
    }
    if base_addr == u64::MAX {
        base_addr = 0;
    }

    let mut sections = Vec::new();
    for sh in &elf.section_headers {
        let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("").to_string();
        if name.is_empty() && sh.sh_size == 0 {
            continue;
        }
        let off = sh.sh_offset as usize;
        let end = off.saturating_add(sh.sh_size as usize).min(bytes.len());
        let ent = if sh.sh_type != goblin::elf::section_header::SHT_NOBITS && off < end {
            shannon_entropy(&bytes[off..end])
        } else {
            0.0
        };
        let is_code = sh.sh_flags & u64::from(goblin::elf::section_header::SHF_EXECINSTR) != 0;
        let is_alloc = sh.sh_flags & u64::from(goblin::elf::section_header::SHF_ALLOC) != 0;
        let is_write = sh.sh_flags & u64::from(goblin::elf::section_header::SHF_WRITE) != 0;
        sections.push(Section {
            name,
            vaddr: sh.sh_addr,
            size: sh.sh_size,
            file_offset: sh.sh_offset,
            flags: format!(
                "{}{}{}",
                if is_alloc { "a" } else { "" },
                if is_write { "w" } else { "" },
                if is_code { "x" } else { "" }
            ),
            entropy: ent,
            is_code,
            is_data: is_alloc && !is_code,
        });
    }

    let mut symbols = Vec::new();
    let mut exports = Vec::new();
    let mut imports = Vec::new();
    let mut canary_hint = false;

    for sym in elf.syms.iter() {
        let name = elf.strtab.get_at(sym.st_name).unwrap_or("").to_string();
        if name.is_empty() {
            continue;
        }
        if name.contains("__stack_chk_fail") {
            canary_hint = true;
        }
        let demangled = demangle_symbol(&name);
        let kind = match sym.st_type() {
            goblin::elf::sym::STT_FUNC => "func",
            goblin::elf::sym::STT_OBJECT => "data",
            _ => "sym",
        }
        .to_string();
        let sec_name = elf
            .section_headers
            .get(sym.st_shndx)
            .and_then(|s| elf.shdr_strtab.get_at(s.sh_name))
            .unwrap_or("")
            .to_string();
        symbols.push(Symbol {
            name: name.clone(),
            demangled: demangled.clone(),
            addr: sym.st_value,
            size: sym.st_size,
            kind,
            section: sec_name,
        });
    }

    for sym in elf.dynsyms.iter() {
        let name = elf.dynstrtab.get_at(sym.st_name).unwrap_or("").to_string();
        if name.is_empty() {
            continue;
        }
        if name.contains("__stack_chk_fail") {
            canary_hint = true;
        }
        let demangled = demangle_symbol(&name);
        if sym.is_import() {
            imports.push(ImportItem {
                name,
                demangled,
                library: elf.libraries.first().copied().unwrap_or("").to_string(),
                addr: sym.st_value,
            });
        } else if sym.st_value != 0 {
            exports.push(ExportItem {
                name: name.clone(),
                demangled: demangled.clone(),
                addr: sym.st_value,
                size: sym.st_size,
            });
            if !symbols
                .iter()
                .any(|s| s.addr == sym.st_value && s.name == name)
            {
                symbols.push(Symbol {
                    name,
                    demangled,
                    addr: sym.st_value,
                    size: sym.st_size,
                    kind: if sym.st_type() == goblin::elf::sym::STT_FUNC {
                        "func"
                    } else {
                        "data"
                    }
                    .to_string(),
                    section: "dynsym".to_string(),
                });
            }
        }
    }

    let dwarf_info = dwarf::parse_elf_dwarf(bytes, elf);
    for sub in &dwarf_info.subprograms {
        if !symbols.iter().any(|s| s.addr == sub.addr) {
            let dem = demangle_symbol(&sub.name);
            symbols.push(Symbol {
                name: sub.name.clone(),
                demangled: dem,
                addr: sub.addr,
                size: sub.size,
                kind: "func".to_string(),
                section: "dwarf".to_string(),
            });
        }
    }

    let is_stripped = elf.syms.is_empty();
    let is_pie = elf.header.e_type == goblin::elf::header::ET_DYN;

    let mut info = BinaryInfo {
        path: path.to_string(),
        sha256,
        size: bytes.len() as u64,
        format: if elf.is_64 {
            BinaryFormat::Elf64
        } else {
            BinaryFormat::Elf32
        },
        arch,
        big_endian: !elf.little_endian,
        entry_point: elf.entry,
        base_addr,
        default_code_addr: elf.entry,
        total_code_bytes: 0,
        bitness: if elf.is_64 { 64 } else { 32 },
        is_pie,
        is_stripped,
        nx_enabled,
        canary_hint,
        segments,
        sections,
        nav_band: Vec::new(),
        libraries: elf.libraries.iter().map(|s| (*s).to_string()).collect(),
        dwarf: dwarf_info,
        function_count: 0,
        string_count: 0,
        import_count: imports.len(),
        export_count: exports.len(),
        xref_count: 0,
    };
    info.default_code_addr = compute_default_code_addr(&info, &symbols);
    compute_nav_band(&mut info);

    LoadedBinary {
        orig_bytes: bytes.to_vec(),
        bytes: bytes.to_vec(),
        info,
        symbols,
        imports,
        exports,
        dex: None,
    }
}

fn load_pe(path: &str, sha256: String, bytes: &[u8], pe: &goblin::pe::PE<'_>) -> LoadedBinary {
    let arch = match pe.header.coff_header.machine {
        goblin::pe::header::COFF_MACHINE_X86_64 => Arch::X86_64,
        goblin::pe::header::COFF_MACHINE_X86 => Arch::X86,
        goblin::pe::header::COFF_MACHINE_ARM64 => Arch::Arm64,
        goblin::pe::header::COFF_MACHINE_ARMNT | goblin::pe::header::COFF_MACHINE_ARM => Arch::Arm,
        _ => Arch::Unknown,
    };

    let base_addr = pe.image_base as u64;
    let entry_point = base_addr.saturating_add(pe.entry as u64);

    let mut sections = Vec::new();
    let mut segments = Vec::new();
    for sec in &pe.sections {
        let name = String::from_utf8_lossy(&sec.name)
            .trim_end_matches('\0')
            .to_string();
        let vaddr = base_addr.saturating_add(u64::from(sec.virtual_address));
        let off = sec.pointer_to_raw_data as usize;
        let fsize = sec.size_of_raw_data as usize;
        let end = off.saturating_add(fsize).min(bytes.len());
        let ent = if off < end {
            shannon_entropy(&bytes[off..end])
        } else {
            0.0
        };
        let is_exec = sec.characteristics & goblin::pe::section_table::IMAGE_SCN_MEM_EXECUTE != 0;
        let is_write = sec.characteristics & goblin::pe::section_table::IMAGE_SCN_MEM_WRITE != 0;
        let is_read = sec.characteristics & goblin::pe::section_table::IMAGE_SCN_MEM_READ != 0;
        let perms = format!(
            "{}{}{}",
            if is_read { "r" } else { "-" },
            if is_write { "w" } else { "-" },
            if is_exec { "x" } else { "-" }
        );
        segments.push(Segment {
            name: name.clone(),
            vaddr,
            vsize: u64::from(sec.virtual_size),
            file_offset: u64::from(sec.pointer_to_raw_data),
            file_size: u64::from(sec.size_of_raw_data),
            perms: perms.clone(),
            entropy: ent,
            is_exec,
            is_write,
            is_read,
        });
        sections.push(Section {
            name,
            vaddr,
            size: u64::from(sec.virtual_size.max(sec.size_of_raw_data)),
            file_offset: u64::from(sec.pointer_to_raw_data),
            flags: perms,
            entropy: ent,
            is_code: is_exec,
            is_data: !is_exec,
        });
    }

    let mut imports = Vec::new();
    for imp in &pe.imports {
        let name = imp.name.to_string();
        imports.push(ImportItem {
            demangled: demangle_symbol(&name),
            name,
            library: imp.dll.to_string(),
            addr: base_addr.saturating_add(imp.rva as u64),
        });
    }

    let mut exports = Vec::new();
    let mut symbols = Vec::new();
    for exp in &pe.exports {
        let name = exp.name.unwrap_or("ordinal").to_string();
        let dem = demangle_symbol(&name);
        let addr = base_addr.saturating_add(exp.rva as u64);
        exports.push(ExportItem {
            name: name.clone(),
            demangled: dem.clone(),
            addr,
            size: 0,
        });
        symbols.push(Symbol {
            name,
            demangled: dem,
            addr,
            size: 0,
            kind: "func".to_string(),
            section: "exports".to_string(),
        });
    }

    let mut info = BinaryInfo {
        path: path.to_string(),
        sha256,
        size: bytes.len() as u64,
        format: if pe.is_64 {
            BinaryFormat::Pe64
        } else {
            BinaryFormat::Pe32
        },
        arch,
        big_endian: false,
        entry_point,
        base_addr,
        default_code_addr: entry_point,
        total_code_bytes: 0,
        bitness: if pe.is_64 { 64 } else { 32 },
        is_pie: pe
            .header
            .optional_header
            .map(|o| o.windows_fields.dll_characteristics & 0x0040 != 0)
            .unwrap_or(false),
        is_stripped: true,
        nx_enabled: pe
            .header
            .optional_header
            .map(|o| o.windows_fields.dll_characteristics & 0x0100 != 0)
            .unwrap_or(false),
        canary_hint: false,
        segments,
        sections,
        nav_band: Vec::new(),
        libraries: pe.libraries.iter().map(|s| (*s).to_string()).collect(),
        dwarf: DwarfInfo {
            compile_units: Vec::new(),
            subprograms: Vec::new(),
            line_count: 0,
        },
        function_count: 0,
        string_count: 0,
        import_count: imports.len(),
        export_count: exports.len(),
        xref_count: 0,
    };
    info.default_code_addr = compute_default_code_addr(&info, &symbols);
    compute_nav_band(&mut info);

    LoadedBinary {
        orig_bytes: bytes.to_vec(),
        bytes: bytes.to_vec(),
        info,
        symbols,
        imports,
        exports,
        dex: None,
    }
}

fn load_macho(
    path: &str,
    sha256: String,
    bytes: &[u8],
    macho: &goblin::mach::MachO<'_>,
    _slice_off: usize,
) -> LoadedBinary {
    let arch = match macho.header.cputype() {
        CPU_TYPE_ARM64 => Arch::Arm64,
        CPU_TYPE_ARM => Arch::Arm,
        CPU_TYPE_X86_64 => Arch::X86_64,
        CPU_TYPE_X86 => Arch::X86,
        _ => Arch::Unknown,
    };

    let mut segments = Vec::new();
    let mut sections = Vec::new();
    let mut base_addr = u64::MAX;

    for seg in &macho.segments {
        let name = seg.name().unwrap_or("").to_string();
        if seg.vmaddr < base_addr && seg.vmaddr > 0 {
            base_addr = seg.vmaddr;
        }
        let off = seg.fileoff as usize;
        let end = off.saturating_add(seg.filesize as usize).min(bytes.len());
        let ent = if off < end {
            shannon_entropy(&bytes[off..end])
        } else {
            0.0
        };
        let is_exec = seg.initprot & 4 != 0;
        let is_write = seg.initprot & 2 != 0;
        let is_read = seg.initprot & 1 != 0;
        segments.push(Segment {
            name: name.clone(),
            vaddr: seg.vmaddr,
            vsize: seg.vmsize,
            file_offset: seg.fileoff,
            file_size: seg.filesize,
            perms: format!(
                "{}{}{}",
                if is_read { "r" } else { "-" },
                if is_write { "w" } else { "-" },
                if is_exec { "x" } else { "-" }
            ),
            entropy: ent,
            is_exec,
            is_write,
            is_read,
        });
        if let Ok(secs) = seg.sections() {
            for (sec, data) in secs {
                let sname = sec.name().unwrap_or("").to_string();
                let is_code = sname.contains("text") || is_exec;
                sections.push(Section {
                    name: sname,
                    vaddr: sec.addr,
                    size: sec.size,
                    file_offset: u64::from(sec.offset),
                    flags: if is_code { "ax" } else { "a" }.to_string(),
                    entropy: shannon_entropy(data),
                    is_code,
                    is_data: !is_code,
                });
            }
        }
    }
    if base_addr == u64::MAX {
        base_addr = 0;
    }

    let mut symbols = Vec::new();
    for (name, nlist) in macho.symbols().flatten() {
        if nlist.n_value > 0 && !name.is_empty() {
            let dem = demangle_symbol(name);
            symbols.push(Symbol {
                name: name.to_string(),
                demangled: dem,
                addr: nlist.n_value,
                size: 0,
                kind: "sym".to_string(),
                section: "macho".to_string(),
            });
        }
    }

    let imports: Vec<ImportItem> = macho
        .imports()
        .unwrap_or_default()
        .into_iter()
        .map(|i| ImportItem {
            demangled: demangle_symbol(i.name),
            name: i.name.to_string(),
            library: i.dylib.to_string(),
            addr: i.address,
        })
        .collect();

    let exports: Vec<ExportItem> = macho
        .exports()
        .unwrap_or_default()
        .into_iter()
        .map(|e| ExportItem {
            demangled: demangle_symbol(&e.name),
            name: e.name,
            addr: e.offset,
            size: e.size as u64,
        })
        .collect();

    let mut info = BinaryInfo {
        path: path.to_string(),
        sha256,
        size: bytes.len() as u64,
        format: if macho.is_64 {
            BinaryFormat::MachO64
        } else {
            BinaryFormat::MachO32
        },
        arch,
        big_endian: !macho.little_endian,
        entry_point: macho.entry,
        base_addr,
        default_code_addr: macho.entry,
        total_code_bytes: 0,
        bitness: if macho.is_64 { 64 } else { 32 },
        is_pie: macho.header.flags & 0x200000 != 0,
        is_stripped: symbols.is_empty(),
        nx_enabled: true,
        canary_hint: false,
        segments,
        sections,
        nav_band: Vec::new(),
        libraries: macho.libs.iter().map(|s| (*s).to_string()).collect(),
        dwarf: DwarfInfo {
            compile_units: Vec::new(),
            subprograms: Vec::new(),
            line_count: 0,
        },
        function_count: 0,
        string_count: 0,
        import_count: imports.len(),
        export_count: exports.len(),
        xref_count: 0,
    };
    info.default_code_addr = compute_default_code_addr(&info, &symbols);
    compute_nav_band(&mut info);

    LoadedBinary {
        orig_bytes: bytes.to_vec(),
        bytes: bytes.to_vec(),
        info,
        symbols,
        imports,
        exports,
        dex: None,
    }
}
