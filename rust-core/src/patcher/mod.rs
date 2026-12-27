#![forbid(unsafe_code)]

use crate::loader::LoadedBinary;
use crate::model::{Arch, PatchEntry, UserOverlay};
use anyhow::{Result, bail};
use std::fs;
use std::path::Path;

pub fn apply_patch(
    bin: &mut LoadedBinary,
    overlay: &mut UserOverlay,
    addr: u64,
    new_bytes_hex: &str,
    note: &str,
) -> Result<PatchEntry> {
    let clean: String = new_bytes_hex
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let new_bytes = hex::decode(&clean)?;
    if new_bytes.is_empty() {
        bail!("Patch bytes cannot be empty");
    }
    let off = bin
        .va_to_offset(addr)
        .ok_or_else(|| anyhow::anyhow!("Address 0x{:x} is outside mapped file", addr))?;
    if off + new_bytes.len() > bin.bytes.len() {
        bail!("Patch extends past end of file");
    }
    let orig_slice = &bin.bytes[off..off + new_bytes.len()];
    let orig_hex = hex::encode(orig_slice);
    bin.bytes[off..off + new_bytes.len()].copy_from_slice(&new_bytes);

    let entry = PatchEntry {
        addr,
        file_offset: off as u64,
        orig_hex,
        new_hex: hex::encode(&new_bytes),
        note: note.to_string(),
    };
    overlay.patches.push(entry.clone());
    Ok(entry)
}

pub fn quick_patch_bytes(arch: Arch, kind: &str) -> Result<&'static str> {
    match (arch, kind.to_ascii_lowercase().as_str()) {
        (Arch::Arm64, "nop") => Ok("1f2003d5"),
        (Arch::Arm64, "ret") => Ok("c0035fd6"),
        (Arch::Arm64, "ret0") => Ok("000080d2c0035fd6"),
        (Arch::Arm64, "ret1") => Ok("200080d2c0035fd6"),
        (Arch::Arm, "nop") => Ok("00f020e3"),
        (Arch::Arm, "ret") => Ok("1eff2fe1"),
        (Arch::Arm, "ret0") => Ok("0000a0e31eff2fe1"),
        (Arch::Arm, "ret1") => Ok("0100a0e31eff2fe1"),
        (Arch::Thumb, "nop") => Ok("00bf"),
        (Arch::Thumb, "ret") => Ok("7047"),
        (Arch::X86_64 | Arch::X86, "nop") => Ok("90"),
        (Arch::X86_64 | Arch::X86, "ret") => Ok("c3"),
        (Arch::X86_64 | Arch::X86, "ret0") => Ok("31c0c3"),
        (Arch::X86_64 | Arch::X86, "ret1") => Ok("b801000000c3"),
        (Arch::Riscv32 | Arch::Riscv64, "nop") => Ok("13000000"),
        (Arch::Riscv32 | Arch::Riscv64, "ret") => Ok("67800000"),
        _ => bail!("Unsupported quick patch '{}' for arch {:?}", kind, arch),
    }
}

pub fn revert_patch(bin: &mut LoadedBinary, overlay: &mut UserOverlay, index: usize) -> Result<()> {
    if index >= overlay.patches.len() {
        bail!("Patch index out of range");
    }
    let entry = overlay.patches.remove(index);
    let orig = hex::decode(&entry.orig_hex)?;
    let off = entry.file_offset as usize;
    if off + orig.len() <= bin.bytes.len() {
        bin.bytes[off..off + orig.len()].copy_from_slice(&orig);
    }
    Ok(())
}

pub fn revert_all_patches(bin: &mut LoadedBinary, overlay: &mut UserOverlay) {
    bin.bytes = bin.orig_bytes.clone();
    overlay.patches.clear();
}

pub fn save_patched_binary(bin: &LoadedBinary, out_path: &Path) -> Result<()> {
    fs::write(out_path, &bin.bytes)?;
    Ok(())
}
