#![forbid(unsafe_code)]

use crate::loader::LoadedBinary;
use crate::model::{SearchHit, SignatureMatch};
use anyhow::{Result, bail};
use std::fs;
use std::path::Path;

pub fn parse_aob_pattern(pattern: &str) -> Result<Vec<Option<u8>>> {
    let mut out = Vec::new();
    for tok in pattern.split_whitespace() {
        if tok == "?" || tok == "??" || tok == "**" {
            out.push(None);
        } else {
            let clean = tok
                .strip_prefix("0x")
                .or_else(|| tok.strip_prefix("0X"))
                .unwrap_or(tok);
            let b = u8::from_str_radix(clean, 16)
                .map_err(|_| anyhow::anyhow!("Invalid hex byte in pattern: {}", tok))?;
            out.push(Some(b));
        }
    }
    if out.is_empty() {
        bail!("Empty AOB pattern");
    }
    Ok(out)
}

pub fn search_aob(bin: &LoadedBinary, pattern: &str, max_hits: usize) -> Result<Vec<SearchHit>> {
    let pat = parse_aob_pattern(pattern)?;
    let mut hits = Vec::new();
    let data = &bin.bytes;
    if pat.len() > data.len() {
        return Ok(hits);
    }
    let limit = data.len() - pat.len() + 1;
    let mut i = 0usize;
    while i < limit && hits.len() < max_hits {
        let mut matched = true;
        for (j, want) in pat.iter().enumerate() {
            if let Some(wb) = want
                && data[i + j] != *wb
            {
                matched = false;
                break;
            }
        }
        if matched {
            let va = bin.offset_to_va(i as u64).unwrap_or(i as u64);
            let end = (i + 16).min(data.len());
            hits.push(SearchHit {
                addr: va,
                file_offset: i as u64,
                section: bin.segment_for_va(va),
                preview: hex::encode(&data[i..end]),
            });
            i += pat.len();
            continue;
        }
        i += 1;
    }
    Ok(hits)
}

pub fn search_text(bin: &LoadedBinary, query: &str, max_hits: usize) -> Vec<SearchHit> {
    let needle = query.as_bytes();
    if needle.is_empty() || needle.len() > bin.bytes.len() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    let data = &bin.bytes;
    let mut i = 0usize;
    while i + needle.len() <= data.len() && hits.len() < max_hits {
        if &data[i..i + needle.len()] == needle {
            let va = bin.offset_to_va(i as u64).unwrap_or(i as u64);
            let end = (i + 48).min(data.len());
            hits.push(SearchHit {
                addr: va,
                file_offset: i as u64,
                section: bin.segment_for_va(va),
                preview: String::from_utf8_lossy(&data[i..end]).into_owned(),
            });
            i += needle.len();
            continue;
        }
        i += 1;
    }
    hits
}

pub fn builtin_signatures() -> Vec<(&'static str, &'static str)> {
    vec![
        ("arm64_prologue_fp_lr", "FD 7B ?? A9 FD ?? 00 91"),
        ("arm64_ret", "C0 03 5F D6"),
        ("arm64_svc_0", "01 00 00 D4"),
        ("x86_64_endbr64_push_rbp", "F3 0F 1E FA 55 48 89 E5"),
        ("x86_64_push_rbp_mov", "55 48 89 E5"),
        ("x86_push_ebp_mov", "55 89 E5"),
        ("arm32_push_fp_lr", "?? ?? 2D E9"),
        ("elf_magic_embedded", "7F 45 4C 46"),
        ("dex_magic_embedded", "64 65 78 0A 30 33"),
    ]
}

pub fn scan_signatures(bin: &LoadedBinary, sig_path: Option<&Path>) -> Result<Vec<SignatureMatch>> {
    let mut results = Vec::new();

    for (name, pat) in builtin_signatures() {
        if let Ok(hits) = search_aob(bin, pat, 16) {
            for h in hits {
                results.push(SignatureMatch {
                    name: name.to_string(),
                    addr: h.addr,
                    source: "builtin".to_string(),
                    pattern: pat.to_string(),
                });
            }
        }
    }

    if let Some(path) = sig_path {
        let raw = fs::read(path)?;
        if raw.len() >= 10 && &raw[0..6] == b"IDASGN" {
            let ver = raw[6];
            let nfuncs = if raw.len() >= 18 {
                u16::from_le_bytes([raw[16], raw[17]])
            } else {
                0
            };
            let header_len = if ver >= 10 {
                47
            } else if ver >= 8 {
                43
            } else if ver >= 6 {
                39
            } else {
                37
            };
            let lib_end = raw.len().min(header_len + 64);
            let lib_name = String::from_utf8_lossy(&raw[header_len.min(raw.len())..lib_end])
                .trim_matches('\0')
                .to_string();
            results.push(SignatureMatch {
                name: format!("FLIRT v{} parsed ({} entries): {}", ver, nfuncs, lib_name),
                addr: 0,
                source: path.display().to_string(),
                pattern: "IDASGN".to_string(),
            });
            // Extract compressed payload preview if zlib-flagged (bit 0x10 at flags offset 14)
            let flags = raw.get(14).copied().unwrap_or(0);
            if flags & 0x10 != 0 && raw.len() > header_len {
                let mut decompressed = Vec::new();
                for start in header_len..raw.len().min(header_len + 128) {
                    if raw[start] == 0x78 {
                        let mut dec = flate2::read::ZlibDecoder::new(&raw[start..]);
                        if std::io::Read::read_to_end(&mut dec, &mut decompressed).is_ok()
                            && !decompressed.is_empty()
                        {
                            results.push(SignatureMatch {
                                name: format!(
                                    "FLIRT zlib payload decoded ({} bytes)",
                                    decompressed.len()
                                ),
                                addr: 0,
                                source: path.display().to_string(),
                                pattern: "zlib".to_string(),
                            });
                            break;
                        }
                    }
                }
            }
        } else {
            // Support simple JSON/text pattern files: "<name> = <hex pattern>"
            let text = String::from_utf8_lossy(&raw);
            for line in text.lines() {
                let l = line.trim();
                if l.is_empty() || l.starts_with('#') {
                    continue;
                }
                if let Some((name, pat)) = l.split_once('=')
                    && let Ok(hits) = search_aob(bin, pat.trim(), 16)
                {
                    for h in hits {
                        results.push(SignatureMatch {
                            name: name.trim().to_string(),
                            addr: h.addr,
                            source: path.display().to_string(),
                            pattern: pat.trim().to_string(),
                        });
                    }
                }
            }
        }
    }

    Ok(results)
}
