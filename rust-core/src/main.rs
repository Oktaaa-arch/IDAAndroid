#![forbid(unsafe_code)]

mod analysis;
mod db;
mod debugger;
mod decompiler;
mod disasm;
mod loader;
mod model;
mod patcher;
mod rpc;
mod script;
mod sdk_dump;

use anyhow::Result;
use clap::{Parser, Subcommand};
use model::{Arch, parse_hex_addr};
use rpc::Session;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "ida-rs-core",
    version,
    about = "Clean-room multi-arch reverse engineering engine for IDA-RS Android"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Print binary header, segments, sections, entropy and counts as JSON
    Info {
        path: PathBuf,
        #[arg(long)]
        arch: Option<String>,
        #[arg(long)]
        base: Option<String>,
        #[arg(long)]
        apk_entry: Option<String>,
    },
    /// Disassemble instructions at address
    Disasm {
        path: PathBuf,
        #[arg(long)]
        addr: Option<String>,
        #[arg(long, default_value_t = 40)]
        count: usize,
        #[arg(long)]
        arch: Option<String>,
        #[arg(long)]
        base: Option<String>,
        #[arg(long)]
        func: bool,
    },
    /// Build Control Flow Graph JSON for function
    Cfg {
        path: PathBuf,
        #[arg(long)]
        addr: Option<String>,
        #[arg(long)]
        arch: Option<String>,
        #[arg(long)]
        base: Option<String>,
    },
    /// Clean-room C pseudocode decompiler
    Decompile {
        path: PathBuf,
        #[arg(long)]
        addr: Option<String>,
        #[arg(long)]
        arch: Option<String>,
        #[arg(long)]
        base: Option<String>,
    },
    /// Discover and list functions
    Functions {
        path: PathBuf,
        #[arg(long)]
        filter: Option<String>,
        #[arg(long)]
        arch: Option<String>,
        #[arg(long)]
        base: Option<String>,
    },
    /// Extract ASCII/UTF-16 strings
    Strings {
        path: PathBuf,
        #[arg(long, default_value_t = 4)]
        min_len: usize,
        #[arg(long)]
        filter: Option<String>,
    },
    /// List imports
    Imports { path: PathBuf },
    /// List exports
    Exports { path: PathBuf },
    /// Extract XRefs
    Xrefs {
        path: PathBuf,
        #[arg(long)]
        addr: Option<String>,
    },
    /// Search text or AOB hex pattern (with ?? wildcards)
    Search {
        path: PathBuf,
        #[arg(long)]
        query: String,
        #[arg(long, default_value = "aob")]
        mode: String,
    },
    /// Scan built-in and optional external FLIRT .sig / pattern file
    SigScan {
        path: PathBuf,
        #[arg(long)]
        sig: Option<PathBuf>,
    },
    /// List DEX and native .so entries inside an APK
    ApkList { path: PathBuf },
    /// Dump C++ classes, vtables, JNI exports, and offsets as SDK.hpp
    DumpSdk {
        path: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        filter: Option<String>,
    },
    /// Run persistent JSON-RPC server over stdin/stdout
    Serve {
        #[arg(long)]
        stdio: bool,
    },
}

fn load_session(
    path: &std::path::Path,
    arch: Option<&str>,
    base: Option<&str>,
    apk_entry: Option<&str>,
) -> Result<Session> {
    let mut sess = Session::new();
    let parsed_arch = arch.and_then(Arch::parse);
    let parsed_base = base.map(parse_hex_addr).transpose()?;
    sess.load(path, parsed_arch, parsed_base, apk_entry)?;
    Ok(sess)
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Info {
            path,
            arch,
            base,
            apk_entry,
        } => {
            let sess = load_session(
                &path,
                arch.as_deref(),
                base.as_deref(),
                apk_entry.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&sess.bin.unwrap().info)?);
        }
        Commands::Disasm {
            path,
            addr,
            count,
            arch,
            base,
            func,
        } => {
            let sess = load_session(&path, arch.as_deref(), base.as_deref(), None)?;
            let bin = sess.bin.as_ref().unwrap();
            let target = addr
                .as_deref()
                .map(parse_hex_addr)
                .transpose()?
                .unwrap_or(bin.info.default_code_addr);
            let insns = if func {
                disasm::disasm_function(bin, target, count, Some(&sess.overlay), &sess.sym_names)?
            } else {
                disasm::disasm_linear_enriched(
                    bin,
                    target,
                    count,
                    Some(&sess.overlay),
                    &sess.sym_names,
                    &sess.func_addrs,
                    &sess.str_map,
                )?
            };
            println!("{}", serde_json::to_string_pretty(&insns)?);
        }
        Commands::Cfg {
            path,
            addr,
            arch,
            base,
        } => {
            let sess = load_session(&path, arch.as_deref(), base.as_deref(), None)?;
            let bin = sess.bin.as_ref().unwrap();
            let target = addr
                .as_deref()
                .map(parse_hex_addr)
                .transpose()?
                .unwrap_or(bin.info.entry_point.max(bin.info.base_addr));
            let fname = sess
                .sym_names
                .get(&target)
                .cloned()
                .unwrap_or_else(|| format!("sub_{:x}", target));
            let cfg = analysis::cfg::build_cfg(
                bin,
                target,
                &fname,
                Some(&sess.overlay),
                &sess.sym_names,
            )?;
            println!("{}", serde_json::to_string_pretty(&cfg)?);
        }
        Commands::Decompile {
            path,
            addr,
            arch,
            base,
        } => {
            let sess = load_session(&path, arch.as_deref(), base.as_deref(), None)?;
            let bin = sess.bin.as_ref().unwrap();
            let target = addr
                .as_deref()
                .map(parse_hex_addr)
                .transpose()?
                .unwrap_or(bin.info.entry_point.max(bin.info.base_addr));
            let fname = sess
                .sym_names
                .get(&target)
                .cloned()
                .unwrap_or_else(|| format!("sub_{:x}", target));
            let dec = decompiler::decompile_function(
                bin,
                target,
                &fname,
                Some(&sess.overlay),
                &sess.sym_names,
                &sess.strings,
            )?;
            println!("{}", serde_json::to_string_pretty(&dec)?);
        }
        Commands::Functions {
            path,
            filter,
            arch,
            base,
        } => {
            let sess = load_session(&path, arch.as_deref(), base.as_deref(), None)?;
            let q = filter.unwrap_or_default().to_ascii_lowercase();
            let list: Vec<_> = sess
                .functions
                .into_iter()
                .filter(|f| q.is_empty() || f.name.to_ascii_lowercase().contains(&q))
                .collect();
            println!("{}", serde_json::to_string_pretty(&list)?);
        }
        Commands::Strings {
            path,
            min_len,
            filter,
        } => {
            let sess = load_session(&path, None, None, None)?;
            let bin = sess.bin.as_ref().unwrap();
            let q = filter.unwrap_or_default().to_ascii_lowercase();
            let items: Vec<_> = analysis::strings::extract_strings(bin, min_len, 2000)
                .into_iter()
                .filter(|s| q.is_empty() || s.value.to_ascii_lowercase().contains(&q))
                .collect();
            println!("{}", serde_json::to_string_pretty(&items)?);
        }
        Commands::Imports { path } => {
            let sess = load_session(&path, None, None, None)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&sess.bin.unwrap().imports)?
            );
        }
        Commands::Exports { path } => {
            let sess = load_session(&path, None, None, None)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&sess.bin.unwrap().exports)?
            );
        }
        Commands::Xrefs { path, addr } => {
            let sess = load_session(&path, None, None, None)?;
            let target = addr.as_deref().map(parse_hex_addr).transpose()?;
            let bin = sess.bin.as_ref().unwrap();
            let list =
                analysis::xrefs::build_xrefs(bin, &sess.functions, &sess.strings, &sess.sym_names);
            let out: Vec<_> = match target {
                Some(a) => list
                    .into_iter()
                    .filter(|x| x.to_addr == a || x.from_addr == a)
                    .collect(),
                None => list,
            };
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Commands::Search { path, query, mode } => {
            let sess = load_session(&path, None, None, None)?;
            let bin = sess.bin.as_ref().unwrap();
            let hits = if mode == "text" {
                analysis::sigs::search_text(bin, &query, 100)
            } else {
                analysis::sigs::search_aob(bin, &query, 100)?
            };
            println!("{}", serde_json::to_string_pretty(&hits)?);
        }
        Commands::SigScan { path, sig } => {
            let sess = load_session(&path, None, None, None)?;
            let bin = sess.bin.as_ref().unwrap();
            let hits = analysis::sigs::scan_signatures(bin, sig.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&hits)?);
        }
        Commands::ApkList { path } => {
            let entries = loader::list_apk_entries(&path)?;
            println!("{}", serde_json::to_string_pretty(&entries)?);
        }
        Commands::DumpSdk { path, out, filter } => {
            let sess = load_session(&path, None, None, None)?;
            let bin = sess.bin.as_ref().unwrap();
            let res = sdk_dump::generate_sdk_dump(
                bin,
                &sess.functions,
                filter.as_deref().unwrap_or(""),
                out.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::Serve { stdio: _ } => {
            rpc::serve_stdio()?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arm64_raw_disasm_and_decompile() {
        // STP x29, x30, [sp, #-16]!; MOV x0, #42; LDP x29, x30, [sp], #16; RET
        let code = hex::decode("fd7bbfa9400580d2fd7bc1a8c0035fd6").unwrap();
        let bin = loader::load_bytes("test.bin", code, Some(Arch::Arm64), Some(0x1000)).unwrap();
        let syms = std::collections::BTreeMap::new();
        let insns = disasm::disasm_linear(&bin, 0x1000, 10, None, &syms).unwrap();
        assert_eq!(insns.len(), 4);
        assert_eq!(insns[0].mnemonic, "stp");
        assert_eq!(insns[3].mnemonic, "ret");
        let dec =
            decompiler::decompile_function(&bin, 0x1000, "test_fn", None, &syms, &[]).unwrap();
        assert!(dec.code.contains("return x0;"));
    }

    #[test]
    fn aob_pattern_wildcard() {
        let bin = loader::load_bytes(
            "pat.bin",
            vec![0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01],
            Some(Arch::Arm64),
            Some(0),
        )
        .unwrap();
        let hits = analysis::sigs::search_aob(&bin, "7F ?? 4C 46", 5).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].addr, 0);
    }

    #[test]
    fn patch_and_revert() {
        let mut bin = loader::load_bytes(
            "p.bin",
            vec![0xc0, 0x03, 0x5f, 0xd6],
            Some(Arch::Arm64),
            Some(0x4000),
        )
        .unwrap();
        let mut ov = model::UserOverlay::default();
        patcher::apply_patch(&mut bin, &mut ov, 0x4000, "1f2003d5", "nop").unwrap();
        assert_eq!(&bin.bytes, &hex::decode("1f2003d5").unwrap());
        patcher::revert_patch(&mut bin, &mut ov, 0).unwrap();
        assert_eq!(&bin.bytes, &hex::decode("c0035fd6").unwrap());
    }

    #[test]
    fn script_rename_and_comment() {
        let mut bin = loader::load_bytes(
            "s.bin",
            vec![0xc0, 0x03, 0x5f, 0xd6],
            Some(Arch::Arm64),
            Some(0x1000),
        )
        .unwrap();
        let mut ov = model::UserOverlay::default();
        let mut syms = std::collections::BTreeMap::new();
        let res = script::run_script(
            "set_name(0x1000, \"my_entry\");\nset_cmt(0x1000, \"entry point\", 0);\nprint(\"done\");",
            &mut bin,
            &mut ov,
            &[],
            &[],
            &mut syms,
        );
        assert!(res.error.is_none());
        assert!(res.modified);
        assert_eq!(
            ov.renames.get(&0x1000).map(|s| s.as_str()),
            Some("my_entry")
        );
        assert_eq!(
            ov.comments.get(&0x1000).map(|s| s.as_str()),
            Some("entry point")
        );
    }

    #[test]
    fn ridb_roundtrip() {
        let tmp = std::env::temp_dir().join("ida_rs_test.ridb");
        let mut ov = model::UserOverlay::default();
        ov.renames.insert(0x2000, "foo".to_string());
        ov.comments.insert(0x2000, "bar".to_string());
        db::save_ridb(&tmp, "abc123", &ov).unwrap();
        let (sha, loaded) = db::load_ridb(&tmp).unwrap();
        assert_eq!(sha, "abc123");
        assert_eq!(loaded.renames.get(&0x2000).map(|s| s.as_str()), Some("foo"));
        let _ = std::fs::remove_file(&tmp);
    }
}
