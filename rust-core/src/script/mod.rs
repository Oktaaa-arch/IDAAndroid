#![forbid(unsafe_code)]

use crate::analysis::sigs::search_aob;
use crate::disasm::disasm_linear;
use crate::loader::LoadedBinary;
use crate::model::{Bookmark, FunctionInfo, ScriptResult, UserOverlay, Xref, parse_hex_addr};
use crate::patcher::apply_patch;
use std::collections::BTreeMap;

/// Built-in 100% offline scripting engine supporting IDC subset & IDAPython-style calls.
pub fn run_script(
    script: &str,
    bin: &mut LoadedBinary,
    overlay: &mut UserOverlay,
    functions: &[FunctionInfo],
    xrefs: &[Xref],
    sym_names: &mut BTreeMap<u64, String>,
) -> ScriptResult {
    let mut output = Vec::new();
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    let mut modified = false;

    for (line_idx, raw_line) in script.lines().enumerate() {
        let mut line = raw_line.trim();
        if let Some(cidx) = line.find("//") {
            line = line[..cidx].trim();
        }
        if line.starts_with('#') && !line.starts_with("#include") {
            continue;
        }
        if line.is_empty()
            || line.starts_with("#include")
            || line == "{"
            || line == "}"
            || line.starts_with("static main")
            || line.starts_with("def ")
        {
            continue;
        }
        let stmt = line.trim_end_matches(';').trim();
        if stmt.is_empty() {
            continue;
        }

        // Variable assignment: auto x = ...; / x = ...
        if let Some((lhs, rhs)) = stmt.split_once('=')
            && !lhs.contains('(')
            && !rhs.starts_with('=')
        {
            let var_name = lhs
                .trim()
                .strip_prefix("auto ")
                .or_else(|| lhs.trim().strip_prefix("let "))
                .unwrap_or(lhs.trim())
                .trim()
                .to_string();
            let val = eval_expr(rhs.trim(), &vars, bin, overlay, functions, xrefs, sym_names);
            vars.insert(var_name, val);
            continue;
        }

        // Function call
        if let Some((fname, rest)) = stmt.split_once('(') {
            let fname = fname
                .trim()
                .strip_prefix("idc.")
                .or_else(|| fname.trim().strip_prefix("idaapi."))
                .or_else(|| fname.trim().strip_prefix("idautils."))
                .unwrap_or(fname.trim());
            let args_str = rest.strip_suffix(')').unwrap_or(rest).trim();
            let args = split_args(args_str);

            let res = exec_call(
                fname,
                &args,
                &vars,
                bin,
                overlay,
                functions,
                xrefs,
                sym_names,
                &mut output,
                &mut modified,
            );
            if let Err(e) = res {
                return ScriptResult {
                    output,
                    modified,
                    error: Some(format!("Line {}: {}", line_idx + 1, e)),
                };
            }
        }
    }

    ScriptResult {
        output,
        modified,
        error: None,
    }
}

fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_str = false;
    let mut quote = '"';
    for ch in s.chars() {
        if in_str {
            if ch == quote {
                in_str = false;
            }
            cur.push(ch);
        } else if ch == '"' || ch == '\'' {
            in_str = true;
            quote = ch;
            cur.push(ch);
        } else if ch == ',' {
            let t = cur.trim().to_string();
            if !t.is_empty() {
                out.push(t);
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    let t = cur.trim().to_string();
    if !t.is_empty() {
        out.push(t);
    }
    out
}

fn unquote(s: &str, vars: &BTreeMap<String, String>) -> String {
    let t = s.trim();
    if (t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')) {
        return t[1..t.len() - 1].to_string();
    }
    if let Some(v) = vars.get(t) {
        return v.clone();
    }
    t.to_string()
}

fn eval_expr(
    expr: &str,
    vars: &BTreeMap<String, String>,
    bin: &mut LoadedBinary,
    overlay: &mut UserOverlay,
    functions: &[FunctionInfo],
    xrefs: &[Xref],
    sym_names: &mut BTreeMap<u64, String>,
) -> String {
    if let Some((fname, rest)) = expr.split_once('(') {
        let mut dummy_out = Vec::new();
        let mut dummy_mod = false;
        let args = split_args(rest.strip_suffix(')').unwrap_or(rest));
        let clean = fname
            .trim()
            .strip_prefix("idc.")
            .or_else(|| fname.trim().strip_prefix("idaapi."))
            .unwrap_or(fname.trim());
        if let Ok(Some(v)) = exec_call(
            clean,
            &args,
            vars,
            bin,
            overlay,
            functions,
            xrefs,
            sym_names,
            &mut dummy_out,
            &mut dummy_mod,
        ) {
            return v;
        }
    }
    unquote(expr, vars)
}

#[allow(clippy::too_many_arguments)]
fn exec_call(
    fname: &str,
    args: &[String],
    vars: &BTreeMap<String, String>,
    bin: &mut LoadedBinary,
    overlay: &mut UserOverlay,
    functions: &[FunctionInfo],
    xrefs: &[Xref],
    sym_names: &mut BTreeMap<u64, String>,
    output: &mut Vec<String>,
    modified: &mut bool,
) -> anyhow::Result<Option<String>> {
    match fname {
        "print" | "msg" | "Message" => {
            let line = args
                .iter()
                .map(|a| unquote(a, vars))
                .collect::<Vec<_>>()
                .join(" ");
            output.push(line);
            Ok(None)
        }
        "set_name" | "MakeName" => {
            if args.len() < 2 {
                anyhow::bail!("set_name(addr, name) requires 2 arguments");
            }
            let addr = parse_hex_addr(&unquote(&args[0], vars))?;
            let name = unquote(&args[1], vars);
            overlay.renames.insert(addr, name.clone());
            sym_names.insert(addr, name.clone());
            *modified = true;
            output.push(format!("renamed 0x{:x} -> {}", addr, name));
            Ok(Some(name))
        }
        "get_name" | "Name" => {
            let addr = parse_hex_addr(&unquote(
                args.first().map(|s| s.as_str()).unwrap_or("0"),
                vars,
            ))?;
            let n = overlay
                .renames
                .get(&addr)
                .or_else(|| sym_names.get(&addr))
                .cloned()
                .unwrap_or_else(|| format!("unk_{:x}", addr));
            output.push(n.clone());
            Ok(Some(n))
        }
        "set_cmt" | "MakeComm" => {
            if args.len() < 2 {
                anyhow::bail!("set_cmt(addr, text) requires 2 arguments");
            }
            let addr = parse_hex_addr(&unquote(&args[0], vars))?;
            let text = unquote(&args[1], vars);
            let rep = args
                .get(2)
                .map(|a| unquote(a, vars) == "1")
                .unwrap_or(false);
            if rep {
                overlay.repeatable_comments.insert(addr, text.clone());
            } else {
                overlay.comments.insert(addr, text.clone());
            }
            *modified = true;
            output.push(format!("comment @ 0x{:x}: {}", addr, text));
            Ok(Some(text))
        }
        "get_cmt" | "Comment" => {
            let addr = parse_hex_addr(&unquote(
                args.first().map(|s| s.as_str()).unwrap_or("0"),
                vars,
            ))?;
            let c = overlay
                .comments
                .get(&addr)
                .or_else(|| overlay.repeatable_comments.get(&addr))
                .cloned()
                .unwrap_or_default();
            output.push(c.clone());
            Ok(Some(c))
        }
        "get_bytes" => {
            let addr = parse_hex_addr(&unquote(
                args.first().map(|s| s.as_str()).unwrap_or("0"),
                vars,
            ))?;
            let len: usize = args
                .get(1)
                .map(|a| unquote(a, vars).parse().unwrap_or(16))
                .unwrap_or(16);
            let h = bin
                .read_va(addr, len.min(256))
                .map(hex::encode)
                .unwrap_or_default();
            output.push(format!("0x{:x}: {}", addr, h));
            Ok(Some(h))
        }
        "patch_bytes" | "PatchByte" => {
            if args.len() < 2 {
                anyhow::bail!("patch_bytes(addr, hex) requires 2 arguments");
            }
            let addr = parse_hex_addr(&unquote(&args[0], vars))?;
            let hex_s = unquote(&args[1], vars);
            apply_patch(bin, overlay, addr, &hex_s, "script")?;
            *modified = true;
            output.push(format!("patched 0x{:x} <= {}", addr, hex_s));
            Ok(Some("ok".to_string()))
        }
        "list_funcs" | "Functions" => {
            for f in functions.iter().take(50) {
                output.push(format!("0x{:x}  {}", f.addr, f.name));
            }
            Ok(Some(functions.len().to_string()))
        }
        "search_bytes" | "find_binary" => {
            let pat = unquote(args.first().map(|s| s.as_str()).unwrap_or(""), vars);
            let hits = search_aob(bin, &pat, 20)?;
            for h in &hits {
                output.push(format!("hit 0x{:x} ({}): {}", h.addr, h.section, h.preview));
            }
            Ok(Some(
                hits.first()
                    .map(|h| format!("0x{:x}", h.addr))
                    .unwrap_or_else(|| "0".to_string()),
            ))
        }
        "xrefs_to" | "XrefsTo" => {
            let addr = parse_hex_addr(&unquote(
                args.first().map(|s| s.as_str()).unwrap_or("0"),
                vars,
            ))?;
            let hits: Vec<_> = xrefs.iter().filter(|x| x.to_addr == addr).collect();
            for x in hits.iter().take(30) {
                output.push(format!(
                    "0x{:x} ({}) -> 0x{:x}",
                    x.from_addr, x.from_func, x.to_addr
                ));
            }
            Ok(Some(hits.len().to_string()))
        }
        "disasm" | "GetDisasm" => {
            let addr = parse_hex_addr(&unquote(
                args.first().map(|s| s.as_str()).unwrap_or("0"),
                vars,
            ))?;
            let cnt: usize = args
                .get(1)
                .map(|a| unquote(a, vars).parse().unwrap_or(10))
                .unwrap_or(10);
            let insns = disasm_linear(bin, addr, cnt.min(50), Some(overlay), sym_names)?;
            for insn in &insns {
                output.push(format!(
                    "0x{:x}: {:<10} {}",
                    insn.addr, insn.mnemonic, insn.op_str
                ));
            }
            Ok(insns
                .first()
                .map(|i| format!("{} {}", i.mnemonic, i.op_str)))
        }
        "add_bkmk" => {
            if args.len() < 2 {
                anyhow::bail!("add_bkmk(addr, label) requires 2 arguments");
            }
            let addr = parse_hex_addr(&unquote(&args[0], vars))?;
            let label = unquote(&args[1], vars);
            let note = args.get(2).map(|a| unquote(a, vars)).unwrap_or_default();
            overlay.bookmarks.push(Bookmark {
                addr,
                label: label.clone(),
                note,
            });
            *modified = true;
            output.push(format!("bookmark @ 0x{:x}: {}", addr, label));
            Ok(Some("ok".to_string()))
        }
        "info" => {
            let s = format!(
                "{} | {} | {} | entry=0x{:x} | funcs={}",
                bin.info.format.as_str(),
                bin.info.arch.as_str(),
                bin.info.size,
                bin.info.entry_point,
                functions.len()
            );
            output.push(s.clone());
            Ok(Some(s))
        }
        other => {
            output.push(format!("[script] ignored unknown call: {}", other));
            Ok(None)
        }
    }
}
