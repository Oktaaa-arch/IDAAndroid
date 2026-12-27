#![forbid(unsafe_code)]

use crate::loader::LoadedBinary;
use crate::model::FunctionInfo;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SdkMethod {
    pub name: String,
    pub demangled: String,
    pub addr: u64,
    pub kind: String, // "method" | "vtable" | "typeinfo" | "jni" | "dex"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SdkClass {
    pub name: String,
    pub vtable_addr: Option<u64>,
    pub typeinfo_addr: Option<u64>,
    pub methods: Vec<SdkMethod>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SdkDumpResult {
    pub binary_name: String,
    pub arch: String,
    pub class_count: usize,
    pub method_count: usize,
    pub vtable_count: usize,
    pub jni_count: usize,
    pub engine_hints: Vec<String>,
    pub classes: Vec<SdkClass>,
    pub jni_exports: Vec<SdkMethod>,
    pub sdk_hpp: String,
    pub offsets_txt: String,
    pub saved_files: Vec<String>,
}

fn sanitize_ident(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, '_');
    }
    out
}

pub fn generate_sdk_dump(
    bin: &LoadedBinary,
    functions: &[FunctionInfo],
    filter: &str,
    out_dir: Option<&Path>,
) -> Result<SdkDumpResult> {
    let q = filter.trim().to_ascii_lowercase();
    let mut classes_map: BTreeMap<String, SdkClass> = BTreeMap::new();
    let mut jni_exports: Vec<SdkMethod> = Vec::new();
    let mut engine_hints_set = std::collections::BTreeSet::new();
    let mut vtable_count = 0usize;
    let mut method_count = 0usize;

    let mut consider = |name: &str, demangled: &str, addr: u64, kind: &str| {
        if addr == 0 {
            return;
        }
        let low_dem = demangled.to_ascii_lowercase();
        let low_name = name.to_ascii_lowercase();
        if !q.is_empty() && !low_dem.contains(&q) && !low_name.contains(&q) {
            return;
        }

        // Engine fingerprint hints
        for (needle, label) in [
            ("il2cpp_", "Unity IL2CPP"),
            ("mono_", "Unity Mono"),
            ("uobject", "Unreal Engine (UObject)"),
            ("guobjectarray", "Unreal Engine (GUObjectArray)"),
            ("gnames", "Unreal Engine (GNames)"),
            ("physx", "NVIDIA PhysX"),
            ("nv::cloth", "NVIDIA NvCloth"),
            ("cocos2d", "Cocos2d-x"),
            ("lua_", "Embedded Lua"),
        ] {
            if low_dem.contains(needle) || low_name.contains(needle) {
                engine_hints_set.insert(label.to_string());
            }
        }

        if name.starts_with("Java_") || name == "JNI_OnLoad" || name == "JNI_OnUnload" {
            jni_exports.push(SdkMethod {
                name: name.to_string(),
                demangled: demangled.to_string(),
                addr,
                kind: "jni".to_string(),
            });
            return;
        }

        if let Some(cls) = demangled.strip_prefix("vtable for ") {
            let key = cls.trim().to_string();
            let entry = classes_map.entry(key.clone()).or_insert_with(|| SdkClass {
                name: key,
                vtable_addr: None,
                typeinfo_addr: None,
                methods: Vec::new(),
            });
            entry.vtable_addr = Some(addr);
            vtable_count += 1;
            return;
        }

        if let Some(cls) = demangled.strip_prefix("typeinfo for ") {
            let key = cls.trim().to_string();
            let entry = classes_map.entry(key.clone()).or_insert_with(|| SdkClass {
                name: key,
                vtable_addr: None,
                typeinfo_addr: None,
                methods: Vec::new(),
            });
            entry.typeinfo_addr = Some(addr);
            return;
        }

        if let Some((cls_part, rest)) = demangled.split_once("::") {
            let base = demangled.substring_before_paren();
            let (cls_name, meth_name) = if let Some(idx) = base.rfind("::") {
                (&base[..idx], &base[idx + 2..])
            } else {
                (cls_part, rest)
            };
            if cls_name.is_empty() || cls_name.len() > 140 {
                return;
            }
            let entry = classes_map
                .entry(cls_name.to_string())
                .or_insert_with(|| SdkClass {
                    name: cls_name.to_string(),
                    vtable_addr: None,
                    typeinfo_addr: None,
                    methods: Vec::new(),
                });
            if entry.methods.len() < 120 {
                entry.methods.push(SdkMethod {
                    name: meth_name.to_string(),
                    demangled: demangled.to_string(),
                    addr,
                    kind: kind.to_string(),
                });
                method_count += 1;
            }
        }
    };

    for sym in &bin.symbols {
        consider(&sym.name, &sym.demangled, sym.addr, &sym.kind);
    }
    for exp in &bin.exports {
        consider(&exp.name, &exp.demangled, exp.addr, "export");
    }
    for f in functions.iter().take(5000) {
        if !f.is_auto {
            consider(&f.name, &f.demangled, f.addr, "func");
        }
    }

    if let Some(dex) = &bin.dex {
        engine_hints_set.insert("Android DEX".to_string());
        for (cls, full, addr) in dex.methods.iter().take(5000) {
            let entry = classes_map.entry(cls.clone()).or_insert_with(|| SdkClass {
                name: cls.clone(),
                vtable_addr: None,
                typeinfo_addr: None,
                methods: Vec::new(),
            });
            if entry.methods.len() < 120 {
                entry.methods.push(SdkMethod {
                    name: full.clone(),
                    demangled: full.clone(),
                    addr: *addr,
                    kind: "dex".to_string(),
                });
                method_count += 1;
            }
        }
    }

    // Dedup JNI list
    jni_exports.sort_by_key(|m| m.addr);
    jni_exports.dedup_by_key(|m| (m.addr, m.name.clone()));

    let mut classes: Vec<SdkClass> = classes_map.into_values().collect();
    classes.sort_by(|a, b| {
        b.methods
            .len()
            .cmp(&a.methods.len())
            .then_with(|| a.name.cmp(&b.name))
    });
    let class_count = classes.len();
    let preview_classes: Vec<SdkClass> = classes.iter().take(150).cloned().collect();
    let engine_hints: Vec<String> = engine_hints_set.into_iter().collect();

    let binary_name = Path::new(&bin.info.path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| bin.info.path.clone());

    // Build SDK.hpp
    let mut hpp = String::with_capacity(16_384);
    hpp.push_str("#pragma once\n// Generated by IDA-RS Android SDK Dumper\n");
    hpp.push_str(&format!(
        "// Target: {} ({} / {})\n",
        binary_name,
        bin.info.format.as_str(),
        bin.info.arch.as_str()
    ));
    hpp.push_str(&format!(
        "// Classes: {} | Methods: {} | VTables: {} | JNI: {}\n",
        class_count,
        method_count,
        vtable_count,
        jni_exports.len()
    ));
    if !engine_hints.is_empty() {
        hpp.push_str(&format!("// Engine Hints: {}\n", engine_hints.join(", ")));
    }
    hpp.push_str("#include <cstdint>\n\nnamespace SDK {\n\n");

    if !jni_exports.is_empty() {
        hpp.push_str("namespace JNI {\n");
        for m in jni_exports.iter().take(200) {
            hpp.push_str(&format!(
                "    static constexpr uintptr_t {} = 0x{:X};\n",
                sanitize_ident(&m.name),
                m.addr
            ));
        }
        hpp.push_str("} // namespace JNI\n\n");
    }

    for cls in preview_classes.iter().take(120) {
        hpp.push_str(&format!("struct {} {{\n", sanitize_ident(&cls.name)));
        if let Some(vt) = cls.vtable_addr {
            hpp.push_str(&format!(
                "    static constexpr uintptr_t VTABLE = 0x{:X};\n",
                vt
            ));
        }
        if let Some(ti) = cls.typeinfo_addr {
            hpp.push_str(&format!(
                "    static constexpr uintptr_t TYPEINFO = 0x{:X};\n",
                ti
            ));
        }
        for m in cls.methods.iter().take(32) {
            hpp.push_str(&format!(
                "    static constexpr uintptr_t fn_{} = 0x{:X}; // {}\n",
                sanitize_ident(&m.name),
                m.addr,
                m.demangled.chars().take(80).collect::<String>()
            ));
        }
        hpp.push_str("};\n\n");
    }
    hpp.push_str("} // namespace SDK\n");

    // Build sdk_offsets.txt
    let mut txt = String::with_capacity(16_384);
    for m in &jni_exports {
        txt.push_str(&format!("0x{:08X}  [JNI] {}\n", m.addr, m.name));
    }
    for cls in &preview_classes {
        if let Some(vt) = cls.vtable_addr {
            txt.push_str(&format!("0x{:08X}  [VTABLE] {}\n", vt, cls.name));
        }
        for m in &cls.methods {
            txt.push_str(&format!("0x{:08X}  {}::{}\n", m.addr, cls.name, m.name));
        }
    }

    let mut saved_files = Vec::new();
    if let Some(dir) = out_dir {
        fs::create_dir_all(dir)?;
        let hpp_path = dir.join("SDK.hpp");
        let txt_path = dir.join("sdk_offsets.txt");
        let json_path = dir.join("sdk_dump.json");
        fs::write(&hpp_path, &hpp)?;
        fs::write(&txt_path, &txt)?;
        let result_meta = serde_json::json!({
            "binary": binary_name,
            "arch": bin.info.arch.as_str(),
            "class_count": class_count,
            "method_count": method_count,
            "vtable_count": vtable_count,
            "jni_count": jni_exports.len(),
            "engine_hints": engine_hints,
            "classes": preview_classes,
            "jni_exports": jni_exports,
        });
        fs::write(&json_path, serde_json::to_string_pretty(&result_meta)?)?;
        saved_files.push(hpp_path.display().to_string());
        saved_files.push(txt_path.display().to_string());
        saved_files.push(json_path.display().to_string());
    }

    Ok(SdkDumpResult {
        binary_name,
        arch: bin.info.arch.as_str().to_string(),
        class_count,
        method_count,
        vtable_count,
        jni_count: jni_exports.len(),
        engine_hints,
        classes: preview_classes,
        jni_exports,
        sdk_hpp: hpp,
        offsets_txt: txt,
        saved_files,
    })
}

trait StrBeforeParen {
    fn substring_before_paren(&self) -> &str;
}
impl StrBeforeParen for str {
    fn substring_before_paren(&self) -> &str {
        self.split('(').next().unwrap_or(self)
    }
}
