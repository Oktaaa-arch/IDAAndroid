#![forbid(unsafe_code)]

use crate::model::{Bookmark, PatchEntry, StructDef, UserOverlay};
use anyhow::Result;
use rusqlite::{Connection, params};
use std::fs;
use std::path::Path;

pub fn save_ridb(path: &Path, target_sha256: &str, overlay: &UserOverlay) -> Result<()> {
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS renames (addr INTEGER PRIMARY KEY, name TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS comments (addr INTEGER PRIMARY KEY, text TEXT NOT NULL, repeatable INTEGER NOT NULL DEFAULT 0);
         CREATE TABLE IF NOT EXISTS bookmarks (addr INTEGER PRIMARY KEY, label TEXT NOT NULL, note TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS patches (id INTEGER PRIMARY KEY AUTOINCREMENT, addr INTEGER NOT NULL, file_offset INTEGER NOT NULL, orig_hex TEXT NOT NULL, new_hex TEXT NOT NULL, note TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS structs (name TEXT PRIMARY KEY, json TEXT NOT NULL);
         DELETE FROM renames;
         DELETE FROM comments;
         DELETE FROM bookmarks;
         DELETE FROM patches;
         DELETE FROM structs;",
    )?;

    conn.execute(
        "INSERT OR REPLACE INTO meta (k, v) VALUES ('sha256', ?1)",
        params![target_sha256],
    )?;
    for (addr, name) in &overlay.renames {
        conn.execute(
            "INSERT INTO renames (addr, name) VALUES (?1, ?2)",
            params![*addr as i64, name],
        )?;
    }
    for (addr, text) in &overlay.comments {
        conn.execute(
            "INSERT INTO comments (addr, text, repeatable) VALUES (?1, ?2, 0)",
            params![*addr as i64, text],
        )?;
    }
    for (addr, text) in &overlay.repeatable_comments {
        conn.execute(
            "INSERT OR REPLACE INTO comments (addr, text, repeatable) VALUES (?1, ?2, 1)",
            params![*addr as i64, text],
        )?;
    }
    for bm in &overlay.bookmarks {
        conn.execute(
            "INSERT OR REPLACE INTO bookmarks (addr, label, note) VALUES (?1, ?2, ?3)",
            params![bm.addr as i64, bm.label, bm.note],
        )?;
    }
    for p in &overlay.patches {
        conn.execute(
            "INSERT INTO patches (addr, file_offset, orig_hex, new_hex, note) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![p.addr as i64, p.file_offset as i64, p.orig_hex, p.new_hex, p.note],
        )?;
    }
    for s in &overlay.structs {
        let j = serde_json::to_string(s)?;
        conn.execute(
            "INSERT OR REPLACE INTO structs (name, json) VALUES (?1, ?2)",
            params![s.name, j],
        )?;
    }
    Ok(())
}

pub fn load_ridb(path: &Path) -> Result<(String, UserOverlay)> {
    let conn = Connection::open(path)?;
    let sha256: String = conn
        .query_row("SELECT v FROM meta WHERE k='sha256'", [], |r| r.get(0))
        .unwrap_or_default();
    let mut ov = UserOverlay::default();

    if let Ok(mut stmt) = conn.prepare("SELECT addr, name FROM renames") {
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?))
        })?;
        for row in rows.flatten() {
            ov.renames.insert(row.0, row.1);
        }
    }
    if let Ok(mut stmt) = conn.prepare("SELECT addr, text, repeatable FROM comments") {
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)? as u64,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        for (addr, text, rep) in rows.flatten() {
            if rep == 0 {
                ov.comments.insert(addr, text);
            } else {
                ov.repeatable_comments.insert(addr, text);
            }
        }
    }
    if let Ok(mut stmt) = conn.prepare("SELECT addr, label, note FROM bookmarks") {
        let rows = stmt.query_map([], |r| {
            Ok(Bookmark {
                addr: r.get::<_, i64>(0)? as u64,
                label: r.get(1)?,
                note: r.get(2)?,
            })
        })?;
        for bm in rows.flatten() {
            ov.bookmarks.push(bm);
        }
    }
    if let Ok(mut stmt) =
        conn.prepare("SELECT addr, file_offset, orig_hex, new_hex, note FROM patches")
    {
        let rows = stmt.query_map([], |r| {
            Ok(PatchEntry {
                addr: r.get::<_, i64>(0)? as u64,
                file_offset: r.get::<_, i64>(1)? as u64,
                orig_hex: r.get(2)?,
                new_hex: r.get(3)?,
                note: r.get(4)?,
            })
        })?;
        for p in rows.flatten() {
            ov.patches.push(p);
        }
    }
    if let Ok(mut stmt) = conn.prepare("SELECT json FROM structs") {
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for j in rows.flatten() {
            if let Ok(sd) = serde_json::from_str::<StructDef>(&j) {
                ov.structs.push(sd);
            }
        }
    }

    Ok((sha256, ov))
}

pub fn export_idc(path: &Path, overlay: &UserOverlay) -> Result<()> {
    let mut s = String::from("#include <idc.idc>\n\nstatic main()\n{\n");
    for (addr, name) in &overlay.renames {
        let esc = name.replace('"', "\\\"");
        s.push_str(&format!(
            "    set_name(0x{:X}, \"{}\", SN_NOWARN);\n",
            addr, esc
        ));
    }
    for (addr, cmt) in &overlay.comments {
        let esc = cmt.replace('"', "\\\"");
        s.push_str(&format!("    set_cmt(0x{:X}, \"{}\", 0);\n", addr, esc));
    }
    for (addr, cmt) in &overlay.repeatable_comments {
        let esc = cmt.replace('"', "\\\"");
        s.push_str(&format!("    set_cmt(0x{:X}, \"{}\", 1);\n", addr, esc));
    }
    s.push_str("}\n");
    fs::write(path, s)?;
    Ok(())
}

pub fn export_json(path: &Path, overlay: &UserOverlay) -> Result<()> {
    let s = serde_json::to_string_pretty(overlay)?;
    fs::write(path, s)?;
    Ok(())
}

pub fn import_json(path: &Path) -> Result<UserOverlay> {
    let s = fs::read_to_string(path)?;
    Ok(serde_json::from_str(&s)?)
}
