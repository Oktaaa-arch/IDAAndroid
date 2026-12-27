#![forbid(unsafe_code)]

use crate::model::Symbol;
use anyhow::Result;
use pdb::FallibleIterator;
use std::fs::File;
use std::path::Path;

pub fn load_pdb_symbols(path: &Path) -> Result<Vec<Symbol>> {
    let file = File::open(path)?;
    let mut pdb = pdb::PDB::open(file)?;
    let addr_map = pdb.address_map()?;
    let symbol_table = pdb.global_symbols()?;
    let mut iter = symbol_table.iter();
    let mut symbols = Vec::new();

    while let Some(sym) = iter.next()? {
        if let Ok(pdb::SymbolData::Public(data)) = sym.parse()
            && let Some(rva) = data.offset.to_rva(&addr_map)
        {
            let name = data.name.to_string().into_owned();
            symbols.push(Symbol {
                demangled: name.clone(),
                name,
                addr: u64::from(rva.0),
                size: 0,
                kind: if data.function { "func" } else { "data" }.to_string(),
                section: "pdb".to_string(),
            });
            if symbols.len() >= 10_000 {
                break;
            }
        }
    }

    Ok(symbols)
}
