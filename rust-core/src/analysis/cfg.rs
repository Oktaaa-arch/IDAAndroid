#![forbid(unsafe_code)]

use crate::disasm::disasm_function;
use crate::loader::LoadedBinary;
use crate::model::{
    BasicBlock, CallGraph, CallGraphEdge, CallGraphNode, CfgEdge, CfgGraph, EdgeKind, FunctionInfo,
    InsnKind, UserOverlay,
};
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};

pub fn build_cfg(
    bin: &LoadedBinary,
    func_addr: u64,
    func_name: &str,
    overlay: Option<&UserOverlay>,
    sym_names: &BTreeMap<u64, String>,
) -> Result<CfgGraph> {
    let insns = disasm_function(bin, func_addr, 400, overlay, sym_names)?;
    if insns.is_empty() {
        return Ok(CfgGraph {
            func_addr,
            func_name: func_name.to_string(),
            blocks: Vec::new(),
            edges: Vec::new(),
            total_width: 300.0,
            total_height: 160.0,
        });
    }

    let addr_set: BTreeSet<u64> = insns.iter().map(|i| i.addr).collect();
    let mut leaders: BTreeSet<u64> = BTreeSet::new();
    leaders.insert(insns[0].addr);

    for (idx, insn) in insns.iter().enumerate() {
        match insn.kind {
            InsnKind::CondJump => {
                if let Some(t) = insn.target
                    && addr_set.contains(&t)
                {
                    leaders.insert(t);
                }
                if let Some(next) = insns.get(idx + 1) {
                    leaders.insert(next.addr);
                }
            }
            InsnKind::Jump => {
                if let Some(t) = insn.target
                    && addr_set.contains(&t)
                {
                    leaders.insert(t);
                }
                if let Some(next) = insns.get(idx + 1) {
                    leaders.insert(next.addr);
                }
            }
            InsnKind::Return => {
                if let Some(next) = insns.get(idx + 1) {
                    leaders.insert(next.addr);
                }
            }
            _ => {}
        }
    }

    let leader_vec: Vec<u64> = leaders.into_iter().collect();
    let mut addr_to_block: BTreeMap<u64, usize> = BTreeMap::new();
    let mut blocks: Vec<BasicBlock> = Vec::new();

    for (bid, &start) in leader_vec.iter().enumerate() {
        let next_start = leader_vec.get(bid + 1).copied().unwrap_or(u64::MAX);
        let b_insns: Vec<_> = insns
            .iter()
            .filter(|i| i.addr >= start && i.addr < next_start)
            .cloned()
            .collect();
        if b_insns.is_empty() {
            continue;
        }
        let end_addr = b_insns
            .last()
            .map(|i| i.addr.saturating_add(i.size as u64))
            .unwrap_or(start);
        let max_line = b_insns
            .iter()
            .map(|i| i.mnemonic.len() + i.op_str.len() + 14)
            .max()
            .unwrap_or(24) as f32;
        let width = (max_line * 7.8).clamp(220.0, 460.0);
        let height = 34.0 + (b_insns.len() as f32 * 18.0);
        let actual_id = blocks.len();
        addr_to_block.insert(start, actual_id);
        blocks.push(BasicBlock {
            id: actual_id,
            start_addr: start,
            end_addr,
            instructions: b_insns,
            x: 0.0,
            y: 0.0,
            width,
            height,
            layer: 0,
        });
    }

    let mut edges: Vec<CfgEdge> = Vec::new();
    for (bid, blk) in blocks.iter().enumerate() {
        let Some(last) = blk.instructions.last() else {
            continue;
        };
        let fallthrough = blk.end_addr;
        match last.kind {
            InsnKind::CondJump => {
                if let Some(t) = last.target
                    && let Some(&to) = addr_to_block.get(&t)
                {
                    edges.push(CfgEdge {
                        from_block: bid,
                        to_block: to,
                        kind: EdgeKind::TrueBranch,
                    });
                }
                if let Some(&to) = addr_to_block.get(&fallthrough) {
                    edges.push(CfgEdge {
                        from_block: bid,
                        to_block: to,
                        kind: EdgeKind::FalseBranch,
                    });
                }
            }
            InsnKind::Jump => {
                if let Some(t) = last.target
                    && let Some(&to) = addr_to_block.get(&t)
                {
                    edges.push(CfgEdge {
                        from_block: bid,
                        to_block: to,
                        kind: EdgeKind::Unconditional,
                    });
                }
            }
            InsnKind::Return => {}
            _ => {
                if let Some(&to) = addr_to_block.get(&fallthrough) {
                    edges.push(CfgEdge {
                        from_block: bid,
                        to_block: to,
                        kind: EdgeKind::Unconditional,
                    });
                }
            }
        }
    }

    // BFS layering for readable top-down layout
    let mut visited = BTreeSet::new();
    let mut queue = std::collections::VecDeque::new();
    if !blocks.is_empty() {
        visited.insert(0usize);
        queue.push_back((0usize, 0usize));
    }
    while let Some((b, layer)) = queue.pop_front() {
        blocks[b].layer = layer;
        for e in &edges {
            if e.from_block == b && visited.insert(e.to_block) {
                queue.push_back((e.to_block, layer + 1));
            }
        }
    }

    let mut layers: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for blk in &blocks {
        layers.entry(blk.layer).or_default().push(blk.id);
    }

    let mut cur_y = 28.0f32;
    let gap_x = 56.0f32;
    let gap_y = 72.0f32;
    let max_row_w: f32 = layers
        .values()
        .map(|ids| {
            ids.iter().map(|&id| blocks[id].width).sum::<f32>()
                + gap_x * (ids.len().saturating_sub(1) as f32)
        })
        .fold(400.0f32, f32::max);
    let total_width = max_row_w + 64.0;

    for ids in layers.values() {
        let row_width: f32 = ids.iter().map(|&id| blocks[id].width).sum::<f32>()
            + gap_x * (ids.len().saturating_sub(1) as f32);
        let mut cur_x = ((total_width - row_width) / 2.0).max(32.0);
        let mut max_h = 0.0f32;
        for &id in ids {
            blocks[id].x = cur_x;
            blocks[id].y = cur_y;
            cur_x += blocks[id].width + gap_x;
            if blocks[id].height > max_h {
                max_h = blocks[id].height;
            }
        }
        cur_y += max_h + gap_y;
    }

    Ok(CfgGraph {
        func_addr,
        func_name: func_name.to_string(),
        blocks,
        edges,
        total_width,
        total_height: cur_y.max(200.0),
    })
}

pub fn build_call_graph(
    bin: &LoadedBinary,
    root_addr: u64,
    functions: &[FunctionInfo],
    overlay: Option<&UserOverlay>,
    sym_names: &BTreeMap<u64, String>,
) -> Result<CallGraph> {
    let func_map: BTreeMap<u64, String> =
        functions.iter().map(|f| (f.addr, f.name.clone())).collect();

    let mut nodes: BTreeMap<u64, CallGraphNode> = BTreeMap::new();
    let mut edges: Vec<CallGraphEdge> = Vec::new();
    let mut seen_edges: BTreeSet<(u64, u64)> = BTreeSet::new();

    let root_name = func_map
        .get(&root_addr)
        .cloned()
        .unwrap_or_else(|| format!("sub_{:x}", root_addr));
    nodes.insert(
        root_addr,
        CallGraphNode {
            addr: root_addr,
            name: root_name,
            x: 240.0,
            y: 30.0,
            is_root: true,
        },
    );

    let insns = disasm_function(bin, root_addr, 400, overlay, sym_names).unwrap_or_default();
    let mut caldees = Vec::new();
    for insn in &insns {
        if insn.kind == InsnKind::Call
            && let Some(t) = insn.target
            && seen_edges.insert((root_addr, t))
        {
            caldees.push(t);
            edges.push(CallGraphEdge {
                from_addr: root_addr,
                to_addr: t,
            });
            if caldees.len() >= 24 {
                break;
            }
        }
    }

    for (i, t) in caldees.into_iter().enumerate() {
        let name = func_map
            .get(&t)
            .or_else(|| sym_names.get(&t))
            .cloned()
            .unwrap_or_else(|| format!("sub_{:x}", t));
        let col = (i % 4) as f32;
        let row = (i / 4) as f32;
        nodes.entry(t).or_insert_with(|| CallGraphNode {
            addr: t,
            name,
            x: 24.0 + col * 200.0,
            y: 140.0 + row * 90.0,
            is_root: false,
        });
    }

    Ok(CallGraph {
        root_addr,
        nodes: nodes.into_values().collect(),
        edges,
    })
}
