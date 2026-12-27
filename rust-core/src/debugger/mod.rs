#![forbid(unsafe_code)]

use crate::model::GdbState;
use anyhow::{Result, bail};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

pub struct GdbClient {
    stream: TcpStream,
    endpoint: String,
    pub breakpoints: Vec<u64>,
    pub stop_reason: String,
}

fn gdb_checksum(payload: &str) -> u8 {
    payload.bytes().fold(0u8, |acc, b| acc.wrapping_add(b))
}

impl GdbClient {
    pub fn connect(host_port: &str) -> Result<Self> {
        let stream = TcpStream::connect(host_port)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        Ok(Self {
            stream,
            endpoint: host_port.to_string(),
            breakpoints: Vec::new(),
            stop_reason: "connected".to_string(),
        })
    }

    pub fn send_packet(&mut self, payload: &str) -> Result<String> {
        let csum = gdb_checksum(payload);
        let pkt = format!("${}#{:02x}", payload, csum);
        self.stream.write_all(pkt.as_bytes())?;
        self.stream.flush()?;

        let mut buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 512];
        let mut in_pkt = false;
        let mut post_hash = 0usize;
        loop {
            let n = self.stream.read(&mut tmp)?;
            if n == 0 {
                break;
            }
            for &b in &tmp[..n] {
                if !in_pkt {
                    if b == b'$' {
                        in_pkt = true;
                        buf.clear();
                    }
                } else if post_hash > 0 {
                    post_hash += 1;
                    if post_hash >= 3 {
                        let _ = self.stream.write_all(b"+");
                        return Ok(String::from_utf8_lossy(&buf).into_owned());
                    }
                } else if b == b'#' {
                    post_hash = 1;
                } else {
                    buf.push(b);
                }
            }
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    pub fn read_regs(&mut self) -> Result<BTreeMap<String, String>> {
        let raw = self.send_packet("g")?;
        let mut regs = BTreeMap::new();
        // Parse 64-bit little-endian hex words (ARM64/x86-64)
        let chunk_len = 16;
        let count = raw.len() / chunk_len;
        for i in 0..count.min(34) {
            let hex_chunk = &raw[i * chunk_len..(i + 1) * chunk_len];
            if let Ok(bytes) = hex::decode(hex_chunk)
                && bytes.len() == 8
            {
                let val = u64::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]);
                regs.insert(format!("r{:02}", i), format!("0x{:016x}", val));
            }
        }
        Ok(regs)
    }

    pub fn read_mem(&mut self, addr: u64, size: usize) -> Result<String> {
        let cmd = format!("m{:x},{:x}", addr, size.min(4096));
        let reply = self.send_packet(&cmd)?;
        if reply.starts_with('E') {
            bail!("GDB read_mem error: {}", reply);
        }
        Ok(reply)
    }

    pub fn write_mem(&mut self, addr: u64, hex_data: &str) -> Result<()> {
        let clean: String = hex_data.chars().filter(|c| !c.is_whitespace()).collect();
        let cmd = format!("M{:x},{:x}:{}", addr, clean.len() / 2, clean);
        let reply = self.send_packet(&cmd)?;
        if reply != "OK" {
            bail!("GDB write_mem error: {}", reply);
        }
        Ok(())
    }

    pub fn set_bp(&mut self, addr: u64) -> Result<()> {
        let cmd = format!("Z0,{:x},4", addr);
        let reply = self.send_packet(&cmd)?;
        if reply == "OK" && !self.breakpoints.contains(&addr) {
            self.breakpoints.push(addr);
        }
        Ok(())
    }

    pub fn del_bp(&mut self, addr: u64) -> Result<()> {
        let cmd = format!("z0,{:x},4", addr);
        let _ = self.send_packet(&cmd)?;
        self.breakpoints.retain(|&b| b != addr);
        Ok(())
    }

    pub fn step(&mut self) -> Result<String> {
        let r = self.send_packet("s")?;
        self.stop_reason = r.clone();
        Ok(r)
    }

    pub fn cont(&mut self) -> Result<String> {
        let r = self.send_packet("c")?;
        self.stop_reason = r.clone();
        Ok(r)
    }

    pub fn state(&mut self) -> GdbState {
        let regs = self.read_regs().unwrap_or_default();
        GdbState {
            connected: true,
            endpoint: self.endpoint.clone(),
            stop_reason: self.stop_reason.clone(),
            registers: regs,
            breakpoints: self.breakpoints.clone(),
        }
    }
}
