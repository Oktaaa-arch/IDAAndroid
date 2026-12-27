use libc::{c_int, c_void, iovec, pid_t};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::mem::zeroed;
use std::os::unix::fs::OpenOptionsExt;

#[repr(C)]
#[derive(Clone, Copy)]
struct UserPtRegs {
    regs: [u64; 31],
    sp: u64,
    pc: u64,
    pstate: u64,
}

#[derive(Deserialize)]
struct Req {
    id: u64,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Serialize)]
struct Resp {
    id: u64,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

impl Resp {
    fn ok(id: u64, v: Value) -> Self {
        Self {
            id,
            ok: true,
            result: Some(v),
            error: None,
        }
    }
    fn err(id: u64, msg: impl Into<String>) -> Self {
        Self {
            id,
            ok: false,
            result: None,
            error: Some(msg.into()),
        }
    }
}

struct DbgState {
    attached_pid: Option<pid_t>,
    breakpoints: BTreeMap<u64, u32>, // addr -> original 4-byte ARM64 instruction
}

const NT_PRSTATUS: c_int = 1;
const ARM64_BRK0: u32 = 0xD420_0000;

impl DbgState {
    fn new() -> Self {
        Self {
            attached_pid: None,
            breakpoints: BTreeMap::new(),
        }
    }

    fn require_pid(&self) -> Result<pid_t, String> {
        self.attached_pid
            .ok_or_else(|| "Not attached to any process".to_string())
    }

    fn read_mem(&self, pid: pid_t, addr: u64, size: usize) -> Result<Vec<u8>, String> {
        let len = size.clamp(1, 65536);
        let mut buf = vec![0u8; len];
        let local = iovec {
            iov_base: buf.as_mut_ptr() as *mut c_void,
            iov_len: len,
        };
        let remote = iovec {
            iov_base: addr as *mut c_void,
            iov_len: len,
        };
        let n = unsafe { libc::process_vm_readv(pid, &local, 1, &remote, 1, 0) };
        if n > 0 {
            buf.truncate(n as usize);
            return Ok(buf);
        }
        // Fallback to /proc/<pid>/mem
        let path = format!("/proc/{}/mem", pid);
        let mut f = fs::File::open(&path).map_err(|e| format!("open {path}: {e}"))?;
        f.seek(SeekFrom::Start(addr))
            .map_err(|e| format!("seek 0x{addr:x}: {e}"))?;
        let r = f.read(&mut buf).map_err(|e| format!("read: {e}"))?;
        buf.truncate(r);
        Ok(buf)
    }

    fn write_mem(&self, pid: pid_t, addr: u64, data: &[u8]) -> Result<(), String> {
        let path = format!("/proc/{}/mem", pid);
        let mut f = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_RDWR)
            .open(&path)
            .map_err(|e| format!("open {path}: {e}"))?;
        f.seek(SeekFrom::Start(addr))
            .map_err(|e| format!("seek 0x{addr:x}: {e}"))?;
        f.write_all(data).map_err(|e| format!("write: {e}"))?;
        Ok(())
    }

    fn get_regs(&self, pid: pid_t) -> Result<UserPtRegs, String> {
        let mut regs: UserPtRegs = unsafe { zeroed() };
        let mut iov = iovec {
            iov_base: (&mut regs as *mut UserPtRegs) as *mut c_void,
            iov_len: std::mem::size_of::<UserPtRegs>(),
        };
        let r = unsafe {
            libc::ptrace(
                libc::PTRACE_GETREGSET,
                pid,
                NT_PRSTATUS as *mut c_void,
                &mut iov as *mut iovec as *mut c_void,
            )
        };
        if r != 0 {
            return Err(format!("PTRACE_GETREGSET failed: {}", io::Error::last_os_error()));
        }
        Ok(regs)
    }

    fn set_regs(&self, pid: pid_t, mut regs: UserPtRegs) -> Result<(), String> {
        let mut iov = iovec {
            iov_base: (&mut regs as *mut UserPtRegs) as *mut c_void,
            iov_len: std::mem::size_of::<UserPtRegs>(),
        };
        let r = unsafe {
            libc::ptrace(
                libc::PTRACE_SETREGSET,
                pid,
                NT_PRSTATUS as *mut c_void,
                &mut iov as *mut iovec as *mut c_void,
            )
        };
        if r != 0 {
            return Err(format!("PTRACE_SETREGSET failed: {}", io::Error::last_os_error()));
        }
        Ok(())
    }

    fn regs_json(&self, pid: pid_t) -> Result<Value, String> {
        let r = self.get_regs(pid)?;
        let mut m = BTreeMap::new();
        for (i, v) in r.regs.iter().enumerate() {
            m.insert(format!("x{:02}", i), format!("0x{:016x}", v));
        }
        m.insert("sp".to_string(), format!("0x{:016x}", r.sp));
        m.insert("pc".to_string(), format!("0x{:016x}", r.pc));
        m.insert("pstate".to_string(), format!("0x{:016x}", r.pstate));
        Ok(json!(m))
    }

    fn handle(&mut self, req: &Req) -> Resp {
        match self.dispatch(req) {
            Ok(v) => Resp::ok(req.id, v),
            Err(e) => Resp::err(req.id, e),
        }
    }

    fn dispatch(&mut self, req: &Req) -> Result<Value, String> {
        match req.method.as_str() {
            "ping" => Ok(json!({
                "uid": unsafe { libc::getuid() },
                "pid": unsafe { libc::getpid() },
                "attached_pid": self.attached_pid,
                "arch": "arm64",
            })),
            "list_processes" => {
                let mut procs = Vec::new();
                if let Ok(entries) = fs::read_dir("/proc") {
                    for e in entries.flatten() {
                        let name = e.file_name().to_string_lossy().into_owned();
                        if let Ok(pid) = name.parse::<i32>() {
                            let cmdline = fs::read_to_string(format!("/proc/{pid}/cmdline"))
                                .unwrap_or_default()
                                .replace('\0', " ")
                                .trim()
                                .to_string();
                            let comm = fs::read_to_string(format!("/proc/{pid}/comm"))
                                .unwrap_or_default()
                                .trim()
                                .to_string();
                            let display = if cmdline.is_empty() { comm } else { cmdline };
                            if !display.is_empty() {
                                procs.push(json!({ "pid": pid, "name": display }));
                            }
                        }
                    }
                }
                Ok(json!(procs))
            }
            "maps" => {
                let pid = req
                    .params
                    .get("pid")
                    .and_then(|v| v.as_i64())
                    .map(|p| p as pid_t)
                    .or(self.attached_pid)
                    .ok_or_else(|| "Missing pid".to_string())?;
                let content = fs::read_to_string(format!("/proc/{pid}/maps"))
                    .map_err(|e| format!("read maps: {e}"))?;
                let lines: Vec<&str> = content.lines().take(500).collect();
                Ok(json!(lines))
            }
            "attach" => {
                let pid = req
                    .params
                    .get("pid")
                    .and_then(|v| v.as_i64())
                    .ok_or_else(|| "Missing pid".to_string())? as pid_t;
                let r = unsafe { libc::ptrace(libc::PTRACE_ATTACH, pid, 0, 0) };
                if r != 0 {
                    Err(format!("PTRACE_ATTACH({pid}) failed: {}", io::Error::last_os_error()))
                } else {
                    let mut status: c_int = 0;
                    unsafe { libc::waitpid(pid, &mut status, 0) };
                    self.attached_pid = Some(pid);
                    self.breakpoints.clear();
                    Ok(json!({ "attached": pid, "status": status }))
                }
            }
            "detach" => {
                if let Some(pid) = self.attached_pid.take() {
                    // Restore software breakpoints before detaching
                    for (addr, orig) in self.breakpoints.clone() {
                        let _ = self.write_mem(pid, addr, &orig.to_le_bytes());
                    }
                    self.breakpoints.clear();
                    unsafe { libc::ptrace(libc::PTRACE_DETACH, pid, 0, 0) };
                }
                Ok(json!({ "detached": true }))
            }
            "regs" => self.require_pid().and_then(|pid| self.regs_json(pid)),
            "set_reg" => self.require_pid().and_then(|pid| {
                let name = req
                    .params
                    .get("name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Missing name".to_string())?;
                let val_s = req
                    .params
                    .get("value")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Missing value".to_string())?;
                let val = parse_u64(val_s)?;
                let mut regs = self.get_regs(pid)?;
                if name == "sp" {
                    regs.sp = val;
                } else if name == "pc" {
                    regs.pc = val;
                } else if name == "pstate" {
                    regs.pstate = val;
                } else if let Some(idx_s) = name.strip_prefix('x') {
                    let idx: usize = idx_s.parse().map_err(|_| "Bad reg index".to_string())?;
                    if idx >= 31 {
                        return Err("Reg index out of range".to_string());
                    }
                    regs.regs[idx] = val;
                } else {
                    return Err(format!("Unknown register: {name}"));
                }
                self.set_regs(pid, regs)?;
                self.regs_json(pid)
            }),
            "read_mem" => {
                let pid = req
                    .params
                    .get("pid")
                    .and_then(|v| v.as_i64())
                    .map(|p| p as pid_t)
                    .or(self.attached_pid)
                    .ok_or_else(|| "Missing pid".to_string())?;
                let addr = parse_u64(
                    req.params
                        .get("addr")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| "Missing addr".to_string())?,
                )?;
                let size = req.params.get("size").and_then(|v| v.as_u64()).unwrap_or(64) as usize;
                let data = self.read_mem(pid, addr, size)?;
                Ok(json!({ "addr": format!("0x{:x}", addr), "hex": hex::encode(data) }))
            }
            "write_mem" => self.require_pid().and_then(|pid| {
                let addr = parse_u64(
                    req.params
                        .get("addr")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| "Missing addr".to_string())?,
                )?;
                let hex_s = req
                    .params
                    .get("hex")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Missing hex".to_string())?;
                let bytes = hex::decode(hex_s.replace(' ', "")).map_err(|e| e.to_string())?;
                self.write_mem(pid, addr, &bytes)?;
                Ok(json!({ "ok": true, "written": bytes.len() }))
            }),
            "set_bp" => self.require_pid().and_then(|pid| {
                let addr = parse_u64(
                    req.params
                        .get("addr")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| "Missing addr".to_string())?,
                )?;
                if !self.breakpoints.contains_key(&addr) {
                    let orig_bytes = self.read_mem(pid, addr, 4)?;
                    if orig_bytes.len() == 4 {
                        let orig = u32::from_le_bytes([
                            orig_bytes[0],
                            orig_bytes[1],
                            orig_bytes[2],
                            orig_bytes[3],
                        ]);
                        self.write_mem(pid, addr, &ARM64_BRK0.to_le_bytes())?;
                        self.breakpoints.insert(addr, orig);
                    }
                }
                let bps: Vec<String> = self.breakpoints.keys().map(|a| format!("0x{:x}", a)).collect();
                Ok(json!({ "breakpoints": bps }))
            }),
            "del_bp" => self.require_pid().and_then(|pid| {
                let addr = parse_u64(
                    req.params
                        .get("addr")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| "Missing addr".to_string())?,
                )?;
                if let Some(orig) = self.breakpoints.remove(&addr) {
                    self.write_mem(pid, addr, &orig.to_le_bytes())?;
                }
                let bps: Vec<String> = self.breakpoints.keys().map(|a| format!("0x{:x}", a)).collect();
                Ok(json!({ "breakpoints": bps }))
            }),
            "step" => self.require_pid().and_then(|pid| {
                let r = unsafe { libc::ptrace(libc::PTRACE_SINGLESTEP, pid, 0, 0) };
                if r != 0 {
                    return Err(format!("PTRACE_SINGLESTEP failed: {}", io::Error::last_os_error()));
                }
                let mut status: c_int = 0;
                unsafe { libc::waitpid(pid, &mut status, 0) };
                Ok(json!({ "status": status, "regs": self.regs_json(pid)? }))
            }),
            "cont" => self.require_pid().and_then(|pid| {
                let r = unsafe { libc::ptrace(libc::PTRACE_CONT, pid, 0, 0) };
                if r != 0 {
                    return Err(format!("PTRACE_CONT failed: {}", io::Error::last_os_error()));
                }
                let mut status: c_int = 0;
                unsafe { libc::waitpid(pid, &mut status, 0) };
                Ok(json!({ "status": status, "regs": self.regs_json(pid)? }))
            }),
            "interrupt" => self.require_pid().and_then(|pid| {
                unsafe { libc::kill(pid, libc::SIGSTOP) };
                Ok(json!({ "sent": "SIGSTOP", "pid": pid }))
            }),
            other => Err(format!("Unknown method: {other}")),
        }
    }
}

fn parse_u64(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).map_err(|e| e.to_string())
    } else {
        t.parse::<u64>().map_err(|e| e.to_string())
    }
}

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut state = DbgState::new();

    for line in stdin.lock().lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Req>(trimmed) {
            Ok(req) => state.handle(&req),
            Err(e) => Resp::err(0, format!("bad json: {e}")),
        };
        if serde_json::to_writer(&mut out, &resp).is_ok() {
            let _ = out.write_all(b"\n");
            let _ = out.flush();
        }
    }
}
