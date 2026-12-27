# IDA-RS Android — Compatibility Matrix

Proyek ini adalah porting **clean-room** berbasis Rust (`ida-rs-core`) yang diverifikasi menggunakan `rust-anything` dan dipadukan dengan antarmuka **Jetpack Compose (Material 3)** bergaya **IDA-Style Tabbed Dock** untuk Android `arm64-v8a`.

> Folder sumber referensi `projects/ida` tetap dibiarkan utuh (*read-only*). **Zero file proprietary Hex-Rays / IDA** dibundel ke dalam APK.

---

## 1. Fitur yang Berjalan Native di Android (`arm64-v8a`)

| Kategori | Fitur | Status | Catatan Teknis |
|---|---|---|---|
| **Binary Loaders** | ELF 32/64, PE 32/64, Mach-O (termasuk Fat), DEX/APK, Raw Binary | Native | `goblin` + pure-Rust DEX parser + `zip` APK extractor |
| **Disassembler** | ARM64, ARM/Thumb, x86, x86-64, RISC-V (32/64), MIPS (32/64), Dalvik | Native | `capstone` (bundled static) + Dalvik opcode decoder |
| **Graph View** | CFG interaktif + Call Graph (pinch-zoom, pan, edge hijau/merah/biru) | Native | Pre-laid-out layered graph di Rust → Compose `Canvas` |
| **Decompiler** | Clean-room IR/SSA → C Pseudocode | Native | Lifter penuh: ARM64/ARM/x86-64/x86; lifter dasar: RISC-V/MIPS |
| **Analisis Statis** | Functions, Strings (ASCII/UTF-16LE), Imports, Exports, Segments/Entropy, XRefs | Native | Deteksi `ADRP+ADD/LDR` ARM64, Shannon entropy per section |
| **Simbol & Debug Info** | DWARF (`gimli`), PDB (`pdb`), Demangler C++/Rust/Swift dasar | Native | Offline tanpa SDK eksternal |
| **Hex & Binary Patcher** | Hex view, edit byte, quick patch (`nop`, `ret`, `ret0`, `ret1`), revert, save | Native | Highlight byte yang di-patch |
| **Search & Signatures** | Text search, AOB wildcard (`??`), built-in prologues, parser header **FLIRT `.sig`** | Native | Mendukung impor manual `.sig` / file pattern eksternal |
| **Scripting Console** | IDC subset & IDAPython-style console offline | Native | Pure-Rust interpreter (`set_name`, `set_cmt`, `patch_bytes`, `xrefs_to`, dll.) |
| **Project Database** | `.ridb` (SQLite bundled) + Ekspor/Impor `.idc` & `.json` | Native | Menggantikan `.idb`/`.i64` tertutup |
| **Debugger (Non-Root)** | Remote GDB RSP TCP client (`gdbserver`, `android_server`) | Native | Breakpoint, step, continue, registers, memory read/write |
| **Debugger (Root-Boost)** | Local Android ARM64 `ptrace` debugger (`libida_rs_dbg.so`) | Root-Boost (`su`) | Terisolasi di helper terpisah agar `ida-rs-core` tetap `#![forbid(unsafe_code)]` |
| **Target Picker** | SAF File Picker + Installed App/APK Extractor (`.apk`/`.dex`/`.so`) | Native | Akses `/data/app` & `/system/lib64` otomatis di mode Root-Boost |
| **GUI Android** | IDA-Style Tabbed Dock (12 tab) + Left Drawer + Collapsible IDA Action Bar | Native | Tema **IDA Dark Pro** & **IDA Classic Light** + Long-press BottomSheet |

---

## 2. Fungsi IDA Linux yang Benar-Benar Tidak Bisa Diakali di Android

Berikut daftar fitur asli di `projects/ida` (Linux x86-64 closed-source) yang **secara teknis tidak mungkin** dijalankan secara native di Android ARM64:

1. **Plugin Binary x86-64 IDA (`.so`/`.dll`) & Hex-Rays Decompiler Proprietary (`hexx64.so`, `hexarm.so`, `hexppc.so`, `hexrv.so`, `hexmips.so`, `hexarc.so`)**
   - *Alasan*: Closed-source x86-64, terikat langsung pada ABI internal `libida.so`, glibc Linux, dan Qt5 desktop.
   - *Solusi di IDA-RS Android*: Clean-room Rust IR/SSA C Pseudocode Decompiler + offline scripting engine.

2. **Format Database Proprietary `.idb` / `.i64`**
   - *Alasan*: Format B-tree/segment internal Hex-Rays yang tidak terdokumentasi dan tertutup.
   - *Solusi di IDA-RS Android*: Format terbuka SQLite `.ridb` dengan ekspor/impor skrip `.idc` dan `.json` untuk interoperabilitas dengan IDA desktop.

3. **Local Native Debugging Target Non-Android** (Windows PE, macOS/iOS Mach-O, Linux x86-64 lokal, Bochs/Intel PIN emulator)
   - *Alasan*: Kernel Android ARM64 tidak dapat mengeksekusi dan melakukan `ptrace` native terhadap executable OS/arsitektur asing.
   - *Solusi di IDA-RS Android*: Remote GDB RSP client bawaan untuk terhubung ke `gdbserver` / `lldb-server` / `android_server` jarak jauh.

4. **Local `ptrace` Attach Antar-Aplikasi Tanpa Root**
   - *Alasan*: Diblokir oleh SELinux policy dan sandbox UID/PID bawaan Android.
   - *Solusi di IDA-RS Android*: Mode **Root-Boost** opsional (`su` + `libida_rs_dbg.so`); mode Non-Root tetap berjalan penuh untuk analisis statis dan Remote GDB.

5. **Multi-Window Qt5/X11/Wayland (`qwingraph`) & CPython ABI `idapython3.so`**
   - *Alasan*: Android tidak memakai display server X11/Wayland ataupun ABI CPython Linux glibc secara default.
   - *Solusi di IDA-RS Android*: **IDA-Style Tabbed Dock** native Compose + Canvas CFG interaktif + interpreter scripting IDC/IDAPython-style pure Rust offline.

6. **Lumina, IDA Teams Cloud & License Server (`hv`, `hvui`, `idapro.hexlic`)**
   - *Alasan*: Layanan dan protokol autentikasi lisensi proprietary milik Hex-Rays.
   - *Solusi di IDA-RS Android*: 100% offline tanpa akun/lisensi.

7. **70+ Prosesor Retro/Niche (PDP-11, Z80, 6502, TMS320, dll.) & Microsoft DIA COM PDB SDK**
   - *Alasan*: Modul prosesor khusus desktop IDA dan library COM khusus Windows.
   - *Solusi di IDA-RS Android*: Fokus pada 6 keluarga arsitektur modern utama + parser DWARF (`gimli`) dan PDB (`pdb`) pure Rust.
