# IDA-RS Android (`com.oktadev.idars`)

Clean-room native **Android ARM64 (`arm64-v8a`)** reverse engineering suite built with a **`#![forbid(unsafe_code)]` Rust engine (`ida-rs-core`)**, an isolated optional root `ptrace` helper (`ida-rs-dbg`), and a **Jetpack Compose (Material 3)** IDA-Style Tabbed Dock interface.

> **Clean-room notice:** Zero proprietary IDA / Hex-Rays binaries, plugins, or assets are bundled in this repository or APK. See [COMPATIBILITY.md](./COMPATIBILITY.md) for the full feature matrix and Linux desktop limitations.

## Architecture

```text
Jetpack Compose App (Material 3 — IDA-Style Tabbed Dock)
  ├── RustEngineClient ── JSON-RPC stdio ── libida_rs_core.so (#![forbid(unsafe_code)])
  │     ├── Binary loaders: ELF 32/64, PE 32/64, Mach-O/Fat, DEX/APK, Raw
  │     ├── Disassembler: Capstone (bundled static) + Dalvik opcode decoder
  │     ├── Fast ARM64 auto-analysis (bitset dedup, CFG, XRefs, strings, signatures)
  │     ├── Clean-room IR/SSA -> C pseudocode decompiler
  │     ├── SDK Dumper (SDK.hpp, sdk_offsets.txt, sdk_dump.json)
  │     ├── Binary patcher, IDC/IDAPython-style console & SQLite .ridb DB
  │     └── Remote GDB RSP TCP client (Non-Root)
  └── RootDbgClient ── stdin/stdout via `su` ── libida_rs_dbg.so (uid=0, optional)
        └── Local Android ARM64 `ptrace` debugger (isolated `unsafe` helper)
```

## Features

- **Binary Loaders & Target Picker** — ELF 32/64, PE 32/64, Mach-O (including Fat), DEX/APK, and Raw binary via SAF file picker or built-in Installed App / APK / `.so` Extractor.
- **Multi-Arch Disassembler** — ARM64, ARM/Thumb, x86, x86-64, RISC-V (32/64), MIPS (32/64), and Dalvik with automatic `DCD`/`DCW`/`DB` data fallback so views are never blank.
- **Full-Binary Fast ARM64 Auto-Analysis** — Per-section bitset deduplication scans 100% of `.text` automatically after load with live `%` progress streaming and an ON/OFF toggle for low-memory devices.
- **Pure-IDA `IDA View-A`** — 2D horizontal + vertical scrolling, 4 authentic themes (`IDA Dark`, `Darcula`, `Dark Pro`, `Classic Light`), persistent 4-tab `Options -> General`, inline XRefs, stack frame variables, token highlighting, interactive Navigation Band, and live status bar.
- **Interactive CFG & Call Graph** — Layered graph layout computed in Rust and rendered with a GPU-composited (`graphicsLayer`) Bezier edge canvas and native Compose block cards for smooth pan/zoom.
- **Clean-Room Decompiler** — IR/SSA lifter producing C-style pseudocode (full lifter for ARM64/ARM/x86-64/x86; basic lifter for RISC-V/MIPS).
- **Continuous Hex View & Binary Patcher** — Full 16-byte 2D Hex View with live byte editing, quick patches (`nop`, `ret`, `ret0`, `ret1`), revert, and save.
- **Explorer Tabs with Backend Find** — Functions, Strings (ASCII/UTF-16LE), Imports, Exports, Segments/Entropy, and XRefs with backend search filters.
- **Built-in SDK Dumper** — Extracts classes, methods, JNI exports, and engine hints into `SDK.hpp`, `sdk_offsets.txt`, and `sdk_dump.json`.
- **Auto-Save / Auto-Resume Database** — Automatic session persistence in `.ridb` (bundled SQLite) with `.idc`/`.json` export & import, plus an offline IDC/IDAPython-style scripting console.
- **Dual-Mode Debugger** — Non-root Remote GDB RSP TCP client (`gdbserver`, `lldb-server`, `android_server`) and optional Root-Boost local ARM64 `ptrace` debugger (`su` + `libida_rs_dbg.so`).

## Requirements

- **Target device:** Android 8.0+ (`minSdk = 26`), `arm64-v8a` (root optional — required only for local `ptrace` Root-Boost debugging and protected `/data/app` extraction).
- **Build environment:**
  - Rust toolchain targeting `aarch64-linux-android` (verified with `rustc 1.100.1` + `patchelf`)
  - Android SDK (`compileSdk = 36`, `build-tools = 37.0.0`)
  - JDK 17 or 21
  - Gradle 9.x (AGP `9.5.3` with built-in Kotlin & Compose compiler plugin)

## Build Instructions

### 1. Build Native Rust Engines (`arm64-v8a`)

Compile both binaries, strip Termux/host `RUNPATH` if present, and place them in `app/src/main/jniLibs/arm64-v8a/`:

```bash
# Core engine (#![forbid(unsafe_code)])
cargo build --release --manifest-path rust-core/Cargo.toml
patchelf --remove-rpath rust-core/target/release/ida-rs-core
mkdir -p app/src/main/jniLibs/arm64-v8a
cp rust-core/target/release/ida-rs-core app/src/main/jniLibs/arm64-v8a/libida_rs_core.so

# Optional Root-Boost ptrace helper
cargo build --release --manifest-path rust-dbg-helper/Cargo.toml
patchelf --remove-rpath rust-dbg-helper/target/release/ida-rs-dbg
cp rust-dbg-helper/target/release/ida-rs-dbg app/src/main/jniLibs/arm64-v8a/libida_rs_dbg.so
```

Verify the spec suite (optional, requires `rust-anything`):

```bash
rust-anything spec check rust-core
```

### 2. Configure SDK Path

Create `local.properties` in the project root (ignored by git):

```properties
sdk.dir=/path/to/android-sdk
```

### 3. Build APK

**Standard Linux / Desktop:**

```bash
gradle assembleDebug --no-daemon
```

**Termux ARM64:**

```bash
gradle assembleDebug --no-daemon \
  -Pandroid.aapt2FromMavenOverride=/data/data/com.termux/files/usr/opt/android-sdk/build-tools/37.0.0/aapt2
```

Output: `app/build/outputs/apk/debug/app-debug.apk`

### 4. Install on Device

```bash
# Via root on Termux
su -c "pm install -r app/build/outputs/apk/debug/app-debug.apk"

# Or via ADB
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

## Project Structure

```text
IDAAndroid/
├── COMPATIBILITY.md                      # Feature parity & desktop limitations
├── build.gradle.kts                      # Root Gradle / AGP config
├── settings.gradle.kts
├── gradle.properties
├── rust-core/                            # #![forbid(unsafe_code)] Rust core engine
│   ├── Cargo.toml
│   ├── spec/                             # rust-anything spec & verification cases
│   └── src/
│       ├── analysis/                     # fast_scan, cfg, strings, xrefs, sigs
│       ├── loader/                       # ELF/PE/Mach-O/Raw, dex, dwarf, pdb_loader
│       ├── disasm/                       # Capstone & Dalvik disassembler
│       ├── decompiler/                   # Clean-room IR/SSA C lifter
│       ├── sdk_dump/                     # SDK.hpp / offsets / JSON dumper
│       ├── db/                           # Bundled SQLite .ridb storage
│       ├── patcher/                      # Binary patcher
│       ├── script/                       # Offline IDC/IDAPython-style engine
│       ├── debugger/                     # Remote GDB RSP client
│       ├── rpc.rs
│       └── main.rs
├── rust-dbg-helper/                      # Isolated root ARM64 ptrace helper
│   ├── Cargo.toml
│   └── src/main.rs
└── app/
    ├── build.gradle.kts
    └── src/main/
        ├── AndroidManifest.xml
        └── java/com/oktadev/idars/
            ├── MainActivity.kt
            ├── engine/                   # RustEngineClient, RootDbgClient, ApkExtractor, IdaPrefs
            ├── vm/IdaViewModel.kt        # Session auto-save/resume & state
            └── ui/
                ├── MainScreen.kt
                ├── components/Dialogs.kt # Settings, SDK Dump, Jump, Search, Patch, APK Picker
                ├── theme/Theme.kt        # 4 authentic IDA themes
                └── screens/              # IDA View, CFG Graph, Pseudocode, Hex, Explorer, Debugger, Script
```

## Known Limitations & Notes

- See [COMPATIBILITY.md](./COMPATIBILITY.md) for proprietary desktop features that cannot run natively on Android (x86-64 Hex-Rays plugins, closed `.idb`/`.i64` format, Lumina/Teams, non-Android local debugging).
- Minor known issue in `rust-core/src/disasm/mod.rs`: `sp_delta` tracking may report `0 -> -32` on certain ARM64 pre-indexed prologues/epilogues (non-fatal display annotation).
- Secrets, `.env*`, `local.properties`, Rust `target/`, Gradle build directories, `jniLibs/*.so`, `*.apk`, and `*.ridb` files are excluded via `.gitignore`.
