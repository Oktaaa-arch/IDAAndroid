# ida-rs-core

`ida-rs-core` is a clean-room, multi-architecture reverse engineering engine compiled natively for ARM64 Android (`aarch64-linux-android`). It exposes both a CLI and a persistent line-delimited JSON-RPC server (`serve --stdio`) consumed by the IDA-RS Android Jetpack Compose app.

## Inputs

- Binary file paths (ELF 32/64, PE 32/64, Mach-O single & fat, DEX, APK, or Raw binary with optional `--arch` and `--base`).
- CLI subcommands: `info`, `disasm`, `cfg`, `decompile`, `functions`, `strings`, `imports`, `exports`, `xrefs`, `search`, `sig-scan`, `apk-list`, and `serve --stdio`.
- Optional external pattern/FLIRT `.sig` files, SQLite `.ridb` project databases, and offline IDC/IDAPython-style scripts.

## Outputs

- Structured UTF-8 JSON written to stdout with exit code `0` on success.
- `serve --stdio` reads one JSON-RPC request per line and writes one JSON-RPC response per line.
- Patched binaries, `.ridb` SQLite databases, `.idc` scripts, and `.json` annotation bundles written only to explicit output paths.

## Errors

- Invalid arguments, missing files, invalid hex addresses, or malformed AOB patterns print a descriptive error to stderr and exit non-zero.
- In `serve --stdio`, errors return `{"id": <n>, "ok": false, "error": "<message>"}` without terminating the session.

## Out of scope

- Loading closed-source x86-64 IDA binary plugins (`.so`/`.dll`) or Hex-Rays proprietary decompilers.
- Parsing proprietary closed `.idb`/`.i64` B-tree databases.
- Local `ptrace` debugging (isolated inside `rust-dbg-helper` so `ida-rs-core` remains strictly `#![forbid(unsafe_code)]`).

## Open questions

None.
