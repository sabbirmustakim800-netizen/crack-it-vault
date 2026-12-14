# CRACK IT — Windows / Linux shell (Rust + Tauri)

What this shell adds over the browser app:

* **No network access.** The Tauri allowlist denies `http`, `shell` and `fs`, and the
  webview policy is `connect-src 'none'`.
* **Locked key memory.** `SecretBox` (in `src/secure_mem.rs`) uses `mlock` on Unix and
  `VirtualLock` on Windows, and `zeroize`s the bytes when the vault locks or the app
  exits.
* **No developer tools** in the shipped window, and no temp files: decrypted files are
  shown from RAM by the web app's in-memory viewer.

## Build (needs Rust and the Tauri CLI — not available in the web workspace)

```bash
cd native/desktop-tauri
mkdir -p ui
cp -r ../../index.html ../../css ../../js ../../fonts ui/
cargo tauri build
```

Linux needs `libwebkit2gtk-4.1-dev`, `libgtk-3-dev` and `build-essential`.
Windows needs the WebView2 runtime and the MSVC toolchain.

Raise the memory-lock limit on Linux before a key ceremony:

```bash
ulimit -l unlimited   # or set a firm limit in /etc/security/limits.conf
```

`hold_key` returns `false` when the OS refuses to lock the pages. Treat that as a
failure, not a warning.

## Known limits

* The KDF still runs as WebAssembly inside the webview. Move Argon2id into Rust
  (`argon2` crate) for a build that a security team will accept.
* IndexedDB is still the record store. A native SQLite store with per-record
  encryption would be the next step.
* **This scaffold has not been compiled or run.** Build, sign and audit it first.
