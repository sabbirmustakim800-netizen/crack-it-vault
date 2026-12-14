# Native builds (source scaffolds — not built here)

The browser app cannot promise "no network permission". A browser can sync, update and
phone home. A native build can:

* remove the `INTERNET` permission from the Android manifest, so the OS refuses every
  socket open, whatever the code tries;
* set `FLAG_SECURE`, so screenshots and screen recording show a black window;
* lock key memory (`mlock` / `VirtualLock`) and wipe it (`zeroize`) when the vault locks;
* keep the decrypted viewer data in RAM, with no temporary files.

One finished build and two source scaffolds live here:

```
native/desktop/        Electron desktop app — Windows zip + installer, Linux AppImage, macOS dmg
native/android/        Kotlin WebView shell, no INTERNET permission, FLAG_SECURE (scaffold)
native/desktop-tauri/  Rust + Tauri shell, memory locking, network blocked (scaffold)
```

`native/desktop/` is the build that ships today: `cd native/desktop && npm install &&
npm run dist:win` (or `dist:linux`). See its README for the limits.

## Status — read this first

These are **source scaffolds, not finished products**. They were written in an
environment with no Android SDK and no Rust toolchain, so they were **not compiled and
not run**. Treat every file as a starting point for your own build, review and test.
The web app in the repository root is the tested artifact.

## How both shells use the web app

Both load the same files from the repository root (`index.html`, `css/`, `js/`, `fonts/`)
as bundled assets. The app already refuses every network call (`connect-src 'none'` plus
the Sentinel), so the shell only has to stop the requests at the platform level.

Copy the web app into the shell before building:

```bash
# Android
mkdir -p native/android/app/src/main/assets/www
cp -r index.html css js fonts native/android/app/src/main/assets/www/

# Tauri
mkdir -p native/desktop-tauri/ui
cp -r index.html css js fonts native/desktop-tauri/ui/
```

## What still has to be done for a real deployment

1. Build, sign and test on real devices (Android 10+ and a clean Windows/Linux machine).
2. Move Argon2id from wasm into the native layer (Rust `argon2` crate, Android
   `libsodium` or `argon2` via JNI) so the KDF is not executed by a WebView.
3. Store the wrapped record in a native store (SQLite/RocksDB) instead of IndexedDB.
4. Add a native file picker for the `.key` file and shares, without copying them to a
   shared temp directory.
5. Have an independent team review the crypto, the shell and the build pipeline before
   anyone trusts it with real documents.
6. Write a key ceremony for the M-of-N shares: who holds which share, where, and how a
   combination is witnessed and logged.
