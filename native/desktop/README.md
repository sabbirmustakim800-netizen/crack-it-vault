# CRACK IT — desktop app (Electron)

The web app in the repository root, wrapped in a normal desktop program. No browser
install, no store, no server: you unzip one folder (Windows) or run one file (Linux) and
the app starts.

```
native/desktop/main.cjs     window, app:// file scheme, network seal
native/desktop/preload.cjs  one flag for the page: "you are the desktop build"
native/desktop/package.json electron-builder config (zip, nsis, AppImage, dmg)
tools/pack-desktop.mjs      copies the web app into native/desktop/www
```

`www/` and `build/icon.png` are generated, not committed.

## Build

```bash
cd native/desktop
npm install
npm start            # run from source
npm run dist:linux   # dist/crack-it-vault-<version>-linux-x86_64.AppImage
npm run dist:win     # Windows only: zip + nsis installer (NSIS needs Wine on Linux)
npm run dist:mac     # macOS only: zip + dmg
```

The Electron download is about 100 MB per platform, and each artifact is about 120–155 MB
because Chromium is inside. That is the price of "a program on your computer" instead of a
tab.

## What the shell adds

- **No network at all.** `webRequest.onBeforeRequest` cancels every request whose scheme is
  not `app:`, `blob:` or `data:` — before the page sees it. Every permission request is
  denied, and `shell.openExternal` is a no-op.
- **No port, no temporary server.** Files are served from the app archive through a
  privileged `app://crackit` scheme (`standard`, `secure`), so WebCrypto and IndexedDB keep
  a real, secure origin.
- **No navigation, no new windows, no webview.** `will-navigate` and
  `setWindowOpenHandler` refuse everything outside `app://crackit/`.
- **No Node in the page.** `contextIsolation: true`, `nodeIntegration: false`,
  `sandbox: true`. The preload exposes one frozen flag and nothing else.
- **CSP on every response**, the same policy as the hosted site, including
  `'wasm-unsafe-eval'` for the vendored Argon2id engine.
- **Developer tools off** in a packaged build. If a build is opened with devtools, the app
  also offers no network for them to use.

The key, the passphrase and the decrypted files never enter the shell: they stay in the
page, exactly as in the browser build. See [../../docs/THREAT-MODEL.md](../../docs/THREAT-MODEL.md).

## Limits — read before you trust it

- **Unsigned.** There is no code-signing certificate in this repository, so Windows
  SmartScreen shows "unknown publisher" and macOS Gatekeeper blocks the app until you
  allow it by hand. Sign the build with your own certificate before you give it to other
  people.
- **Not audited.** The container format and the shell both need an independent review.
- **Same KDF location as the browser.** Argon2id runs as WebAssembly inside Chromium. A
  native KDF (Rust or C) would be stronger; that work is not done here.
- **Vault storage is per profile.** The desktop app keeps its IndexedDB under the app's own
  user-data folder (`%APPDATA%\CRACK IT`, `~/.config/CRACK IT`), separate from browser data.
  Back up the `.crackit`/`.ckt` file, not the folder.
- **The build machine had no display.** The artifacts were packaged and their contents
  verified, but the window was not opened there. Start it once on your own machine before
  you depend on it.
