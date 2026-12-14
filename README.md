# CRACK IT — Local Zero-Knowledge Vault

A file you can keep: one encrypted `.crackit` (or `.ckt`) archive for secrets and
documents, opened only with the passphrase **and** the `.key` token that go with it.
It runs in one tab, with no server, no account, no build step and no network request
after the page loads. It also **installs as an app** on Windows, Linux, Android, iOS
and iPadOS: the same files, one password.

On a new machine you set a new password for that machine. That password opens nothing
that was encrypted on another machine. To read data from another machine, open its
already encrypted `.crackit`/`.ckt` file with the password and token that made it.

Think of it as a small archive program (like zip or 7z) that writes one encrypted file,
except that the key is split across a passphrase, a physical key file, optionally a
hardware key, and optionally M-of-N Shamir shares.

**Live site:** https://crack-it-vault.onrender.com
**Repository:** https://github.com/sabbirmustakim800-netizen/crack-it-vault
**License:** MIT.

---

## What it does

### Keys

- **Argon2id** (m = 64 MiB, t = 3, p = 1) turns the passphrase into 32 bytes. Argon2id
  needs a lot of RAM per guess, so a GPU farm gains far less than it gains against
  PBKDF2.
- A random **32-byte `.key` file** is made at setup and is **required at every unlock**.
  The app will not create a vault without it.
- Optional **hardware security key** (WebAuthn PRF). The key produces a secret inside
  the token, and that secret is mixed into the key encryption key. A key without PRF is
  refused, so the app never pretends.
- Optional **Shamir M-of-N key shares**. The 32-byte vault key is split into N share
  files; any M of them open the archive **without** the passphrase, the key file or the
  security key. Fewer than M give nothing usable.
- A random 32-byte **vault key (MVK)** does the encryption. It is stored only wrapped by
  a key encryption key. The data key is imported with `extractable: false`.

### Data

- Everything is **one AES-256-GCM ciphertext**: secrets, labels, file bytes, the private
  signing key and the audit log. A new 12-byte IV on every save.
- The header (vault id, KDF parameters, salt) is bound to the ciphertext as GCM
  additional data, so a swapped header fails the tag check.
- **Files go in the vault** (PDF, images, text, up to 8 MiB each) and open in an
  in-memory viewer: decrypted into RAM, shown from a `blob:` URL, revoked on close.
  Nothing decrypted is written to disk.
- **Signed exports.** Every `.crackit` file is signed with Ed25519 (or ECDSA P-256 when
  the browser has no Ed25519). On import the app says `SIGNATURE VALID` or
  `SIGNATURE INVALID`.
- Copies go to the clipboard and are overwritten after **30 seconds**.
- The vault locks after **5 minutes idle**, when the tab is hidden, or on request. The
  key and the key file bytes are zeroed, and the decrypted data is dropped.

### Sentinel (self-defence)

- Known-answer self-tests at start, on demand, and during recovery: SHA-256, AES-GCM
  round trip plus tamper check, Argon2id, Shamir rebuild, IndexedDB round trip.
- Guards for network calls (`fetch`, XHR, WebSocket, `sendBeacon`), CSP violations,
  framing and a record that fails validation.
- A blocking finding **stops the app**: the vault locks, every operation is disabled, a
  red banner shows the cause, and the state is saved so a reload does not clear it.
- It retries every 5 seconds, waits a cooldown that grows 10 s → 30 s → 60 s → 120 s →
  300 s, and re-enables only after a clean run. After 3 failed recoveries it stops and
  waits for **RUN DIAGNOSTICS**.
- It is a guard rail, not antivirus. It runs in the same page as any attacker and can be
  lied to. See [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

### Guessing and lockout

- After 5 wrong tries in one browser: 30 s, 60 s, 120 s … up to 10 minutes. The deadline
  is in IndexedDB, so a refresh does not reset it.
- Wrong passphrase, wrong key file and damaged data all give the same message and the
  same GCM failure. No oracle.
- This slows a person at the keyboard. It does not stop offline guessing; Argon2id and a
  strong passphrase are the real defence.

## Install it as a normal program

There are two builds: the **desktop app** (a real program on the machine) and the
**browser app** (a PWA, installed by the browser).

### Desktop app

No store, no browser install, no admin rights, no server.

| OS | File | How |
| --- | --- |
| Windows 10/11 x64 | `crack-it-vault-<version>-win-x64.zip` | Unzip the folder anywhere, then double-click `CRACK IT.exe` |
| Android 8+ | `crack-it-vault-<version>-android.apk` | Copy it to the phone, open it, allow install from this source |
| Linux x64 | `crack-it-vault-<version>-linux-x86_64.AppImage` | `chmod +x` the file, then double-click it |
| macOS | build it yourself (see below) | no signed build is shipped |

All builds are on the [releases page](https://github.com/sabbirmustakim800-netizen/crack-it-vault/releases).
The Windows zip and the Linux AppImage are the Electron app (`native/desktop/`); the APK is
the Android shell (`native/android/`), which asks the OS for **no `INTERNET` permission**
at all.

The zip is the "like a zip" install: unzip and run, nothing to set up. The app keeps its
vault in its own user folder (`%APPDATA%\CRACK IT`, `~/.config/CRACK IT`), so a vault made
in the app does not mix with a vault made in a browser tab.

The builds are **not code-signed**. Windows SmartScreen asks you to confirm "unknown
publisher" the first time, and macOS blocks the app until you allow it. Sign the build with
your own certificate before you give it to other people.

Build them yourself:

```bash
cd native/desktop
npm install
npm run dist:win     # zip + installer .exe — run on Windows; the installer needs Wine on Linux
npm run dist:linux   # AppImage
npm run dist:mac     # zip + dmg — run on macOS

cd ../android
node ../../tools/pack-android.mjs   # needs a JDK 17+ and the Android SDK (34)
./gradlew assembleRelease           # then zipalign + apksigner with your own keystore
```

The shell is small. It opens one window, serves the bundled files over a private `app://`
scheme, cancels every network request in the main process, and gives the page no Node
access. The passphrase, the key file and the decrypted files never enter the shell. Read
[native/desktop/README.md](native/desktop/README.md) for what it blocks and what it does
not.

### Browser app

Same app as a PWA (a web app that installs like a program). No store, no installer file,
no admin rights.

| OS | How |
| --- | --- |
| Windows 10/11 | Chrome or Edge → install icon in the address bar → **Install CRACK IT** |
| Linux | Chrome or Edge → address bar install icon or browser menu → **Install** |
| Android | Chrome → menu → **Install app** / **Add to Home screen** |
| iPhone / iPad | Safari → Share → **Add to Home Screen** |
| macOS | Chrome or Edge → install icon → **Install** (Safari 17+: File → Add to Dock) |

After install, `sw.js` serves every file from the local cache, so the app starts with
no network. The installed app keeps its own storage: a vault made inside the app is not
visible to a vault made in the browser tab, and the reverse is also true.

The in-app **INSTALL APP** button appears when the browser offers an install prompt.
On iOS it opens the Share-menu steps instead.

To rebuild the icons after a design change: `node tools/make-icons.mjs`.

## Run it locally

```bash
npm test          # crypto, container, shares, sentinel (23 tests)
npm start         # static server on http://localhost:3004
```

`npm start` needs Python 3. Any static server works; WebCrypto needs HTTPS or localhost.

## Host it yourself

Plain static site, no build step.

- **Render:** New → Static Site → connect the repo → Build Command: *(empty)* →
  Publish Directory: `.` → Headers: add the same CSP as below for `/*`, and a
  separate `Content-Security-Policy` rule for `/sw.js` with the value
  `default-src 'self'`. Put the `/sw.js` rule **first**: Render applies only the
  first rule that matches a path. `script-src` must include `'wasm-unsafe-eval'`,
  or the Argon2id self-test fails and the Sentinel quarantines the app.
- **GitHub Pages:** Settings → Pages → deploy from branch, folder `/ (root)`.
- **Nginx:** serve the folder over HTTPS with a CSP header:

```nginx
add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; font-src 'self'; img-src 'self' data: blob:; frame-src blob:; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "no-referrer" always;
```

The page also carries a meta CSP, but a header is stronger. Always use HTTPS.

One exception: serve `sw.js` **without** the strict `connect-src 'none'` policy. The
service worker needs to fetch the app's own files once, to fill its offline cache. A
service worker takes its policy from the headers of its own script response:

```nginx
location = /sw.js {
    add_header Content-Security-Policy "default-src 'self'" always;
    add_header Cache-Control "no-cache" always;
}
```

## Files

```
index.html                     the whole app shell + security model text
css/style.css                  pixel terminal theme, responsive
js/app.js                      screens, setup/unlock, files, shares, sentinel UI
js/crypto.js                   Argon2id, envelope, AES-GCM, signatures, payload
js/base.js                     hashing, base64, canonical JSON, errors
js/shamir.js                   Shamir's Secret Sharing over GF(2^8)
js/filefmt.js                  .crackit container + .share text format
js/sentinel.js                 self-tests, guards, quarantine state machine
js/webauthn.js                 hardware security key (WebAuthn PRF)
js/db.js                       IndexedDB: vault record + meta (backoff, sentinel)
js/backoff.js                  lockout ladder
js/words.js                    diceware word list + generator
sw.js                          offline app shell (precached, cache-first)
manifest.webmanifest          PWA name, icons, standalone display
icons/                         app icons (any + maskable, apple touch)
tools/make-icons.mjs           icon generator (no dependencies)
js/vendor/                     vendored Argon2id wasm engine (hash-wasm, MIT)
tests/                         23 node:test cases
docs/CRYPTO-SPEC.md            exact formats and parameters
docs/THREAT-MODEL.md           adversaries, limits, audit checklist
native/desktop/                Electron desktop app: Windows zip + installer, Linux AppImage, macOS dmg
native/android/                Android app: assets-only WebView, no INTERNET permission, APK build
native/desktop-tauri/          Rust + Tauri scaffold (not built here)
tools/pack-desktop.mjs         copies the web app into native/desktop/www
tools/pack-android.mjs         copies the web app into the Android assets
fonts/                         local OFL fonts
```

## Tests

`npm test` runs 23 tests with Node's built-in runner and WebCrypto:

- Argon2id determinism; encrypt → decrypt round trip; unique IV per save;
  wrong passphrase and wrong key file give the same error; byte flips fail the tag;
- Shamir 3-of-5 rebuild, 2 shares fail, duplicate index rejected, share file checksum;
- `.crackit` container round trip, magic bytes, byte-flip rejection, signature
  valid/invalid;
- re-key keeps data and kills the old passphrase; adding shares leaves the data intact;
- Sentinel self-tests, quarantine on a network attempt, cooldown ladder, recovery,
  network shield;
- passphrase rules, lockout ladder, generator.

They do not test the browser UI. The UI was exercised by hand in a browser (setup,
add secret, encrypt a file, view it in memory, signed export, import with signature
check, wrong passphrase, lock/unlock, M-of-N share unlock, sentinel quarantine and
recovery).

## Limitations, plainly

- **Not audited, not certified.** Do not treat it as approved for government use.
- **In the browser, this is a web page.** A hostile extension, a modified script or a
  compromised browser can read the passphrase and the open vault. Use the desktop build
  (`native/desktop/`) when that matters: it removes the browser chain and blocks the
  network, but it is unsigned and its shell is not independently reviewed either.
- **Key shares bypass the passphrase by design.** Any M holders can open the archive.
  Keep shares in separate hands and write down the ceremony.
- **The signature proves file integrity, not identity.** The public key travels inside
  the file. Compare the vault id or the key if that matters to you.
- **No sync, no escrow, no recovery.** Lose the passphrase, the key file, or too many
  shares, and the data is gone.
- IndexedDB and the container expose metadata: version, KDF parameters, salt, key file
  digest, IV, ciphertext size, share plan, credential id.
- The radar and the scanlines are decoration. The radar reads no traffic.

## Credits

- Fonts: Press Start 2P and VT323 (SIL Open Font License). The Press Start 2P subset is
  renamed `Crack Pixel 2P` because that font has a Reserved Font Name; see
  `fonts/OFL.txt`.
- Argon2id: [hash-wasm](https://github.com/Daninet/hash-wasm) by Dani Biró, MIT licence,
  vendored in `js/vendor/` with its licence text. The WebAssembly is embedded in the
  file, so nothing is fetched at run time.

MIT — see [LICENSE](LICENSE). No warranty.
