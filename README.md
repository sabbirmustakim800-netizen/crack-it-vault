# CRACK IT — Local Zero-Knowledge Vault

A small password vault that runs fully in your browser. One HTML page, two small
CSS/JS bundles, no server, no build step, no account, and no network requests after
the page loads.

The old "admin panel" look is still here — black, terminal green, pixel borders,
scanlines, a radar. The difference is that the security claims are now true.

**Live site:** see the Render URL in the repository description / deployment.
**License:** MIT.

---

## What it actually does

- First run: you choose a passphrase. The app makes a random 16-byte salt and
  derives an AES-256-GCM key with **PBKDF2-HMAC-SHA256, 600,000 rounds**.
- The whole vault — secrets, labels, audit log, settings — is encrypted as **one**
  ciphertext and stored in IndexedDB. Nothing else is stored.
- Every save uses a **new random 12-byte IV**.
- The AES key is created with `extractable: false`. The passphrase and the key are
  never written to disk and never sent anywhere.
- Locking sets the key and the decrypted data to `null` and clears the screen.
  The vault also locks after **5 minutes idle** or when the tab is hidden.
- A wrong passphrase fails the GCM tag check. The app shows the same message for a
  wrong passphrase and for damaged data.
- After 5 wrong tries in this browser the gate waits **30 s**, then 60 s, 120 s …
  up to **10 minutes**. The counter and the deadline live in IndexedDB, so a refresh
  does not reset them.
- Passphrases need at least 12 characters, are checked against a small blocklist,
  and have a strength bar. The **GENERATE RANDOM** button makes an 8-word
  diceware-style passphrase from a 256-word list (about 64 bits).
- **Export / import** writes and reads an encrypted `.crackit` file. The file holds
  the same encrypted record; the passphrase is still required.
- Copying a secret writes it to the clipboard and overwrites the clipboard after
  **30 seconds**.
- Wiping the vault needs the exact typed phrase `DELETE MY VAULT`.

Crypto parameters are stored in the record as `{version, kdf, salt, iv, ciphertext}`.
The UI has a "WHAT IS ACTUALLY STORED" panel that shows the live record fields.

## Security model

Read the in-app **SECURITY** screen. The short version:

1. **No server, no sync.** The page makes no network requests after loading. Fonts
   are local files. `connect-src 'none'` in the CSP enforces this.
2. **Encrypted at rest.** Secrets, labels and the audit log are inside one
   AES-256-GCM ciphertext in IndexedDB. Only KDF metadata, salt, IV and the
   ciphertext length are visible.
3. **No recovery.** Lose the passphrase, lose the data. There is no reset, no
   support key, no backdoor.
4. **Browser code is the trust boundary.** If someone changes the JavaScript, adds a
   malicious script, or a hostile extension runs in the page, it can read your
   passphrase while the vault is unlocked. Use the official URL, or host your own
   copy from source you have read.
5. **The lockout is local.** It slows a person at this keyboard. It does not stop
   offline guessing on a copied record. A strong passphrase is the real defence;
   600,000 PBKDF2 rounds only make each guess slower.
6. **The clipboard is shared.** Other apps can read it. The 30-second overwrite is
   best effort, not a guarantee.
7. **Storage can vanish.** Private mode, clearing site data, or storage pressure can
   delete IndexedDB. Keep an encrypted backup.
8. **Not audited.** This is a readable demo, not a replacement for an audited
   password manager. Use it for low-risk secrets and for learning.

## Run it locally

No build step is required. Use any static file server (ES modules and WebCrypto do
not work from `file://` in every browser):

```bash
python3 -m http.server 3004
# open http://localhost:3004
```

or

```bash
npx serve .
```

## Host it yourself

It is a plain static site. Copy the repository to any static host:

- **Render:** New → Static Site → connect the repo → Build Command: *(empty)* →
  Publish Directory: `.`
- **GitHub Pages:** Settings → Pages → deploy from branch, folder `/ (root)`.
- **Netlify / Cloudflare Pages:** publish directory `.`, no build command.
- **Nginx:** serve the folder and add a CSP. The page already has a meta CSP; a
  header is stronger:

```nginx
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "no-referrer" always;
```

Always serve over HTTPS. WebCrypto needs a secure context
(`https://` or `localhost`).

## Tests

```bash
npm test
```

The tests use Node's built-in test runner and WebCrypto. They cover:

- encrypt → decrypt round trip;
- wrong passphrase fails with the generic error;
- a changed ciphertext byte fails the GCM tag;
- every save gets a new IV and still decrypts;
- record validation, passphrase rules, the backoff ladder, and the generator.

They do not test the browser UI.

## Files

```
index.html          the whole app shell
css/style.css       pixel terminal theme
js/app.js           screens, state, idle lock, storage flow
js/crypto.js        PBKDF2 + AES-GCM, payload helpers, strength rules
js/db.js            IndexedDB (vault record + backoff counter)
js/backoff.js       lockout ladder
js/words.js         diceware word list + generator
tests/crypto.test.mjs
fonts/              local OFL fonts (Crack Pixel 2P = subset of Press Start 2P, VT323)
```

## Limitations

- No sync between devices. Move data with the encrypted `.crackit` export.
- No key rotation schedule; **FORGE / RE-KEY** makes a new salt and key on demand.
- IndexedDB metadata is not hidden (salt, IV, iteration count, ciphertext size).
- The audit log is encrypted but it lives in the same record as the secrets, so it
  is only as trustworthy as the browser that wrote it.
- No protection against a compromised browser, a keylogger, or a malicious
  extension.
- The radar and scanlines are decoration. The radar reads no network traffic.

## License

MIT — see [LICENSE](LICENSE). Fonts are under the SIL Open Font License; the
license text and both copyright lines are in `fonts/OFL.txt`.

`Crack Pixel 2P` is a subset of Press Start 2P. Press Start 2P carries a
Reserved Font Name, so under the OFL a modified version must not use that name;
the subset is renamed and the glyph shapes are unchanged. VT323 is subset the
same way and keeps its name. Both subsets cover only the characters this page
uses, which keeps the repo small and makes no network font request.
