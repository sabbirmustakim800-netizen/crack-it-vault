# CRACK IT — Threat Model

Version 2.0 · 2026-12-14. Written for an independent reviewer. It says what the system
defends against, what it does not, and where the trust ends.

---

## 1. What is protected

| Asset | Where it lives |
| --- | --- |
| Secret values, labels | inside the payload ciphertext (IndexedDB, `.crackit`) |
| Attached files (PDF, images, text) | same ciphertext, base64 |
| Audit log | same ciphertext |
| Private signing key | same ciphertext |
| Vault master key (MVK) | RAM while unlocked; wrapped by KEK on disk |
| Passphrase, `.key` file, PRF output | never stored |

Public metadata (not secret): record version, Argon2id parameters, salt, key file
digest, wrapped key, IV, ciphertext length, share plan, credential id, signature and
public key.

## 2. Adversaries and what happens

### A1 — Someone steals the device or a copy of the database
Gets the encrypted record only. Without the passphrase **and** the `.key` file the
data is not readable. Guessing costs one Argon2id run (64 MiB, 3 passes) per candidate,
which is memory-hard, so a GPU or ASIC farm gains much less than against PBKDF2.
**Residual:** a weak passphrase still falls. The `.key` file must not be stored next to
the backup.

### A2 — Someone steals the `.key` file but not the passphrase (or the reverse)
One factor is missing, so no unlock. The two must be kept apart or the split buys
nothing.

### A3 — Someone holds M of the N shares
**By design the archive opens.** Shares are break-glass keys and bypass the passphrase,
the key file and the hardware key. This is a feature with a cost: shares belong in
separate hands, in separate places, with a written ceremony.

### A4 — Someone edits a backup file in transit
The container checks a SHA-256 of the ciphertext and a signature over the header, the
record and the ciphertext. The GCM tag independently covers the payload. Edits are
detected. **Residual:** the verifier trusts the public key *inside the file*. A file
made by a different vault will show `SIGNATURE VALID` with a different key; the user
must compare the key or the vault id. This is not identity, and not a government PKI.

### A5 — Offline guessing on a copied record
Argon2id plus the mandatory 32-byte key file means a guessed passphrase is useless
without the file. An attacker with both can guess offline; only passphrase entropy
stops them. The 5-try lockout is a local speed bump only.

### A6 — A hostile browser extension, a compromised page, or a modified script
**Not defended.** The extension can read the passphrase and the decrypted payload
while the vault is unlocked, and it can lie to the Sentinel, because the Sentinel runs
in the same JavaScript context. This is the honest limit of any browser app.
Mitigation: strict CSP, no third-party scripts, local fonts, no network permission used,
`connect-src 'none'`, and a short list of loaded files that a reviewer can read. For
real isolation, use the native builds in `native/`.

### A7 — A network attacker
The page makes no requests after load. CSP blocks `connect-src`; the Sentinel refuses
and logs `fetch`, XHR, WebSocket, EventSource and `sendBeacon`. The site is served over
HTTPS. No telemetry, no analytics.

### A8 — Shoulder surfing and screen capture
`FLAG_SECURE` and similar blocking exist only in the native builds. In the browser the
Shield confirms before revealing, values are masked by default, the vault locks on tab
hide or after 5 minutes idle, and the clipboard is overwritten after 30 seconds.
**Residual:** screen recording and a person looking over the shoulder are not stopped.

### A9 — A corrupted or malicious local record
Before use, the record is validated (version, lengths, factor blocks, share plan).
A record that fails validation is reported as `STORAGE_TAMPER` and the app quarantines
itself rather than trusting it.

### A10 — A bad or tampered share file
Share files carry a checksum over the vault id, the index and the share. A bad checksum
raises `SHARE_TAMPER`; a share from another vault is refused; combining fewer than M
shares is refused; a forged share fails the stored verifier.

## 3. The Sentinel (self-defence), and its real value

The Sentinel performs at start, on demand, and every 5 seconds during quarantine:

1. WebCrypto present.
2. SHA-256 test vector.
3. AES-256-GCM round trip and a tamper rejection check.
4. Argon2id known-answer test (so a broken or swapped wasm engine is caught).
5. Shamir 3-of-5 rebuild.
6. IndexedDB write/read/delete.

It also watches for network attempts, CSP violations and framing, and it validates the
stored record. On a blocking finding it locks the vault at once, disables setup, unlock,
export, import, forge, shares and wipe, shows a red banner, and records the finding in
IndexedDB so a reload does not clear it. It retries every 5 seconds, waits a cooldown
that grows 10 s → 30 s → 60 s → 120 s → 300 s, and re-enables only after a clean run.
After 3 failed automatic recoveries it stops and waits for the user to press
**RUN DIAGNOSTICS**.

**It is a guard rail, not antivirus.** It cannot repair a broken browser, cannot see
outside the page, and code that already runs in the page can fake a pass. Its value is
detecting accidents, partial tampering, unexpected network calls and storage damage,
and stopping the app fast when they happen.

## 4. Out of scope

* A compromised operating system, keylogger, or DMA attacker.
* A malicious browser build or a backdoored WebCrypto.
* Physical coercion of a key holder.
* Deniability: the record's existence, size and KDF parameters are visible.
* Multi-device sync, escrow, or any recovery service.
* Legal compliance claims. Nothing here is certified or approved for government use.

## 5. Trust boundaries

1. **The browser and its WebCrypto.** Every cryptographic operation trusts it.
2. **The served files.** The reader must compare them with the repository.
3. **The `.key` file medium.** A USB stick can be copied without your knowledge.
4. **The share holders.** Any M can open the archive; M − 1 cannot.
5. **The signature trust anchor.** It is inside the file, not in a PKI.

## 6. Audit checklist

- [ ] Read `js/crypto.js`: derivation, AAD strings, envelope, re-wrap.
- [ ] Confirm the KEK is non-extractable and the MVK is random.
- [ ] Confirm no code path stores the passphrase, key file, PRF output or MVK.
- [ ] Confirm a fresh IV on every `sealWithKey` call, no IV reuse.
- [ ] Check `js/filefmt.js`: magic, lengths, checksum, canonical signature input.
- [ ] Check `js/shamir.js`: GF(2^8) tables, Lagrange basis, duplicate index handling.
- [ ] Check `js/sentinel.js`: self-test answers, block/recover ladder, no fail-open path.
- [ ] Confirm `connect-src 'none'` and that the only loaded origins are self.
- [ ] Run `npm test` and re-derive the Argon2id known answer independently.
- [ ] Review the native scaffolds separately; they are not built or tested here.

## 7. Reporting

This is a demonstration project under the MIT licence, with no warranty. If you find a
flaw, open an issue with a minimal reproduction and do not test it against a vault that
holds real data.
