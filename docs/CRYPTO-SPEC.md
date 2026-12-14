# CRACK IT — Cryptographic Specification

Version 2.0 · 2026-12-14 · Status: implementation description, not a standard.

This document describes exactly what the code does, so an independent reviewer can
check it line by line. It is not a claim that the design is audited.

---

## 1. Scope and primitives

| Function | Algorithm | Parameters |
| --- | --- | --- |
| Password hashing | Argon2id (Argon2 v1.3) | m = 65 536 KiB (64 MiB), t = 3, p = 1, output 32 bytes |
| Key mixing | SHA-256 | 32-byte output, domain-separated |
| Key wrapping | AES-256-GCM | 96-bit random IV, 128-bit tag |
| Data encryption | AES-256-GCM | 96-bit random IV per save, 128-bit tag |
| Randomness | `crypto.getRandomValues` (CSPRNG) | 32-byte master key, 16-byte salt, 12-byte IV, 32-byte key file |
| Key split | Shamir's Secret Sharing over GF(2^8), polynomial `x^8+x^4+x^3+x+1` | byte-wise, 2 ≤ M ≤ N ≤ 16 |
| Signature | Ed25519, fallback ECDSA P-256 | over SHA-less canonical byte string, see §7 |
| Integrity of header | GCM additional data binding | see §4 |

Argon2id is provided by a vendored copy of `hash-wasm` (MIT). The WebAssembly module
is embedded in `js/vendor/hash-wasm-argon2.umd.min.js`; **no code or data is fetched
at run time.**

## 2. Key hierarchy

```
passphrase ──Argon2id(salt)──┐
.key file ──SHA-256──────────┤
security key PRF output ─────┴──> SHA-256 ──> KEK (non-extractable AES-GCM key)
                                                     │  unwraps
                                                     ▼
                                          MVK (32 random bytes)
                                                     │
                          ┌──────────────────────────┴─────────────────────┐
                          ▼                                                ▼
              data key = AES-GCM(MVK)                       Shamir shares of MVK (optional)
                          │
                          ▼
              payload ciphertext (secrets, files, audit, signing key)
```

Derivation:

```
argon   = Argon2id(password = UTF8(passphrase), salt = salt[16],
                   m = 65536, t = 3, p = 1, out = 32)
keyfile = SHA-256(bytes of the .key file)          // 32 bytes
mix     = SHA-256( "crack-it-vault/v2/kek"
                 || argon
                 || keyfile
                 || ( 0x01 || prfOutput )  if a security key is enrolled )
KEK     = AES-GCM key imported from `mix`, extractable = false
```

`argon` and `mix` are zeroed after import. The passphrase, the key file bytes and the
PRF output are never stored. The MVK is random, never derived, and is only written to
disk wrapped by the KEK.

## 3. Vault record (version 2)

The record is what lives in IndexedDB and inside the `.crackit` container.

```json
{
  "version": 2,
  "vaultId": "base64(12 random bytes)",
  "kdf": { "name": "Argon2id", "version": 19, "memoryKiB": 65536,
           "iterations": 3, "parallelism": 1, "hashLength": 32 },
  "salt": "base64(16)",
  "keyfile": { "required": true, "digest": "base64(32) = SHA-256(key file)" },
  "webauthn": null,
  "shares": null,
  "envelope": { "iv": "base64(12)", "wrappedKey": "base64(48)" },
  "signingPublicKey": { "alg": "Ed25519", "jwk": { "…": "…" } },
  "data": { "iv": "base64(12)", "ciphertext": "base64(n)" },
  "createdAt": 1765700000000
}
```

* `webauthn`, when present: `{ "credentialId": "base64", "salt": "base64(32)", "label": "…" }`.
  The salt is the PRF input. `credentialId` is public.
* `shares`, when present: `{ "required": M, "total": N, "verifier": "base64(32) = SHA-256(MVK)" }`.
* `envelope.wrappedKey` is exactly 48 bytes: 32 bytes of MVK and a 16-byte tag.
* Validation rejects any other version, any missing factor block, a salt that is not
  16 bytes, an IV that is not 12 bytes, a wrapped key that is not 48 bytes, and a
  ciphertext shorter than 17 bytes.

The verifier in `shares`, like the GCM tag, lets anyone holding a candidate key test it
offline. It leaks nothing about the MVK beyond that yes/no test, and the MVK is 256
random bits.

## 4. Additional authenticated data

Header substitution must fail. Each GCM operation binds a context string:

```
data key:  "crack-it-vault|v2|data|<vaultId base64>"
envelope:  "crack-it-vault|v2|kek-envelope|<vaultId base64>"
```

A record with a swapped `vaultId`, salt or KDF block decrypts to a tag failure.
`keyfile.digest` is compared in constant time before Argon2id runs; a mismatch and a
wrong passphrase are indistinguishable to the caller (same error, same message, same
code path afterwards).

## 5. Payload (encrypted, schema 2)

```json
{
  "schema": 2,
  "createdAt": 0, "updatedAt": 0,
  "settings": { "shield": false },
  "signing": { "alg": "Ed25519", "privateJwk": {…}, "publicJwk": {…} },
  "secrets": [{ "id": "", "label": "", "secret": "", "createdAt": 0 }],
  "files": [{ "id": "", "name": "", "type": "", "size": 0, "createdAt": 0, "data": "base64" }],
  "audit": [{ "ts": 0, "event": "" }]
}
```

The whole payload is one ciphertext. File bytes are base64 inside it, so an attachment
is protected by the same tag as the secrets. Limits: 8 MiB per file, 20 MiB total,
40 files. The audit log keeps the last 200 events. The private signing key lives inside
the ciphertext, so it is protected at rest by the same key as the data.

## 6. `.crackit` container format

A binary file, not plain JSON:

```
offset  size  content
0       10    magic: 43 52 43 4B 49 54 0D 0A 1A 02   ("CRCKIT\r\n\x1a" + format 2)
10      4     meta length, big-endian uint32
14      n     meta block, UTF-8 JSON (no secret material)
14+n    4     record length, big-endian uint32
18+n    m     record block, UTF-8 JSON, data.ciphertext = ""
18+n+m  k     raw ciphertext bytes
```

Meta block:

```json
{
  "app": "crack-it-vault", "format": 2, "appVersion": "2.0",
  "exportedAt": "ISO-8601", "vaultId": "base64",
  "ciphertextLength": 354000,
  "ciphertextSha256": "base64(32)",
  "kdf": {…}, "keyfileRequired": true, "securityKeyEnrolled": false,
  "sharePlan": null,
  "signature": { "alg": "Ed25519", "publicKeyJwk": {…}, "value": "base64(64)" }
}
```

The reader checks: magic, both lengths against the real file size, allowed
`app`/`format`, ciphertext length against the header, and `SHA-256(ciphertext)` against
`ciphertextSha256`. Any mismatch stops the import with one error.

## 7. Signature

Signed byte string:

```
canonicalJson(meta with signature = null) || "\n" ||
canonicalJson(record block as written)    || "\n" ||
ciphertext bytes
```

`canonicalJson` sorts object keys recursively. The signature is Ed25519 when
`crypto.subtle` supports it, otherwise ECDSA P-256. The algorithm is stored in the
file, so a verifier never guesses. The reader reports `valid`, `invalid` or `none`;
an invalid signature is shown to the user in red and the import still asks for the
passphrase (the ciphertext is authenticated independently by GCM).

## 8. Shamir share file

```
-----BEGIN CRACKIT SHARE-----
format: 1
vault: <vaultId base64>
label: <owner label>
index: <i>-of-<n>
threshold: <M>
created: <ISO-8601>
share: <base64(32)>
checksum: <base64 SHA-256("crackit-share|1|<vaultId>|<i>|<share base64>")>
-----END CRACKIT SHARE-----
Any M of the N shares open the vault without the passphrase.
```

Combining:

* every share must have a distinct index 1..255 and the same 32-byte length;
* Lagrange interpolation at x = 0 over GF(2^8) rebuilds 32 bytes;
* `SHA-256(result)` must equal `record.shares.verifier`, else the attempt fails with
  the generic message.

Re-splitting an unlocked vault produces a new polynomial for the same MVK. Old shares
no longer combine to the right key. Re-keying (new passphrase) creates a new MVK, so all
shares are invalidated and the app clears the share plan.

## 9. Hardware security key

WebAuthn with the PRF extension:

1. Enrolment creates a credential with `extensions.prf.eval.first = salt32` and then
   performs an assertion to obtain the first 32 bytes of PRF output. A key that does
   not return PRF output is refused; nothing is stored.
2. Unlock performs an assertion with the same salt and mixes the 32-byte output into
   the KEK (`0x01 || prfOutput`). No output, no KEK, no unlock.
3. The credential id and salt are public; the secret never leaves the authenticator.

`userVerification` is `required`. The RP id is the page hostname.

## 10. Legacy version 1

Version 1 records (`kdf.name = "PBKDF2"`, 600 000 rounds) are still readable:
`PBKDF2-HMAC-SHA256(passphrase, salt) -> AES-256-GCM`, AAD
`crack-it-vault|v1|pbkdf2-sha256|<iterations>|<salt base64>`. The app only reads them
during import, then re-seals the payload as version 2 with a fresh MVK and a new
`.key` file, which it downloads at once.

## 11. Parameter limits enforced by the reader

| Parameter | Accepted range |
| --- | --- |
| `memoryKiB` | 8 192 … 1 048 576 |
| `iterations` | 1 … 32 |
| `parallelism` | 1 … 4 |
| `hashLength` | exactly 32 |
| salt | exactly 16 bytes |
| IV | exactly 12 bytes |
| shares | 2 ≤ N ≤ 16, 2 ≤ M ≤ N |

A record outside these limits is refused before any expensive work.

## 12. Known-answer tests

`npm test` runs 23 tests, including:

* Argon2id determinism across two runs and across salts;
* AES-256-GCM round trip and tamper rejection;
* SHA-256 test vector (`"abc"`);
* Shamir 3-of-5 rebuild, 2-share non-recovery, duplicate index rejection;
* container round trip, byte-flip rejection, signature valid/invalid;
* re-wrap (new passphrase) keeps the data and kills the old passphrase;
* Sentinel self-test suite, quarantine transition and recovery ladder.

The Sentinel runs a smaller subset at every start and after every quarantine:
SHA-256 vector, AES-GCM round trip plus tamper check, Argon2id known answer
(m = 8 KiB, t = 1, out = 16, `e209870d298a6398df32ac600b3c67fc`), Shamir 3-of-5,
and an IndexedDB write/read/delete probe.
