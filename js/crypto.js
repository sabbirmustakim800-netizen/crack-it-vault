/*
 * CRACK IT — crypto core, format version 2.
 *
 * Rules this file keeps:
 *  - The passphrase, the .key file bytes and the security-key output never
 *    leave this tab and are never stored.
 *  - The vault master key (MVK) is random and is only ever written to disk
 *    wrapped by a key encryption key (KEK).
 *  - The data key is imported with extractable:false. A new IV is used for
 *    every save.
 *  - Everything the record needs to decrypt is bound into the GCM additional
 *    data, so swapped headers fail the tag check.
 *
 * Layers:
 *   passphrase --Argon2id--> 32 bytes ─┐
 *   .key file  --SHA-256--> digest ────┼--> SHA-256 -> KEK (AES-GCM)
 *   security key (PRF) --> 32 bytes ───┘        |
 *                                               v
 *                                     unwraps the MVK (32 random bytes)
 *                                               |
 *                              ┌────────────────┴──────────────┐
 *                              v                               v
 *                    AES-256-GCM data key              Shamir shares (M of N)
 */

import {
  VaultError,
  base64ToBytes,
  bytesToBase64,
  canonicalJson,
  concatBytes,
  constantTimeEqual,
  decoder,
  encoder,
  getCrypto,
  randomBytes,
  sha256,
  toHex,
  zeroize,
} from "./base.js";
import { combineShares, splitSecret } from "./shamir.js";

export {
  VaultError,
  base64ToBytes,
  bytesToBase64,
  canonicalJson,
  concatBytes,
  constantTimeEqual,
  decoder,
  encoder,
  getCrypto,
  randomBytes,
  sha256,
  toHex,
  zeroize,
};

export const VAULT_VERSION = 2;
export const LEGACY_VERSION = 1;
export const APP_ID = "crack-it-vault";
export const SALT_BYTES = 16;
export const IV_BYTES = 12;
export const VAULT_ID_BYTES = 12;
export const KEYFILE_BYTES = 32;
export const KEY_BYTES = 32;
export const MIN_PASSPHRASE_LENGTH = 12;

export const ARGON2_DEFAULTS = Object.freeze({
  name: "Argon2id",
  version: 19,
  memoryKiB: 65536,
  iterations: 3,
  parallelism: 1,
  hashLength: 32,
});

export const GENERIC_FAIL = "Wrong passphrase, wrong key file, or damaged vault data.";

const COMMON_PASSWORDS = [
  "password", "passw0rd", "p@ssw0rd", "123456", "12345678", "123456789",
  "qwerty", "qwertyui", "letmein", "welcome", "admin", "iloveyou",
  "monkey", "dragon", "sunshine", "princess", "football", "baseball",
  "master", "shadow", "superman", "trustno1", "hunter2", "abc123",
  "111111", "000000", "login", "secret", "crackit", "vault",
  "changeme", "default", "starwars", "whatever",
];

/* ------------------------------------------------------------------ */
/* Argon2id                                                            */
/* ------------------------------------------------------------------ */

/**
 * The bundled wasm engine is loaded by a classic <script> tag, so it lands on
 * globalThis.hashwasm. Nothing is fetched at run time.
 */
export function argon2Engine() {
  const engine = globalThis.hashwasm;
  if (!engine || typeof engine.argon2id !== "function") {
    throw new VaultError(
      "NO_ARGON2",
      "The local Argon2id engine did not load. Reload the page.",
    );
  }
  return engine;
}

export function argon2Ready() {
  return Boolean(globalThis.hashwasm && globalThis.hashwasm.argon2id);
}

export function assertArgon2Params(params) {
  const p = params || {};
  if (p.name !== "Argon2id") {
    throw new VaultError("BAD_RECORD", "Unsupported key derivation function.");
  }
  if (!Number.isInteger(p.memoryKiB) || p.memoryKiB < 8192 || p.memoryKiB > 1048576) {
    throw new VaultError("BAD_RECORD", "Unsupported Argon2id memory size.");
  }
  if (!Number.isInteger(p.iterations) || p.iterations < 1 || p.iterations > 32) {
    throw new VaultError("BAD_RECORD", "Unsupported Argon2id iteration count.");
  }
  if (!Number.isInteger(p.parallelism) || p.parallelism < 1 || p.parallelism > 4) {
    throw new VaultError("BAD_RECORD", "Unsupported Argon2id parallelism.");
  }
  if (!Number.isInteger(p.hashLength) || p.hashLength !== KEY_BYTES) {
    throw new VaultError("BAD_RECORD", "Unsupported Argon2id output length.");
  }
  return true;
}

/** Argon2id over the UTF-8 passphrase. Returns 32 raw bytes. */
export async function argon2id(passphrase, saltBytes, params = ARGON2_DEFAULTS) {
  const engine = argon2Engine();
  assertArgon2Params(params);
  if (typeof passphrase !== "string" || passphrase.length === 0) {
    throw new VaultError("EMPTY_PASSPHRASE", "Passphrase is empty.");
  }
  if (!(saltBytes instanceof Uint8Array) || saltBytes.length < 8) {
    throw new VaultError("BAD_RECORD", "Salt is too short.");
  }
  const out = await engine.argon2id({
    password: encoder.encode(passphrase),
    salt: saltBytes,
    iterations: params.iterations,
    parallelism: params.parallelism,
    memorySize: params.memoryKiB,
    hashLength: params.hashLength,
    outputType: "binary",
  });
  return out instanceof Uint8Array ? out : new Uint8Array(out);
}

/** Mix the factors, then make a non-extractable AES-GCM key encryption key. */
export async function deriveKek(passphrase, saltBytes, params, keyfileDigest, prfOutput) {
  if (!(keyfileDigest instanceof Uint8Array) || keyfileDigest.length !== 32) {
    throw new VaultError("KEYFILE_MISSING", "This vault needs its .key file.");
  }
  const argon = await argon2id(passphrase, saltBytes, params);
  const parts = [encoder.encode(`${APP_ID}/v2/kek`), argon, keyfileDigest];
  if (prfOutput) parts.push(new Uint8Array([1]), prfOutput);
  const mixed = await sha256(concatBytes(...parts));
  zeroize(argon);
  const kek = await getCrypto().subtle.importKey(
    "raw",
    mixed,
    { name: "AES-GCM" },
    false,
    ["encrypt", "decrypt"],
  );
  zeroize(mixed);
  return kek;
}

/* ------------------------------------------------------------------ */
/* record helpers                                                      */
/* ------------------------------------------------------------------ */

function aadEnvelope(vaultId) {
  return encoder.encode(`${APP_ID}|v2|kek-envelope|${vaultId}`);
}

function aadData(vaultId) {
  return encoder.encode(`${APP_ID}|v2|data|${vaultId}`);
}

function aadLegacy(iterations, saltBase64) {
  return encoder.encode(`crack-it-vault|v1|pbkdf2-sha256|${iterations}|${saltBase64}`);
}

export async function keyfileDigest(keyfileBytes) {
  if (!(keyfileBytes instanceof Uint8Array) || keyfileBytes.length < KEYFILE_BYTES) {
    throw new VaultError("KEYFILE_MISSING", `The key file must be at least ${KEYFILE_BYTES} bytes.`);
  }
  return sha256(keyfileBytes);
}

/** Import the raw master key as a non-extractable AES-256-GCM data key. */
export async function importDataKey(masterKeyBytes) {
  if (!(masterKeyBytes instanceof Uint8Array) || masterKeyBytes.length !== KEY_BYTES) {
    throw new VaultError("BAD_KEY", "Master key has the wrong length.");
  }
  return getCrypto().subtle.importKey(
    "raw",
    masterKeyBytes,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function wrapMasterKey(kek, masterKeyBytes, vaultId) {
  const subtle = getCrypto().subtle;
  const iv = randomBytes(IV_BYTES);
  const wrapped = await subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aadEnvelope(vaultId), tagLength: 128 },
    kek,
    masterKeyBytes,
  );
  return { iv: bytesToBase64(iv), wrappedKey: bytesToBase64(new Uint8Array(wrapped)) };
}

export async function unwrapMasterKey(kek, envelope, vaultId) {
  const subtle = getCrypto().subtle;
  try {
    const plain = await subtle.decrypt(
      {
        name: "AES-GCM",
        iv: base64ToBytes(envelope.iv),
        additionalData: aadEnvelope(vaultId),
        tagLength: 128,
      },
      kek,
      base64ToBytes(envelope.wrappedKey),
    );
    const bytes = new Uint8Array(plain);
    if (bytes.length !== KEY_BYTES) throw new Error("bad key length");
    return bytes;
  } catch {
    // Same message for a wrong passphrase, wrong key file and a damaged record.
    throw new VaultError("DECRYPT_FAILED", GENERIC_FAIL);
  }
}

export async function sealWithKey(key, payload, vaultId) {
  const subtle = getCrypto().subtle;
  const iv = randomBytes(IV_BYTES);
  const plaintext = encoder.encode(JSON.stringify(payload));
  const ciphertext = await subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aadData(vaultId), tagLength: 128 },
    key,
    plaintext,
  );
  return { iv: bytesToBase64(iv), ciphertext: bytesToBase64(new Uint8Array(ciphertext)) };
}

export async function openWithKey(key, record) {
  const subtle = getCrypto().subtle;
  const iv = base64ToBytes(record.data.iv);
  const ciphertext = base64ToBytes(record.data.ciphertext);
  let plaintext;
  try {
    plaintext = await subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: aadData(record.vaultId), tagLength: 128 },
      key,
      ciphertext,
    );
  } catch {
    throw new VaultError("DECRYPT_FAILED", GENERIC_FAIL);
  }
  try {
    return JSON.parse(decoder.decode(plaintext));
  } catch {
    throw new VaultError("DECRYPT_FAILED", GENERIC_FAIL);
  }
}

export function validateRecord(record) {
  if (!record || typeof record !== "object") {
    throw new VaultError("BAD_RECORD", "This file does not contain a vault record.");
  }
  if (record.version === LEGACY_VERSION) return validateLegacyRecord(record);
  if (record.version !== VAULT_VERSION) {
    throw new VaultError("BAD_RECORD", "Unsupported vault version.");
  }
  if (typeof record.vaultId !== "string" || base64ToBytes(record.vaultId).length !== VAULT_ID_BYTES) {
    throw new VaultError("BAD_RECORD", "Invalid vault id.");
  }
  assertArgon2Params(record.kdf);
  if (base64ToBytes(record.salt).length !== SALT_BYTES) {
    throw new VaultError("BAD_RECORD", "Invalid salt length.");
  }
  if (!record.keyfile || record.keyfile.required !== true || !record.keyfile.digest) {
    throw new VaultError("BAD_RECORD", "This vault record does not require a key file.");
  }
  if (base64ToBytes(record.keyfile.digest).length !== 32) {
    throw new VaultError("BAD_RECORD", "Invalid key file digest.");
  }
  if (!record.envelope || !record.envelope.iv || !record.envelope.wrappedKey) {
    throw new VaultError("BAD_RECORD", "Missing key envelope.");
  }
  if (base64ToBytes(record.envelope.iv).length !== IV_BYTES) {
    throw new VaultError("BAD_RECORD", "Invalid envelope IV.");
  }
  if (base64ToBytes(record.envelope.wrappedKey).length !== KEY_BYTES + 16) {
    throw new VaultError("BAD_RECORD", "Invalid wrapped key length.");
  }
  if (!record.data || !record.data.iv || !record.data.ciphertext) {
    throw new VaultError("BAD_RECORD", "Missing ciphertext.");
  }
  if (base64ToBytes(record.data.iv).length !== IV_BYTES) {
    throw new VaultError("BAD_RECORD", "Invalid IV length.");
  }
  if (base64ToBytes(record.data.ciphertext).length < 17) {
    throw new VaultError("BAD_RECORD", "Ciphertext is too short.");
  }
  if (record.shares) {
    if (!Number.isInteger(record.shares.required) || !Number.isInteger(record.shares.total)) {
      throw new VaultError("BAD_RECORD", "Invalid share plan.");
    }
    if (!record.shares.verifier || base64ToBytes(record.shares.verifier).length !== 32) {
      throw new VaultError("BAD_RECORD", "Invalid share verifier.");
    }
  }
  if (record.webauthn) {
    if (!record.webauthn.credentialId || !record.webauthn.salt) {
      throw new VaultError("BAD_RECORD", "Invalid security key block.");
    }
    if (base64ToBytes(record.webauthn.salt).length < 16) {
      throw new VaultError("BAD_RECORD", "Invalid security key salt.");
    }
  }
  return true;
}

export function validateLegacyRecord(record) {
  if (
    !record.kdf ||
    record.kdf.name !== "PBKDF2" ||
    record.kdf.hash !== "SHA-256" ||
    !Number.isInteger(record.kdf.iterations)
  ) {
    throw new VaultError("BAD_RECORD", "Unsupported legacy key derivation parameters.");
  }
  if (base64ToBytes(record.salt).length !== SALT_BYTES) {
    throw new VaultError("BAD_RECORD", "Invalid salt length.");
  }
  if (base64ToBytes(record.iv).length !== IV_BYTES) {
    throw new VaultError("BAD_RECORD", "Invalid IV length.");
  }
  if (base64ToBytes(record.ciphertext).length < 17) {
    throw new VaultError("BAD_RECORD", "Ciphertext is too short.");
  }
  return true;
}

/* ------------------------------------------------------------------ */
/* create / unlock                                                     */
/* ------------------------------------------------------------------ */

export async function createSigningIdentity() {
  const subtle = getCrypto().subtle;
  try {
    const pair = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const privateJwk = await subtle.exportKey("jwk", pair.privateKey);
    const publicJwk = await subtle.exportKey("jwk", pair.publicKey);
    if (!privateJwk.d) throw new Error("no private key");
    return { alg: "Ed25519", privateJwk, publicJwk };
  } catch {
    const pair = await subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    return {
      alg: "ECDSA-P256",
      privateJwk: await subtle.exportKey("jwk", pair.privateKey),
      publicJwk: await subtle.exportKey("jwk", pair.publicKey),
    };
  }
}

function importParamsFor(alg) {
  return alg === "Ed25519" ? { name: "Ed25519" } : { name: "ECDSA", namedCurve: "P-256" };
}

export async function signBytes(identity, bytes) {
  const subtle = getCrypto().subtle;
  const key = await subtle.importKey(
    "jwk",
    identity.privateJwk,
    importParamsFor(identity.alg),
    false,
    ["sign"],
  );
  const signature = await subtle.sign(importParamsFor(identity.alg), key, bytes);
  return bytesToBase64(new Uint8Array(signature));
}

export async function verifyBytes(publicJwk, alg, bytes, signatureB64) {
  if (!publicJwk || !alg || !signatureB64) return false;
  try {
    const subtle = getCrypto().subtle;
    const key = await subtle.importKey("jwk", publicJwk, importParamsFor(alg), false, ["verify"]);
    return await subtle.verify(
      importParamsFor(alg),
      key,
      base64ToBytes(signatureB64),
      bytes,
    );
  } catch {
    return false;
  }
}

/**
 * Make a new vault.
 *
 * @param {object} options
 * @param {string} options.passphrase
 * @param {Uint8Array} options.keyfileBytes 32+ random bytes from the .key file
 * @param {Uint8Array|null} options.prfOutput security key PRF output, or null
 * @param {object} options.payload
 * @param {{threshold:number,total:number}|null} options.shares
 * @param {object} [options.argon2] KDF parameters
 */
export async function createVault(options) {
  const {
    passphrase,
    keyfileBytes,
    prfOutput = null,
    payload,
    shares = null,
    argon2 = ARGON2_DEFAULTS,
  } = options;

  if (!Array.isArray(payload && payload.secrets)) {
    throw new VaultError("BAD_PAYLOAD", "Vault payload is malformed.");
  }
  if (!payload.signing) payload.signing = await createSigningIdentity();

  const vaultId = bytesToBase64(randomBytes(VAULT_ID_BYTES));
  const salt = randomBytes(SALT_BYTES);
  const digest = await keyfileDigest(keyfileBytes);
  const kek = await deriveKek(passphrase, salt, argon2, digest, prfOutput);
  const masterKeyBytes = randomBytes(KEY_BYTES);
  const envelope = await wrapMasterKey(kek, masterKeyBytes, vaultId);
  const key = await importDataKey(masterKeyBytes);
  const data = await sealWithKey(key, payload, vaultId);

  let shareBlock = null;
  let shareList = null;
  if (shares) {
    const shareListRaw = splitSecret(masterKeyBytes, shares.threshold, shares.total);
    shareBlock = {
      required: shares.threshold,
      total: shares.total,
      verifier: bytesToBase64(await sha256(masterKeyBytes)),
    };
    shareList = shareListRaw;
  }

  const record = {
    version: VAULT_VERSION,
    vaultId,
    kdf: { ...argon2 },
    salt: bytesToBase64(salt),
    keyfile: { required: true, digest: bytesToBase64(digest) },
    webauthn: prfOutput ? options.webauthnBlock || null : null,
    shares: shareBlock,
    envelope,
    signingPublicKey: { alg: payload.signing.alg, jwk: payload.signing.publicJwk },
    data,
    createdAt: Date.now(),
  };

  return { record, masterKeyBytes, key, shareList };
}

/** Unlock with passphrase + .key file, and the security key when enrolled. */
export async function unlockVault({ passphrase, keyfileBytes, prfOutput = null, record }) {
  validateRecord(record);
  if (record.version !== VAULT_VERSION) {
    throw new VaultError("LEGACY", "This is a version 1 backup. Import it to upgrade.");
  }
  if (!(keyfileBytes instanceof Uint8Array)) {
    throw new VaultError("KEYFILE_MISSING", "This vault needs its .key file.");
  }
  const digest = await keyfileDigest(keyfileBytes);
  if (!constantTimeEqual(digest, base64ToBytes(record.keyfile.digest))) {
    throw new VaultError("DECRYPT_FAILED", GENERIC_FAIL);
  }
  if (record.webauthn && !prfOutput) {
    throw new VaultError("NEED_SECURITY_KEY", "Touch your security key to unlock.");
  }
  const salt = base64ToBytes(record.salt);
  const kek = await deriveKek(passphrase, salt, record.kdf, digest, prfOutput);
  const masterKeyBytes = await unwrapMasterKey(kek, record.envelope, record.vaultId);
  const key = await importDataKey(masterKeyBytes);
  const payload = await openWithKey(key, record);
  return { key, masterKeyBytes, payload };
}

/** Unlock with M of N Shamir shares. No passphrase, no key file, no security key. */
export async function unlockWithShares(record, shares) {
  validateRecord(record);
  if (!record.shares) {
    throw new VaultError("NO_SHARES", "This vault has no key shares.");
  }
  if (!Array.isArray(shares) || shares.length < record.shares.required) {
    throw new VaultError(
      "NOT_ENOUGH_SHARES",
      `This vault needs ${record.shares.required} shares. You gave ${shares.length}.`,
    );
  }
  const masterKeyBytes = combineShares(shares);
  const verifier = await sha256(masterKeyBytes);
  if (!constantTimeEqual(verifier, base64ToBytes(record.shares.verifier))) {
    zeroize(masterKeyBytes);
    throw new VaultError("DECRYPT_FAILED", GENERIC_FAIL);
  }
  const key = await importDataKey(masterKeyBytes);
  let payload;
  try {
    payload = await openWithKey(key, record);
  } catch (err) {
    zeroize(masterKeyBytes);
    throw err;
  }
  return { key, masterKeyBytes, payload };
}

/**
 * Re-wrap the same master key with new factors, or change only the share plan.
 * The ciphertext, its IV and the vault id stay the same, so a re-wrap is cheap
 * and cannot lose data.
 *
 * `passphrase: null` means: keep the current salt and envelope, only replace
 * the M-of-N share set (needs the raw master key, so the vault is unlocked).
 */
export async function rewrapVault({
  record,
  masterKeyBytes,
  passphrase,
  keyfileBytes,
  prfOutput = null,
  webauthnBlock = undefined,
  shares = null,
  argon2 = ARGON2_DEFAULTS,
}) {
  validateRecord(record);
  if (!(masterKeyBytes instanceof Uint8Array) || masterKeyBytes.length !== KEY_BYTES) {
    throw new VaultError("BAD_KEY", "The vault key is not available. Unlock first.");
  }

  let shareList = null;
  let shareBlock = null;
  if (shares) {
    shareList = splitSecret(masterKeyBytes, shares.threshold, shares.total);
    shareBlock = {
      required: shares.threshold,
      total: shares.total,
      verifier: bytesToBase64(await sha256(masterKeyBytes)),
    };
  }

  if (passphrase === null || passphrase === undefined) {
    if (!shares) throw new VaultError("BAD_REQUEST", "Nothing to change.");
    return { record: { ...record, shares: shareBlock }, shareList };
  }

  const salt = randomBytes(SALT_BYTES);
  const digest = await keyfileDigest(keyfileBytes);
  const kek = await deriveKek(passphrase, salt, argon2, digest, prfOutput);
  const envelope = await wrapMasterKey(kek, masterKeyBytes, record.vaultId);
  const next = {
    ...record,
    kdf: { ...argon2 },
    salt: bytesToBase64(salt),
    keyfile: { required: true, digest: bytesToBase64(digest) },
    webauthn: webauthnBlock === undefined ? record.webauthn : webauthnBlock,
    shares: shareBlock,
    envelope,
    updatedAt: Date.now(),
  };
  return { record: next, shareList };
}

/* ------------------------------------------------------------------ */
/* legacy v1 (PBKDF2) — read only, upgraded on import                  */
/* ------------------------------------------------------------------ */

export async function unlockLegacyV1(passphrase, record) {
  validateLegacyRecord(record);
  const subtle = getCrypto().subtle;
  const baseKey = await subtle.importKey(
    "raw",
    encoder.encode(passphrase),
    { name: "PBKDF2" },
    false,
    ["deriveKey"],
  );
  const key = await subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: base64ToBytes(record.salt),
      iterations: record.kdf.iterations,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
  try {
    const plaintext = await subtle.decrypt(
      {
        name: "AES-GCM",
        iv: base64ToBytes(record.iv),
        additionalData: aadLegacy(record.kdf.iterations, record.salt),
        tagLength: 128,
      },
      key,
      base64ToBytes(record.ciphertext),
    );
    return JSON.parse(decoder.decode(plaintext));
  } catch {
    throw new VaultError("DECRYPT_FAILED", "Wrong passphrase or damaged vault data.");
  }
}

/* ------------------------------------------------------------------ */
/* payload                                                             */
/* ------------------------------------------------------------------ */

export const MAX_FILES = 40;
export const MAX_FILE_BYTES = 8 * 1024 * 1024;
export const MAX_TOTAL_FILE_BYTES = 20 * 1024 * 1024;

export function emptyPayload(now = Date.now()) {
  return {
    schema: 2,
    createdAt: now,
    updatedAt: now,
    settings: { shield: false },
    signing: null,
    secrets: [],
    files: [],
    audit: [],
  };
}

export function normalizePayload(payload) {
  const base = emptyPayload();
  if (!payload || typeof payload !== "object") return base;

  const files = Array.isArray(payload.files)
    ? payload.files
        .filter((f) => f && typeof f === "object" && typeof f.data === "string")
        .map((f) => ({
          id: String(f.id || ""),
          name: String(f.name || "file").slice(0, 120),
          type: String(f.type || "application/octet-stream").slice(0, 120),
          size: Number(f.size) || 0,
          createdAt: Number(f.createdAt) || base.createdAt,
          data: f.data,
        }))
        .slice(0, MAX_FILES)
    : [];

  return {
    schema: 2,
    createdAt: Number(payload.createdAt) || base.createdAt,
    updatedAt: Number(payload.updatedAt) || base.updatedAt,
    settings: {
      shield: Boolean(payload.settings && payload.settings.shield),
    },
    signing: payload.signing && payload.signing.privateJwk ? payload.signing : null,
    secrets: Array.isArray(payload.secrets)
      ? payload.secrets
          .filter((s) => s && typeof s === "object")
          .map((s) => ({
            id: String(s.id || ""),
            label: String(s.label || "untitled").slice(0, 60),
            secret: String(s.secret || ""),
            createdAt: Number(s.createdAt) || base.createdAt,
          }))
      : [],
    files,
    audit: Array.isArray(payload.audit)
      ? payload.audit
          .filter((a) => a && typeof a === "object")
          .map((a) => ({ ts: Number(a.ts) || 0, event: String(a.event || "") }))
          .slice(-200)
      : [],
  };
}

export function passphraseReport(passphrase) {
  const pass = typeof passphrase === "string" ? passphrase : "";
  const problems = [];

  if (pass.length < MIN_PASSPHRASE_LENGTH) {
    problems.push(`Use at least ${MIN_PASSPHRASE_LENGTH} characters.`);
  }
  const compact = pass.toLowerCase().replace(/[^a-z0-9]/g, "");
  const hits = COMMON_PASSWORDS.filter((word) => compact.includes(word));
  if (hits.length > 0) {
    problems.push("Contains a common password. Pick unrelated words.");
  }
  if (pass.length > 0 && /^(.)\1+$/.test(pass)) {
    problems.push("Do not repeat one character.");
  }

  let score = 0;
  if (pass.length >= 1) score = 1;
  if (pass.length >= MIN_PASSPHRASE_LENGTH) score = 2;
  if (pass.length >= 16) score = 3;
  if (pass.length >= 20 || (pass.length >= 16 && /\s|-/.test(pass) && /\d/.test(pass))) {
    score = 4;
  }
  if (problems.length > 0) score = Math.min(score, 1);

  const labels = ["EMPTY", "WEAK", "FAIR", "STRONG", "SOLID"];
  return {
    ok: problems.length === 0,
    score,
    label: labels[score],
    problems,
  };
}

export const __internal = { aadData, aadEnvelope, aadLegacy };
