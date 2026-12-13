/*
 * CRACK IT — crypto core.
 *
 * Zero-knowledge rules used by this file:
 *  - The passphrase never leaves this tab and is never stored.
 *  - Only {version, kdf, salt, iv, ciphertext} is persisted.
 *  - The AES-GCM key is not extractable.
 *  - A new random IV is used for every save.
 */

export const VAULT_VERSION = 1;
export const KDF_NAME = "PBKDF2";
export const KDF_HASH = "SHA-256";
export const KDF_ITERATIONS = 600000;
export const SALT_BYTES = 16;
export const IV_BYTES = 12;
export const MIN_PASSPHRASE_LENGTH = 12;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const COMMON_PASSWORDS = [
  "password", "passw0rd", "p@ssw0rd", "123456", "12345678", "123456789",
  "qwerty", "qwertyui", "letmein", "welcome", "admin", "iloveyou",
  "monkey", "dragon", "sunshine", "princess", "football", "baseball",
  "master", "shadow", "superman", "trustno1", "hunter2", "abc123",
  "111111", "000000", "login", "secret", "crackit", "vault",
  "changeme", "default", "starwars", "whatever",
];

export class VaultError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "VaultError";
    this.code = code;
  }
}

function getCrypto() {
  const c = globalThis.crypto;
  if (!c || !c.subtle || typeof c.getRandomValues !== "function") {
    throw new VaultError(
      "NO_CRYPTO",
      "WebCrypto is not available. Open this page over HTTPS or on localhost.",
    );
  }
  return c;
}

export function randomBytes(length) {
  const bytes = new Uint8Array(length);
  getCrypto().getRandomValues(bytes);
  return bytes;
}

export function bytesToBase64(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function base64ToBytes(value) {
  if (typeof value !== "string" || value.length === 0) {
    throw new VaultError("BAD_RECORD", "Vault record is missing binary fields.");
  }
  let binary;
  try {
    binary = atob(value);
  } catch {
    throw new VaultError("BAD_RECORD", "Vault record has invalid base64 data.");
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/** Bind the KDF header to the ciphertext so a swapped header cannot decrypt. */
function aadFor(version, iterations, saltBase64) {
  return encoder.encode(
    `crack-it-vault|v${version}|pbkdf2-sha256|${iterations}|${saltBase64}`,
  );
}

export async function deriveKey(passphrase, saltBytes, iterations = KDF_ITERATIONS) {
  const subtle = getCrypto().subtle;
  if (typeof passphrase !== "string" || passphrase.length === 0) {
    throw new VaultError("EMPTY_PASSPHRASE", "Passphrase is empty.");
  }
  if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 10000000) {
    throw new VaultError("BAD_RECORD", "Unsupported KDF iteration count.");
  }
  const baseKey = await subtle.importKey(
    "raw",
    encoder.encode(passphrase),
    { name: "PBKDF2" },
    false,
    ["deriveKey"],
  );
  return subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: saltBytes,
      iterations,
      hash: KDF_HASH,
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function sealWithKey(key, payload, saltBase64, iterations = KDF_ITERATIONS) {
  const subtle = getCrypto().subtle;
  const iv = randomBytes(IV_BYTES);
  const plaintext = encoder.encode(JSON.stringify(payload));
  const ciphertext = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: aadFor(VAULT_VERSION, iterations, saltBase64),
      tagLength: 128,
    },
    key,
    plaintext,
  );
  return {
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  };
}

export async function openWithKey(key, record) {
  const subtle = getCrypto().subtle;
  const iv = base64ToBytes(record.iv);
  const ciphertext = base64ToBytes(record.ciphertext);
  let plaintext;
  try {
    plaintext = await subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: aadFor(record.version, record.kdf.iterations, record.salt),
        tagLength: 128,
      },
      key,
      ciphertext,
    );
  } catch {
    // Same message for a wrong passphrase and a damaged vault: no oracle.
    throw new VaultError("DECRYPT_FAILED", "Wrong passphrase or damaged vault data.");
  }
  try {
    return JSON.parse(decoder.decode(plaintext));
  } catch {
    throw new VaultError("DECRYPT_FAILED", "Wrong passphrase or damaged vault data.");
  }
}

export function validateRecord(record) {
  if (!record || typeof record !== "object") {
    throw new VaultError("BAD_RECORD", "This file does not contain a vault record.");
  }
  if (record.version !== VAULT_VERSION) {
    throw new VaultError("BAD_RECORD", "Unsupported vault version.");
  }
  if (
    !record.kdf ||
    record.kdf.name !== KDF_NAME ||
    record.kdf.hash !== KDF_HASH ||
    !Number.isInteger(record.kdf.iterations)
  ) {
    throw new VaultError("BAD_RECORD", "Unsupported key derivation parameters.");
  }
  const salt = base64ToBytes(record.salt);
  if (salt.length !== SALT_BYTES) {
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

/** Build a brand new vault: new salt, new key, new IV. */
export async function createVault(passphrase, payload) {
  const salt = randomBytes(SALT_BYTES);
  const saltBase64 = bytesToBase64(salt);
  const key = await deriveKey(passphrase, salt, KDF_ITERATIONS);
  const record = {
    version: VAULT_VERSION,
    kdf: { name: KDF_NAME, hash: KDF_HASH, iterations: KDF_ITERATIONS },
    salt: saltBase64,
    iv: "",
    ciphertext: "",
  };
  const sealed = await sealWithKey(key, payload, saltBase64, KDF_ITERATIONS);
  return { record: { ...record, ...sealed }, key };
}

/** Derive the key and prove it with the GCM tag. */
export async function unlockVault(passphrase, record) {
  validateRecord(record);
  const key = await deriveKey(passphrase, base64ToBytes(record.salt), record.kdf.iterations);
  const payload = await openWithKey(key, record);
  return { key, payload };
}

export function emptyPayload(now = Date.now()) {
  return {
    schema: 1,
    createdAt: now,
    updatedAt: now,
    settings: { shield: false },
    secrets: [],
    audit: [],
  };
}

/** Add fields when an older or partial payload is read. */
export function normalizePayload(payload) {
  const base = emptyPayload();
  if (!payload || typeof payload !== "object") return base;
  return {
    schema: 1,
    createdAt: Number(payload.createdAt) || base.createdAt,
    updatedAt: Number(payload.updatedAt) || base.updatedAt,
    settings: {
      shield: Boolean(payload.settings && payload.settings.shield),
    },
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
