import test from "node:test";
import assert from "node:assert/strict";

import {
  createVault,
  unlockVault,
  sealWithKey,
  normalizePayload,
  emptyPayload,
  passphraseReport,
  validateRecord,
  VaultError,
} from "../js/crypto.js";
import { lockoutSeconds } from "../js/backoff.js";
import { WORDS, generatePassphrase, ENTROPY_BITS } from "../js/words.js";

const PASS = "quiet-harbor-42-cobalt";

test("encrypt -> decrypt round trip", async () => {
  const payload = emptyPayload(1000);
  payload.secrets.push({ id: "1", label: "mail", secret: "s3cret", createdAt: 1000 });
  const { record, key } = await createVault(PASS, payload);

  // Only the allowed fields are stored.
  assert.deepEqual(
    Object.keys(record).sort(),
    ["ciphertext", "iv", "kdf", "salt", "version"].sort(),
  );
  assert.equal(record.kdf.iterations, 600000);
  assert.equal(Buffer.from(record.salt, "base64").length, 16);
  assert.equal(Buffer.from(record.iv, "base64").length, 12);

  const opened = await unlockVault(PASS, record);
  assert.deepEqual(opened.payload, payload);
  assert.equal(opened.key.extractable, false);
  assert.notEqual(key, null);
});

test("wrong passphrase fails with the same generic error", async () => {
  const { record } = await createVault(PASS, emptyPayload());
  await assert.rejects(
    () => unlockVault("wrong-passphrase-99", record),
    (err) => err instanceof VaultError && err.code === "DECRYPT_FAILED",
  );
});

test("edited ciphertext fails the GCM tag", async () => {
  const { record } = await createVault(PASS, emptyPayload());
  const bytes = Buffer.from(record.ciphertext, "base64");
  bytes[0] ^= 0xff;
  await assert.rejects(
    () => unlockVault(PASS, { ...record, ciphertext: bytes.toString("base64") }),
    (err) => err instanceof VaultError && err.code === "DECRYPT_FAILED",
  );
});

test("each save uses a fresh IV and still decrypts", async () => {
  const { key, record } = await createVault(PASS, emptyPayload());
  const first = await sealWithKey(key, { a: 1 }, record.salt);
  const second = await sealWithKey(key, { a: 2 }, record.salt);
  assert.notEqual(first.iv, second.iv);
  assert.notEqual(first.ciphertext, second.ciphertext);

  const reopened = await unlockVault(PASS, {
    ...record,
    iv: second.iv,
    ciphertext: second.ciphertext,
  });
  assert.deepEqual(reopened.payload, { a: 2 });
  validateRecord({ ...record, iv: second.iv, ciphertext: second.ciphertext });
});

test("bad records are rejected", () => {
  assert.throws(() => validateRecord(null), VaultError);
  assert.throws(
    () => validateRecord({ version: 1, kdf: { name: "PBKDF2", hash: "SHA-256", iterations: 600000 } }),
    VaultError,
  );
});

test("passphrase rules", () => {
  assert.equal(passphraseReport("short").ok, false);
  assert.equal(passphraseReport("password1234").ok, false);
  assert.equal(passphraseReport("aaaaaaaaaaaaaaaa").ok, false);
  assert.equal(passphraseReport(PASS).ok, true);
});

test("backoff ladder is 30s, 60s, ... capped at 600s", () => {
  assert.equal(lockoutSeconds(0), 0);
  assert.equal(lockoutSeconds(4), 0);
  assert.equal(lockoutSeconds(5), 30);
  assert.equal(lockoutSeconds(6), 60);
  assert.equal(lockoutSeconds(7), 120);
  assert.equal(lockoutSeconds(9), 480);
  assert.equal(lockoutSeconds(10), 600);
  assert.equal(lockoutSeconds(50), 600);
});

test("generated passphrase is strong and random", () => {
  const a = generatePassphrase();
  const b = generatePassphrase();
  assert.notEqual(a, b);
  assert.equal(a.split("-").length, 8);
  assert.equal(passphraseReport(a).ok, true);
  assert.ok(WORDS.length >= 256, `word list has ${WORDS.length} words`);
  assert.ok(ENTROPY_BITS >= 64);
});

test("normalizePayload fills missing fields", () => {
  const p = normalizePayload({ secrets: [{ id: 1, label: "x" }] });
  assert.equal(p.schema, 1);
  assert.equal(p.secrets.length, 1);
  assert.equal(p.settings.shield, false);
  assert.deepEqual(p.audit, []);
});
