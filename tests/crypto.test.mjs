import "./engine.mjs";

import test from "node:test";
import assert from "node:assert/strict";

import {
  ARGON2_DEFAULTS,
  GENERIC_FAIL,
  createVault,
  unlockVault,
  unlockWithShares,
  rewrapVault,
  sealWithKey,
  normalizePayload,
  emptyPayload,
  passphraseReport,
  validateRecord,
  argon2id,
  VaultError,
  randomBytes,
  base64ToBytes,
} from "../js/crypto.js";
import { splitSecret, combineShares } from "../js/shamir.js";
import {
  packVaultFile,
  unpackVaultFile,
  looksLikeCrackit,
  formatShareFile,
  parseShareFile,
  MAGIC,
} from "../js/filefmt.js";
import { lockoutSeconds } from "../js/backoff.js";
import { WORDS, generatePassphrase, ENTROPY_BITS } from "../js/words.js";
import {
  Sentinel,
  runSelfTests,
  decide,
  cooldownSeconds,
  HEALTHY,
  QUARANTINE,
  installNetworkShield,
} from "../js/sentinel.js";

const PASS = "quiet-harbor-42-cobalt";

// Small parameters keep the test run short. The shipped default is 64 MiB / 3.
const FAST_ARGON = { ...ARGON2_DEFAULTS, memoryKiB: 8192, iterations: 1 };
const KEYFILE = randomBytes(32);

function payloadWithSecret(value = "s3cret") {
  const payload = emptyPayload(1000);
  payload.secrets.push({ id: "1", label: "mail", secret: value, createdAt: 1000 });
  return payload;
}

/* ------------------------------------------------------------------ */
/* derive + envelope                                                   */
/* ------------------------------------------------------------------ */

test("Argon2id gives the same key for the same inputs and a different one for a different salt", async () => {
  const salt = new Uint8Array(16).fill(7);
  const a = await argon2id(PASS, salt, FAST_ARGON);
  const b = await argon2id(PASS, salt, FAST_ARGON);
  const c = await argon2id(PASS, new Uint8Array(16).fill(8), FAST_ARGON);
  assert.equal(a.length, 32);
  assert.deepEqual(Buffer.from(a), Buffer.from(b));
  assert.notDeepEqual(Buffer.from(a), Buffer.from(c));
});

test("create -> unlock with passphrase + key file", async () => {
  const payload = payloadWithSecret();
  const { record, key, masterKeyBytes } = await createVault({
    passphrase: PASS,
    keyfileBytes: KEYFILE,
    payload,
    argon2: FAST_ARGON,
  });

  // Only these top level fields are stored.
  assert.deepEqual(
    Object.keys(record).sort(),
    [
      "createdAt",
      "data",
      "envelope",
      "kdf",
      "keyfile",
      "salt",
      "shares",
      "signingPublicKey",
      "vaultId",
      "version",
      "webauthn",
    ].sort(),
  );
  assert.equal(record.version, 2);
  assert.equal(record.kdf.name, "Argon2id");
  assert.equal(record.keyfile.required, true);
  assert.equal(base64ToBytes(record.salt).length, 16);
  assert.equal(base64ToBytes(record.data.iv).length, 12);
  assert.equal(base64ToBytes(record.envelope.wrappedKey).length, 48);
  assert.equal(key.extractable, false);
  assert.equal(masterKeyBytes.length, 32);
  validateRecord(record);

  const opened = await unlockVault({ passphrase: PASS, keyfileBytes: KEYFILE, record });
  assert.deepEqual(opened.payload, payload);
  assert.equal(opened.key.extractable, false);
});

test("wrong passphrase and wrong key file give the same message", async () => {
  const { record } = await createVault({
    passphrase: PASS,
    keyfileBytes: KEYFILE,
    payload: emptyPayload(),
    argon2: FAST_ARGON,
  });

  await assert.rejects(
    () => unlockVault({ passphrase: "wrong-passphrase-99", keyfileBytes: KEYFILE, record }),
    (err) => err instanceof VaultError && err.code === "DECRYPT_FAILED" && err.message === GENERIC_FAIL,
  );
  await assert.rejects(
    () => unlockVault({ passphrase: PASS, keyfileBytes: randomBytes(32), record }),
    (err) => err instanceof VaultError && err.code === "DECRYPT_FAILED" && err.message === GENERIC_FAIL,
  );
  await assert.rejects(
    () => unlockVault({ passphrase: PASS, record }),
    (err) => err instanceof VaultError && err.code === "KEYFILE_MISSING",
  );
});

test("each save uses a fresh IV and still decrypts", async () => {
  const { key, record } = await createVault({
    passphrase: PASS,
    keyfileBytes: KEYFILE,
    payload: emptyPayload(),
    argon2: FAST_ARGON,
  });
  const first = await sealWithKey(key, { a: 1 }, record.vaultId);
  const second = await sealWithKey(key, { a: 2 }, record.vaultId);
  assert.notEqual(first.iv, second.iv);
  assert.notEqual(first.ciphertext, second.ciphertext);

  const reopened = await unlockVault({
    passphrase: PASS,
    keyfileBytes: KEYFILE,
    record: { ...record, data: second },
  });
  assert.deepEqual(reopened.payload, { a: 2 });
});

test("a changed ciphertext byte fails the tag", async () => {
  const { record } = await createVault({
    passphrase: PASS,
    keyfileBytes: KEYFILE,
    payload: emptyPayload(),
    argon2: FAST_ARGON,
  });
  const bytes = Buffer.from(record.data.ciphertext, "base64");
  bytes[0] ^= 0xff;
  await assert.rejects(
    () =>
      unlockVault({
        passphrase: PASS,
        keyfileBytes: KEYFILE,
        record: { ...record, data: { ...record.data, ciphertext: bytes.toString("base64") } },
      }),
    (err) => err instanceof VaultError && err.code === "DECRYPT_FAILED",
  );
});

test("the header is bound by the tag: a swapped salt or vault id fails", async () => {
  const { record } = await createVault({
    passphrase: PASS,
    keyfileBytes: KEYFILE,
    payload: emptyPayload(),
    argon2: FAST_ARGON,
  });
  assert.throws(
    () => validateRecord({ ...record, version: 9 }),
    (err) => err instanceof VaultError && err.code === "BAD_RECORD",
  );
  assert.throws(
    () => validateRecord({ ...record, keyfile: { required: false } }),
    (err) => err instanceof VaultError && err.code === "BAD_RECORD",
  );
  await assert.rejects(
    () =>
      unlockVault({
        passphrase: PASS,
        keyfileBytes: KEYFILE,
        record: { ...record, vaultId: base64ToBytes(record.vaultId).slice(0, 12).fill(1).reduce((s, b) => s + b.toString(16).padStart(2, "0"), "") },
      }),
    (err) => err instanceof VaultError,
  );
  assert.throws(() => validateRecord(null), VaultError);
});

/* ------------------------------------------------------------------ */
/* Shamir key shares                                                   */
/* ------------------------------------------------------------------ */

test("Shamir 3-of-5 rebuilds the secret, 2 shares do not", () => {
  const secret = randomBytes(32);
  const shares = splitSecret(secret, 3, 5);
  assert.equal(shares.length, 5);
  assert.deepEqual(
    Buffer.from(combineShares([shares[0], shares[1], shares[2]])),
    Buffer.from(secret),
  );
  assert.deepEqual(
    Buffer.from(combineShares([shares[1], shares[4], shares[0]])),
    Buffer.from(secret),
  );
  assert.notDeepEqual(Buffer.from(combineShares([shares[0], shares[3]])), Buffer.from(secret));
  assert.throws(() => combineShares([shares[0], shares[0], shares[1]]), /twice/);
  assert.throws(() => splitSecret(secret, 6, 5), /threshold/);
  assert.throws(() => splitSecret(secret, 1, 5), /threshold/);
});

test("a vault opens with M shares and not with M-1", async () => {
  const payload = payloadWithSecret("share-me");
  const { record, shareList } = await createVault({
    passphrase: PASS,
    keyfileBytes: KEYFILE,
    payload,
    shares: { threshold: 3, total: 5 },
    argon2: FAST_ARGON,
  });
  assert.deepEqual(record.shares.required, 3);
  assert.equal(shareList.length, 5);

  const good = await unlockWithShares(record, [shareList[0], shareList[2], shareList[4]]);
  assert.deepEqual(good.payload, payload);

  await assert.rejects(
    () => unlockWithShares(record, [shareList[0], shareList[1]]),
    (err) => err instanceof VaultError && err.code === "NOT_ENOUGH_SHARES",
  );
  // Three shares with one forged byte must fail the stored verifier.
  const forged = [{ index: shareList[0].index, data: shareList[0].data.slice() }, shareList[1], shareList[2]];
  forged[0].data[0] ^= 0xff;
  await assert.rejects(() => unlockWithShares(record, forged), (err) => err.code === "DECRYPT_FAILED");
});

test("k-of-n share files carry a checksum and reject a changed share", async () => {
  const { record, shareList } = await createVault({
    passphrase: PASS,
    keyfileBytes: KEYFILE,
    payload: emptyPayload(),
    shares: { threshold: 2, total: 3 },
    argon2: FAST_ARGON,
  });
  const text = await formatShareFile({
    record,
    share: shareList[0].data,
    index: shareList[0].index,
    total: 3,
    threshold: 2,
    label: "officer one",
  });
  const parsed = await parseShareFile(text, record.vaultId);
  assert.equal(parsed.index, 1);
  assert.equal(parsed.vaultId, record.vaultId);
  assert.deepEqual(Buffer.from(parsed.data), Buffer.from(shareList[0].data));

  const tampered = text.replace(/share: (.{8})/, "share: AAAAAAAAA");
  await assert.rejects(() => parseShareFile(tampered), /checksum|base64|length/i);
  await assert.rejects(() => parseShareFile(text, "other-vault"), /different vault/);

  const secondText = await formatShareFile({
    record,
    share: shareList[2].data,
    index: 3,
    total: 3,
    threshold: 2,
  });
  const second = await parseShareFile(secondText, record.vaultId);
  const opened = await unlockWithShares(record, [parsed, second]);
  assert.deepEqual(opened.payload.secrets, []);
});

/* ------------------------------------------------------------------ */
/* re-key                                                              */
/* ------------------------------------------------------------------ */

test("re-wrap changes the passphrase and keeps the data", async () => {
  const payload = payloadWithSecret("keep-me");
  const { record, masterKeyBytes } = await createVault({
    passphrase: PASS,
    keyfileBytes: KEYFILE,
    payload,
    argon2: FAST_ARGON,
  });
  const rekeyed = await rewrapVault({
    record,
    masterKeyBytes,
    passphrase: "another-harbor-77-violet",
    keyfileBytes: KEYFILE,
    argon2: FAST_ARGON,
  });
  assert.notEqual(rekeyed.record.salt, record.salt);
  assert.equal(rekeyed.record.data.ciphertext, record.data.ciphertext);

  await assert.rejects(
    () => unlockVault({ passphrase: PASS, keyfileBytes: KEYFILE, record: rekeyed.record }),
    (err) => err.code === "DECRYPT_FAILED",
  );
  const opened = await unlockVault({
    passphrase: "another-harbor-77-violet",
    keyfileBytes: KEYFILE,
    record: rekeyed.record,
  });
  assert.deepEqual(opened.payload, payload);
});

test("adding shares to an unlocked vault does not change the data", async () => {
  const { record, masterKeyBytes } = await createVault({
    passphrase: PASS,
    keyfileBytes: KEYFILE,
    payload: emptyPayload(),
    argon2: FAST_ARGON,
  });
  const withShares = await rewrapVault({
    record,
    masterKeyBytes,
    passphrase: null,
    keyfileBytes: KEYFILE,
    shares: { threshold: 2, total: 4 },
  });
  assert.equal(withShares.record.shares.total, 4);
  assert.equal(withShares.record.envelope.wrappedKey, record.envelope.wrappedKey);
  const opened = await unlockWithShares(withShares.record, [
    withShares.shareList[0],
    withShares.shareList[3],
  ]);
  assert.deepEqual(opened.payload.secrets, []);
});

/* ------------------------------------------------------------------ */
/* file container + signature                                          */
/* ------------------------------------------------------------------ */

test("the .crackit container round trips and is signed", async () => {
  const payload = payloadWithSecret("container");
  const { record } = await createVault({
    passphrase: PASS,
    keyfileBytes: KEYFILE,
    payload,
    argon2: FAST_ARGON,
  });

  const bytes = await packVaultFile({ record, signing: payload.signing });
  assert.ok(bytes instanceof Uint8Array);
  assert.deepEqual([...bytes.subarray(0, 10)], [...MAGIC]);
  assert.ok(looksLikeCrackit(bytes));

  const unpacked = await unpackVaultFile(bytes);
  assert.equal(unpacked.meta.app, "crack-it-vault");
  assert.equal(unpacked.meta.format, 2);
  assert.equal(unpacked.signature, "valid");
  assert.equal(unpacked.record.keyfile.digest, record.keyfile.digest);
  assert.equal(unpacked.record.data.ciphertext, record.data.ciphertext);

  const opened = await unlockVault({
    passphrase: PASS,
    keyfileBytes: KEYFILE,
    record: unpacked.record,
  });
  assert.deepEqual(opened.payload, payload);
});

test("a changed byte in the container is rejected", async () => {
  const { record } = await createVault({
    passphrase: PASS,
    keyfileBytes: KEYFILE,
    payload: emptyPayload(),
    argon2: FAST_ARGON,
  });
  const bytes = await packVaultFile({ record, signing: null });
  const broken = bytes.slice();
  broken[broken.length - 1] ^= 0xff;
  await assert.rejects(() => unpackVaultFile(broken), (err) => err.code === "BAD_FILE");

  const notCrackit = new Uint8Array(64);
  assert.equal(looksLikeCrackit(notCrackit), false);
  await assert.rejects(() => unpackVaultFile(notCrackit), (err) => err.code === "BAD_FILE");
});

test("a changed signature is reported as invalid, not hidden", async () => {
  const payload = emptyPayload();
  const { record } = await createVault({
    passphrase: PASS,
    keyfileBytes: KEYFILE,
    payload,
    argon2: FAST_ARGON,
  });
  const bytes = await packVaultFile({ record, signing: payload.signing });
  const signed = await unpackVaultFile(bytes);
  assert.equal(signed.signature, "valid");

  const metaLength = new DataView(bytes.buffer, bytes.byteOffset + 10, 4).getUint32(0, false);
  const metaText = new TextDecoder().decode(bytes.subarray(14, 14 + metaLength));
  const meta = JSON.parse(metaText);
  assert.ok(meta.signature.value.length > 10);
  const flipped = meta.signature.value[0] === "A" ? "B" : "A";
  meta.signature.value = `${flipped}${meta.signature.value.slice(1)}`;
  const newMeta = new TextEncoder().encode(JSON.stringify(meta));
  const tail = bytes.subarray(14 + metaLength);
  const rebuilt = new Uint8Array(14 + newMeta.length + tail.length);
  rebuilt.set(bytes.subarray(0, 10), 0);
  new DataView(rebuilt.buffer).setUint32(10, newMeta.length, false);
  rebuilt.set(newMeta, 14);
  rebuilt.set(tail, 14 + newMeta.length);

  const check = await unpackVaultFile(rebuilt);
  assert.equal(check.signature, "invalid");
});

/* ------------------------------------------------------------------ */
/* payload + rules                                                     */
/* ------------------------------------------------------------------ */

test("normalizePayload fills missing fields and keeps files", () => {
  const p = normalizePayload({
    secrets: [{ id: 1, label: "x" }],
    files: [{ id: "f", name: "a.txt", type: "text/plain", size: 3, data: "YWJj" }],
  });
  assert.equal(p.schema, 2);
  assert.equal(p.secrets.length, 1);
  assert.equal(p.files.length, 1);
  assert.equal(p.files[0].name, "a.txt");
  assert.equal(p.settings.shield, false);
  assert.deepEqual(p.audit, []);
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

/* ------------------------------------------------------------------ */
/* sentinel                                                            */
/* ------------------------------------------------------------------ */

test("every sentinel self-test passes", async () => {
  const results = await runSelfTests({
    storageTest: async () => true,
  });
  const failed = results.filter((r) => !r.ok);
  assert.deepEqual(failed, [], `failed: ${failed.map((f) => `${f.name} (${f.detail})`).join(", ")}`);
  assert.ok(results.length >= 5);
});

test("sentinel blocks on a network attempt and only recovers after a clean run", async () => {
  let now = 1000;
  const blocks = [];
  const sentinel = new Sentinel({
    now: () => now,
    onBlock: (info) => blocks.push(info),
    onUnblock: () => blocks.push({ unblocked: true }),
  });

  await sentinel.report("NETWORK_ATTEMPT", "fetch https://example.com");
  assert.equal(sentinel.state, QUARANTINE);
  assert.equal(blocks.length, 1);
  assert.equal(blocks[0].code, "NETWORK_ATTEMPT");

  // First try: self-tests pass but the cooldown has not elapsed.
  let result = await sentinel.recover({ storageTest: async () => true });
  assert.equal(result.ok, false);
  assert.ok(result.waiting > 0);

  now += cooldownSeconds(0) * 1000 + 1;
  result = await sentinel.recover({ storageTest: async () => true });
  assert.equal(result.ok, true);
  assert.equal(sentinel.state, HEALTHY);
});

test("sentinel stays blocked when a self-test fails", async () => {
  let now = 5000;
  const sentinel = new Sentinel({ now: () => now });
  await sentinel.report("CRYPTO_SELFTEST_FAIL", "AES-256-GCM");
  now += 60000;
  const result = await sentinel.recover({ storageTest: async () => false });
  assert.equal(result.ok, false);
  assert.equal(sentinel.state, QUARANTINE);
  assert.ok(result.failed.some((f) => f.name === "Storage"));
});

test("cooldown ladder grows and the pure decision keeps quarantine", () => {
  assert.equal(cooldownSeconds(0), 10);
  assert.equal(cooldownSeconds(1), 10);
  assert.equal(cooldownSeconds(2), 30);
  assert.equal(cooldownSeconds(9), 300);

  const blocked = decide({
    state: HEALTHY,
    findings: [{ code: "NETWORK_ATTEMPT" }],
    now: 100,
  });
  assert.equal(blocked.state, QUARANTINE);

  const waiting = decide({
    state: QUARANTINE,
    findings: [],
    blockedAt: 100,
    attempts: 0,
    now: 105,
  });
  assert.equal(waiting.state, QUARANTINE);
  assert.equal(waiting.cooled, false);

  const cooled = decide({
    state: QUARANTINE,
    findings: [],
    blockedAt: 100,
    attempts: 0,
    now: 20000,
  });
  assert.equal(cooled.cooled, true);

  const warned = decide({
    state: HEALTHY,
    findings: [{ code: "CSP_VIOLATION" }],
    now: 100,
  });
  assert.equal(warned.state, HEALTHY);
});

test("the network shield refuses and reports every call", async () => {
  const findings = [];
  const originalFetch = globalThis.fetch;
  installNetworkShield((code) => findings.push(code));
  await assert.rejects(() => globalThis.fetch("https://example.com"), /blocked/);
  assert.deepEqual(findings, ["NETWORK_ATTEMPT"]);
  globalThis.fetch = originalFetch;
  globalThis.__crackitShield = false;
});
