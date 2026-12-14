/*
 * CRACK IT — Sentinel.
 *
 * The Sentinel is the app's own antibody system. It runs known-answer
 * self-tests and watches the runtime. When something looks wrong it blocks
 * the vault (quarantine), keeps a record of why, and only re-enables the app
 * after a clean self-test run and a cooldown.
 *
 * It cannot repair a compromised browser, and it cannot see what a hostile
 * extension does outside this page. It stops the failures this page can see.
 */

import { VaultError, encoder, getCrypto, randomBytes, sha256, toHex } from "./base.js";
import { combineShares, splitSecret } from "./shamir.js";

export const HEALTHY = "healthy";
export const QUARANTINE = "quarantine";

export const COOLDOWN_LADDER = [10, 30, 60, 120, 300];
export const MAX_AUTO_RECOVERIES = 3;

export function cooldownSeconds(attempts) {
  const n = Number.isInteger(attempts) && attempts > 0 ? attempts : 0;
  if (n === 0) return COOLDOWN_LADDER[0];
  return COOLDOWN_LADDER[Math.min(COOLDOWN_LADDER.length - 1, n - 1)];
}

/** Findings that only deserve a warning and a log line. */
export const WARNING_CODES = new Set(["CSP_VIOLATION", "FOREIGN_FRAME"]);

/** Findings that stop the vault at once. */
export const BLOCKING_CODES = new Set([
  "NETWORK_ATTEMPT",
  "CRYPTO_SELFTEST_FAIL",
  "STORAGE_FAILURE",
  "STORAGE_TAMPER",
  "SHARE_TAMPER",
  "FRAME_ESCAPE",
]);

export function severityOf(code) {
  if (BLOCKING_CODES.has(code)) return "block";
  if (WARNING_CODES.has(code)) return "warn";
  return "block";
}

/** Known answer for the Argon2id self-test: m=8 KiB, t=1, p=1, out=16 bytes. */
export const ARGON2_SELFTEST = {
  password: "crack-it-selftest",
  salt: "000102030405060708090a0b0c0d0e0f",
  memoryKiB: 8,
  iterations: 1,
  parallelism: 1,
  hashLength: 16,
  expectedHex: "e209870d298a6398df32ac600b3c67fc",
};

const SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

/**
 * Run every self-test. Each entry is {name, ok, detail}.
 * `adapters` lets the browser plug in storage and asset checks.
 */
export async function runSelfTests(adapters = {}) {
  const results = [];
  const add = (name, ok, detail = "") => results.push({ name, ok: Boolean(ok), detail });

  let subtleOk = false;
  try {
    subtleOk = Boolean(getCrypto().subtle);
  } catch {
    subtleOk = false;
  }
  add("WebCrypto", subtleOk, subtleOk ? "AES-GCM + SHA-256 available" : "not available");

  if (subtleOk) {
    try {
      const digest = toHex(await sha256(encoder.encode("abc")));
      add("SHA-256 vector", digest === SHA256_ABC, digest === SHA256_ABC ? "matches" : "wrong digest");
    } catch (err) {
      add("SHA-256 vector", false, err.message);
    }

    try {
      const key = await getCrypto().subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
        "encrypt",
        "decrypt",
      ]);
      const iv = randomBytes(12);
      const sealed = await getCrypto().subtle.encrypt({ name: "AES-GCM", iv }, key, encoder.encode("ping"));
      const opened = await getCrypto().subtle.decrypt({ name: "AES-GCM", iv }, key, sealed);
      let tamperCaught = false;
      const broken = new Uint8Array(sealed);
      broken[0] ^= 0xff;
      try {
        await getCrypto().subtle.decrypt({ name: "AES-GCM", iv }, key, broken);
      } catch {
        tamperCaught = true;
      }
      add(
        "AES-256-GCM",
        new TextDecoder().decode(opened) === "ping" && tamperCaught,
        tamperCaught ? "round trip + tamper check" : "tampered data was accepted",
      );
    } catch (err) {
      add("AES-256-GCM", false, err.message);
    }
  }

  try {
    const engine = globalThis.hashwasm;
    if (!engine || typeof engine.argon2id !== "function") throw new Error("engine not loaded");
    const out = await engine.argon2id({
      password: ARGON2_SELFTEST.password,
      salt: new Uint8Array(Bufferish.fromHex(ARGON2_SELFTEST.salt)),
      iterations: ARGON2_SELFTEST.iterations,
      parallelism: ARGON2_SELFTEST.parallelism,
      memorySize: ARGON2_SELFTEST.memoryKiB,
      hashLength: ARGON2_SELFTEST.hashLength,
      outputType: "hex",
    });
    const ok = String(out) === ARGON2_SELFTEST.expectedHex;
    add("Argon2id vector", ok, ok ? "matches" : "wrong digest");
  } catch (err) {
    add("Argon2id vector", false, err.message || "engine error");
  }

  try {
    const secret = new Uint8Array(32);
    for (let i = 0; i < secret.length; i += 1) secret[i] = i * 7 + 3;
    const shares = splitSecret(secret, 3, 5);
    const rebuilt = combineShares([shares[0], shares[2], shares[4]]);
    const twoOnly = combineShares([shares[0], shares[2]]);
    const ok = toHex(rebuilt) === toHex(secret) && toHex(twoOnly) !== toHex(secret);
    add("Shamir 3-of-5", ok, ok ? "rebuild ok, 2 shares leak nothing usable" : "rebuild failed");
  } catch (err) {
    add("Shamir 3-of-5", false, err.message);
  }

  if (typeof adapters.storageTest === "function") {
    try {
      add("Storage", await adapters.storageTest(), "IndexedDB read/write/delete");
    } catch (err) {
      add("Storage", false, err.message || "storage error");
    }
  }

  return results;
}

const Bufferish = {
  fromHex(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i += 1) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return out;
  },
};

/** State transition, pure so it can be tested with a fake clock. */
export function decide({ state, findings, blockedAt, attempts, lastRecoverAt, now }) {
  const blocking = (findings || []).filter((f) => severityOf(f.code) === "block");
  if (blocking.length > 0) {
    return { state: QUARANTINE, reason: blocking[blocking.length - 1].code, blockedAt: blockedAt || now };
  }
  if (state === QUARANTINE) {
    const cooled = now - (blockedAt || 0) >= cooldownSeconds(attempts) * 1000;
    return { state: QUARANTINE, reason: "cooldown", blockedAt: blockedAt || now, cooled };
  }
  return { state: HEALTHY, reason: "", blockedAt: 0 };
}

/**
 * The runtime Sentinel. It owns the finding list, the quarantine state and the
 * recovery ladder. The app decides what to do with each transition.
 */
export class Sentinel {
  constructor({ load = null, save = null, now = () => Date.now(), onBlock = null, onUnblock = null } = {}) {
    this.load = load;
    this.save = save;
    this.now = now;
    this.onBlock = onBlock;
    this.onUnblock = onUnblock;
    this.state = HEALTHY;
    this.findings = [];
    this.blockedAt = 0;
    this.attempts = 0;
    this.lastRecoverAt = 0;
    this.lastResults = [];
    this.unblocked = new Set();
  }

  async hydrate() {
    if (!this.load) return this;
    try {
      const saved = await this.load();
      if (saved && typeof saved === "object") {
        this.state = saved.state === QUARANTINE ? QUARANTINE : HEALTHY;
        this.findings = Array.isArray(saved.findings) ? saved.findings.slice(-40) : [];
        this.blockedAt = Number(saved.blockedAt) || 0;
        this.attempts = Number(saved.attempts) || 0;
      }
    } catch {
      /* a missing record is fine */
    }
    return this;
  }

  async persist() {
    if (!this.save) return;
    try {
      await this.save({
        state: this.state,
        findings: this.findings.slice(-40),
        blockedAt: this.blockedAt,
        attempts: this.attempts,
        updatedAt: this.now(),
      });
    } catch {
      /* the Sentinel must not crash the app */
    }
  }

  get blocked() {
    return this.state === QUARANTINE;
  }

  async report(code, detail = "", { block = true } = {}) {
    if (this.unblocked.has(code)) return;
    const severity = block ? severityOf(code) : "warn";
    this.findings.push({
      code,
      detail: String(detail).slice(0, 200),
      severity,
      ts: this.now(),
    });
    if (this.findings.length > 40) this.findings.splice(0, this.findings.length - 40);

    if (severity === "block" && this.state !== QUARANTINE) {
      this.state = QUARANTINE;
      this.blockedAt = this.now();
      this.attempts = 0;
      await this.persist();
      if (this.onBlock) this.onBlock({ code, detail, findings: this.findings.slice(-6) });
      return;
    }
    if (this.state === QUARANTINE && severity === "block") {
      this.blockedAt = this.now();
    }
    await this.persist();
  }

  /** Run the self-tests and try to leave quarantine. */
  async recover(adapters = {}, { manual = false } = {}) {
    this.lastResults = await runSelfTests(adapters);
    const failed = this.lastResults.filter((r) => !r.ok);
    this.lastRecoverAt = this.now();
    await this.persist();

    if (failed.length > 0) {
      await this.report("CRYPTO_SELFTEST_FAIL", failed.map((r) => r.name).join(", "));
      return { ok: false, failed, results: this.lastResults };
    }

    if (this.state !== QUARANTINE) {
      return { ok: true, results: this.lastResults };
    }

    const waited = this.now() - this.blockedAt;
    const needed = cooldownSeconds(this.attempts) * 1000;
    if (!manual && waited < needed) {
      return { ok: false, waiting: Math.ceil((needed - waited) / 1000), results: this.lastResults };
    }
    if (!manual && this.attempts >= MAX_AUTO_RECOVERIES) {
      return { ok: false, needManual: true, results: this.lastResults };
    }

    this.state = HEALTHY;
    this.blockedAt = 0;
    this.attempts = 0;
    this.findings = this.findings.map((f) => ({ ...f, clearedAt: this.now() }));
    await this.persist();
    if (this.onUnblock) this.onUnblock({ results: this.lastResults, manual });
    return { ok: true, results: this.lastResults };
  }

  /** Count one failed recovery so the cooldown grows. */
  async noteFailedRecovery() {
    this.attempts = Math.min(99, this.attempts + 1);
    await this.persist();
    return this.attempts;
  }
}

/* ------------------------------------------------------------------ */
/* runtime monitors                                                    */
/* ------------------------------------------------------------------ */

/**
 * Wrap the network APIs. Every call is refused and reported. The CSP already
 * sets connect-src 'none'; this is the second lock and the audit trail.
 */
export function installNetworkShield(report) {
  if (globalThis.__crackitShield) return;
  globalThis.__crackitShield = true;

  const refuse = (name) => {
    report("NETWORK_ATTEMPT", name);
    return Promise.reject(new VaultError("NETWORK_BLOCKED", `Sentinel blocked ${name}.`));
  };

  if (typeof globalThis.fetch === "function") {
    globalThis.fetch = (input) => refuse(`fetch ${String(input).slice(0, 80)}`);
  }
  if (typeof globalThis.XMLHttpRequest === "function") {
    const proto = globalThis.XMLHttpRequest.prototype;
    proto.open = function blockedOpen(method, url) {
      report("NETWORK_ATTEMPT", `XHR ${method} ${String(url).slice(0, 80)}`);
      throw new VaultError("NETWORK_BLOCKED", "Sentinel blocked XMLHttpRequest.");
    };
  }
  for (const name of ["WebSocket", "EventSource"]) {
    if (typeof globalThis[name] === "function") {
      const original = globalThis[name];
      globalThis[name] = function blocked(url) {
        report("NETWORK_ATTEMPT", `${name} ${String(url).slice(0, 80)}`);
        throw new VaultError("NETWORK_BLOCKED", `Sentinel blocked ${name}.`);
      };
      globalThis[name].prototype = original.prototype;
    }
  }
  if (globalThis.navigator && typeof globalThis.navigator.sendBeacon === "function") {
    globalThis.navigator.sendBeacon = () => {
      report("NETWORK_ATTEMPT", "sendBeacon");
      return false;
    };
  }
}

export function installCspWatcher(report) {
  if (typeof document === "undefined") return;
  document.addEventListener("securitypolicyviolation", (event) => {
    const target = event.blockedURI || event.violatedDirective || "unknown";
    report("CSP_VIOLATION", `${event.violatedDirective} -> ${target}`, { block: false });
  });
}

export function installFrameGuard(report) {
  if (typeof window === "undefined") return;
  try {
    if (window.top !== window.self) report("FOREIGN_FRAME", "page is inside another frame", { block: false });
  } catch {
    report("FRAME_ESCAPE", "frame parent is cross-origin", { block: true });
  }
}

export function sentinelSummary(sentinel) {
  if (!sentinel) return "UNKNOWN";
  if (sentinel.state !== QUARANTINE) return "HEALTHY";
  return `QUARANTINE · ${sentinel.findings.filter((f) => severityOf(f.code) === "block").length} blocking`;
}


