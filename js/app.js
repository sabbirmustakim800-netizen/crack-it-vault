/*
 * CRACK IT — app logic.
 *
 * Flow:
 *   setup  -> .key file + passphrase -> Argon2id -> KEK -> wrap a random MVK
 *           -> AES-256-GCM payload -> IndexedDB
 *   unlock -> passphrase + .key (+ security key) -> unwrap MVK -> decrypt
 *   or     -> M of N Shamir shares -> MVK -> decrypt
 *   save   -> new random IV -> encrypt whole payload -> IndexedDB
 *   lock   -> zero the MVK and key file bytes, drop the payload, clear screen
 *
 * The Sentinel checks the environment, blocks the app when it sees something
 * wrong, and re-enables it after a clean self-test run.
 */

import {
  VAULT_VERSION,
  ARGON2_DEFAULTS,
  MIN_PASSPHRASE_LENGTH,
  KEYFILE_BYTES,
  MAX_FILE_BYTES,
  MAX_FILES,
  MAX_TOTAL_FILE_BYTES,
  GENERIC_FAIL,
  createVault,
  unlockVault,
  unlockWithShares,
  unlockLegacyV1,
  rewrapVault,
  sealWithKey,
  normalizePayload,
  emptyPayload,
  passphraseReport,
  validateRecord,
  base64ToBytes,
  bytesToBase64,
  randomBytes,
  zeroize,
  VaultError,
} from "./crypto.js";
import {
  packVaultFile,
  unpackVaultFile,
  looksLikeCrackit,
  formatShareFile,
  parseShareFile,
} from "./filefmt.js";
import { lockoutSeconds, formatDuration } from "./backoff.js";
import { generatePassphrase, ENTROPY_BITS } from "./words.js";
import {
  Sentinel,
  HEALTHY,
  installNetworkShield,
  installCspWatcher,
  installFrameGuard,
  severityOf,
} from "./sentinel.js";
import {
  webauthnSupported,
  enrollSecurityKey,
  readSecurityKey,
  credentialIdBase64,
} from "./webauthn.js";
import * as DB from "./db.js";

const IDLE_MS = 5 * 60 * 1000;
const CLIPBOARD_CLEAR_MS = 30 * 1000;
const WIPE_PHRASE = "DELETE MY VAULT";
const UI_PREFS_KEY = "crackit.ui";

const $ = (id) => document.getElementById(id);

const state = {
  record: null,
  key: null,
  masterKeyBytes: null,
  keyfileBytes: null,
  payload: null,
  fails: 0,
  lockUntil: 0,
  lastActivity: Date.now(),
  clipboardTimer: 0,
  toastTimer: 0,
  busy: false,
  pendingImport: null,
  pendingImportLegacy: null,
  shareUnlock: [],
  shareList: null,
  setupKeyfile: null,
  setupSecurity: null,
  newSecurity: null,
  ui: { crt: true, sfx: true },
  sentinel: null,
  viewerUrls: [],
  timers: { sentinel: 0 },
};

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

function uid() {
  const c = globalThis.crypto;
  if (c && typeof c.randomUUID === "function") return c.randomUUID();
  return [...randomBytes(16)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function setMsg(id, text, ok = false) {
  const el = $(id);
  if (!el) return;
  el.textContent = text || "";
  el.classList.toggle("ok", Boolean(ok));
}

function toast(text, isError = false) {
  const el = $("toast");
  el.textContent = text;
  el.classList.toggle("error", isError);
  el.hidden = false;
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => {
    el.hidden = true;
  }, 4600);
}

function makeButton(text, variant, onClick) {
  const b = document.createElement("button");
  b.type = "button";
  b.className = `btn tiny${variant ? ` ${variant}` : ""}`;
  b.textContent = text;
  b.addEventListener("click", onClick);
  return b;
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function bytesToBase64Sync(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

function base64ToBytesSync(value) {
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

function downloadBytes(bytes, filename, type = "application/octet-stream") {
  const blob = new Blob([bytes], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}

function dateStamp() {
  return new Date().toISOString().slice(0, 10).replace(/-/g, "");
}

function quarantineActive() {
  return Boolean(state.sentinel && state.sentinel.blocked);
}

function guard() {
  if (!quarantineActive()) return true;
  toast("SENTINEL QUARANTINE. The vault is stopped until the self-test passes.", true);
  return false;
}

/* ------------------------------------------------------------------ */
/* audio + ui prefs                                                    */
/* ------------------------------------------------------------------ */

let audioCtx = null;

function beep(kind) {
  if (!state.ui.sfx) return;
  try {
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) return;
    audioCtx = audioCtx || new Ctx();
    if (audioCtx.state === "suspended") audioCtx.resume();
    const now = audioCtx.currentTime;
    const osc = audioCtx.createOscillator();
    const gain = audioCtx.createGain();
    const freq = kind === "bad" ? 150 : kind === "lock" ? 320 : kind === "copy" ? 1040 : 840;
    osc.type = "square";
    osc.frequency.setValueAtTime(freq, now);
    if (kind === "bad") osc.frequency.exponentialRampToValueAtTime(70, now + 0.22);
    gain.gain.setValueAtTime(0.035, now);
    gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.2);
    osc.connect(gain);
    gain.connect(audioCtx.destination);
    osc.start(now);
    osc.stop(now + 0.22);
  } catch {
    /* audio is optional */
  }
}

function loadUiPrefs() {
  try {
    const raw = localStorage.getItem(UI_PREFS_KEY);
    if (!raw) return;
    const parsed = JSON.parse(raw);
    state.ui.crt = parsed.crt !== false;
    state.ui.sfx = parsed.sfx !== false;
  } catch {
    /* preferences are optional */
  }
}

function saveUiPrefs() {
  try {
    localStorage.setItem(UI_PREFS_KEY, JSON.stringify(state.ui));
  } catch {
    /* ignore */
  }
}

function applyUiPrefs() {
  document.body.classList.toggle("crt", state.ui.crt);
  $("btn-crt").textContent = state.ui.crt ? "SCAN ON" : "SCAN OFF";
  $("btn-crt").setAttribute("aria-pressed", String(state.ui.crt));
  $("btn-sound").textContent = state.ui.sfx ? "SFX ON" : "SFX OFF";
  $("btn-sound").setAttribute("aria-pressed", String(state.ui.sfx));
}

/* ------------------------------------------------------------------ */
/* clipboard                                                           */
/* ------------------------------------------------------------------ */

async function copyText(text, label = "Copied") {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    toast("Clipboard is blocked. Reveal the value and copy it by hand.", true);
    return false;
  }
  clearTimeout(state.clipboardTimer);
  state.clipboardTimer = setTimeout(clearClipboard, CLIPBOARD_CLEAR_MS);
  toast(`${label}. Clipboard clears in 30 s.`);
  beep("copy");
  return true;
}

async function clearClipboard() {
  clearTimeout(state.clipboardTimer);
  state.clipboardTimer = 0;
  try {
    await navigator.clipboard.writeText("clipboard cleared by CRACK_IT");
  } catch {
    /* the page may be in the background; best effort */
  }
}

/* ------------------------------------------------------------------ */
/* sentinel                                                            */
/* ------------------------------------------------------------------ */

async function startSentinel() {
  const sentinel = new Sentinel({
    load: () => DB.getMeta("sentinel"),
    save: (value) => DB.putMeta("sentinel", value),
    onBlock: ({ code, detail }) => {
      if (state.key) lock(`sentinel: ${code}`);
      renderSentinel();
      toast(`SENTINEL blocked the vault: ${code} ${detail}`.trim(), true);
      beep("bad");
    },
    onUnblock: ({ manual }) => {
      renderSentinel();
      toast(manual ? "Sentinel: diagnostics passed. Vault enabled." : "Sentinel: self-check passed. Vault enabled.");
      beep("ok");
    },
  });
  await sentinel.hydrate();
  state.sentinel = sentinel;

  installNetworkShield((code, detail) => {
    sentinel.report(code, detail);
  });
  installCspWatcher((code, detail, options) => {
    sentinel.report(code, detail, options);
  });
  installFrameGuard((code, detail, options) => {
    sentinel.report(code, detail, options);
  });

  renderSentinel();
  await sentinel.recover(sentinelAdapters());
  renderSentinel();
}

function sentinelAdapters() {
  return {
    storageTest: async () => {
      const probe = { nonce: bytesToBase64Sync(randomBytes(8)), at: Date.now() };
      await DB.putMeta("selftest", probe);
      const back = await DB.getMeta("selftest");
      await DB.putMeta("selftest", null);
      return Boolean(back && back.nonce === probe.nonce);
    },
  };
}

async function sentinelTick() {
  if (!state.sentinel) return;
  if (state.sentinel.state !== HEALTHY) {
    // Try to leave quarantine at most every 5 seconds.
    if (Date.now() - (state.lastRecoverAttempt || 0) > 5000) {
      state.lastRecoverAttempt = Date.now();
      const result = await state.sentinel.recover(sentinelAdapters());
      if (!result.ok && !result.waiting) await state.sentinel.noteFailedRecovery();
      renderSentinel();
    }
    return;
  }
  if (state.record && !state.key && state.lockUntil) renderLockout();
  if (state.key) {
    paintIdleTimer();
    if (Date.now() - state.lastActivity >= IDLE_MS) lock("5 min idle");
  }
}

function renderSentinel() {
  const sentinel = state.sentinel;
  const banner = $("sentinel-banner");
  const healthy = !sentinel || sentinel.state === HEALTHY;
  banner.hidden = healthy;
  if (!healthy) {
    const blocking = sentinel.findings.filter((f) => severityOf(f.code) === "block");
    const last = blocking[blocking.length - 1];
    $("sentinel-banner-text").textContent = last
      ? `QUARANTINE · ${last.code} · ${last.detail}`
      : "QUARANTINE · waiting for a clean self-test";
    $("sentinel-banner-state").textContent = sentinel.attempts
      ? `AUTO-RECOVERY TRY ${sentinel.attempts}`
      : "AUTO-RECOVERY ARMED";
  }

  const statusEl = $("sentinel-state");
  if (statusEl) {
    statusEl.textContent = healthy ? "HEALTHY" : "QUARANTINE";
    statusEl.className = `tag${healthy ? "" : " danger"}`;
  }
  const list = $("sentinel-checks");
  if (list) {
    list.replaceChildren();
    const results = sentinel ? sentinel.lastResults : [];
    for (const result of results) {
      const li = document.createElement("li");
      li.className = result.ok ? "ok" : "bad";
      li.textContent = `${result.ok ? "PASS" : "FAIL"} ${result.name}${result.detail ? ` · ${result.detail}` : ""}`;
      list.append(li);
    }
    if (results.length === 0) {
      const li = document.createElement("li");
      li.textContent = "No self-test has run yet.";
      list.append(li);
    }
  }
  const findings = $("sentinel-findings");
  if (findings) {
    findings.replaceChildren();
    const recent = sentinel ? sentinel.findings.slice(-8).reverse() : [];
    for (const finding of recent) {
      const li = document.createElement("li");
      li.className = severityOf(finding.code) === "block" ? "bad" : "";
      const time = new Date(finding.ts).toLocaleTimeString([], { hour12: false });
      li.textContent = `${time} ${finding.code}${finding.detail ? ` · ${finding.detail}` : ""}`;
      findings.append(li);
    }
    if (recent.length === 0) {
      const li = document.createElement("li");
      li.textContent = "No anomaly recorded.";
      findings.append(li);
    }
  }
  for (const id of ["btn-share-manage", "btn-hw-enroll"]) {
    const el = $(id);
    if (el) el.disabled = !healthy;
  }
}

async function runDiagnostics({ manual = false } = {}) {
  if (!state.sentinel) return;
  const result = await state.sentinel.recover(sentinelAdapters(), { manual });
  renderSentinel();
  if (result.ok) {
    toast("Sentinel: all antibodies passed.");
    beep("ok");
    return;
  }
  if (result.waiting) {
    toast(`Sentinel: cooldown ${result.waiting}s. Self-test passed, waiting to re-enable.`, true);
    return;
  }
  if (result.needManual) {
    toast("Sentinel: automatic recovery gave up. Run diagnostics by hand.", true);
    return;
  }
  toast(`Sentinel: ${(result.failed || []).map((f) => f.name).join(", ")} failed.`, true);
  beep("bad");
}

/* ------------------------------------------------------------------ */
/* screens                                                             */
/* ------------------------------------------------------------------ */

function showGate(mode) {
  $("gate-screen").hidden = false;
  $("vault-screen").hidden = true;
  $("setup-panel").hidden = mode !== "setup";
  $("unlock-panel").hidden = mode !== "unlock";
  $("status-pill").textContent = "LOCKED";
  $("status-pill").className = "pill locked";
  $("btn-lock").hidden = true;
  $("idle-timer").textContent = "AUTO-LOCK --:--";

  if (mode === "unlock" && state.record) {
    const r = state.record;
    $("unlock-meta").textContent =
      `RECORD v${r.version} · ARGON2ID ${r.kdf.memoryKiB / 1024} MiB · t=${r.kdf.iterations} · ` +
      `KEYFILE ${r.keyfile.digest.slice(0, 8)}…` +
      (r.webauthn ? ` · SECURITY KEY ${credentialIdBase64(r.webauthn).slice(0, 10)}…` : "") +
      (r.shares ? ` · ${r.shares.required}-OF-${r.shares.total} SHARES` : "");
    $("unlock-keyfile-label").textContent = `.KEY FILE (${r.keyfile.digest.slice(0, 8)}…)`;
    $("gate-shares").hidden = !r.shares;
    renderLockout();
    if (window.matchMedia("(pointer: fine)").matches) {
      setTimeout(() => $("unlock-pass").focus(), 40);
    }
  } else {
    $("setup-msg").textContent = "";
  }
  updateKpis();
}

function enterVault() {
  $("gate-screen").hidden = true;
  $("vault-screen").hidden = false;
  $("status-pill").textContent = "UNLOCKED";
  $("status-pill").className = "pill unlocked";
  $("btn-lock").hidden = false;
  state.lastActivity = Date.now();
  $("add-label").value = "";
  $("add-secret").value = "";
  setMsg("add-msg", "");
  setMsg("file-msg", "");
  renderSecrets();
  renderFiles();
  renderAudit();
  renderStored();
  renderShield();
  renderSentinel();
  updateKpis();
  paintIdleTimer();
}

function showSetupScreen() {
  showGate("setup");
  $("setup-pass").value = "";
  $("setup-confirm").value = "";
  $("setup-ack").checked = false;
  $("setup-ack-keyfile").checked = false;
  $("setup-generated").hidden = true;
  $("setup-copy-gen").hidden = true;
  $("setup-generate").textContent = "GENERATE RANDOM";
  $("setup-keyfile-download").hidden = true;
  $("setup-keyfile-status").textContent = "NO .KEY FILE YET — MAKE ONE.";
  $("setup-shares-on").checked = false;
  $("setup-share-options").hidden = true;
  $("setup-hw-on").checked = false;
  $("setup-hw-status").textContent = webauthnSupported()
    ? "Optional. A key with WebAuthn PRF."
    : "This browser has no WebAuthn here.";
  $("setup-hw-enroll").disabled = !webauthnSupported();
  state.setupKeyfile = null;
  state.setupSecurity = null;
  paintStrength("", "setup");
}

async function lock(reasonText) {
  if (!state.key && !state.payload) return;
  state.key = null;
  state.payload = null;
  zeroize(state.masterKeyBytes);
  state.masterKeyBytes = null;
  zeroize(state.keyfileBytes);
  state.keyfileBytes = null;
  state.shareList = null;
  closeViewer();
  clearClipboard();
  $("secret-list").replaceChildren();
  $("file-list").replaceChildren();
  $("audit-list").replaceChildren();
  $("stored-fields").replaceChildren();
  $("add-label").value = "";
  $("add-secret").value = "";
  $("unlock-pass").value = "";
  $("unlock-keyfile").value = "";
  setMsg("unlock-msg", "");
  state.lastActivity = Date.now();
  showGate("unlock");
  $("unlock-hint").textContent = reasonText
    ? `Locked: ${reasonText}. Enter your passphrase and key file.`
    : "Enter your passphrase and choose your .key file.";
  beep("lock");
  toast(reasonText ? `Vault locked (${reasonText}).` : "Vault locked.");
}

/* ------------------------------------------------------------------ */
/* strength + generator                                                */
/* ------------------------------------------------------------------ */

function paintStrength(pass, prefix) {
  const report = passphraseReport(pass);
  const bar = $(`${prefix}-strength-bar`);
  if (bar) {
    bar.dataset.score = String(report.score);
    [...bar.children].forEach((el, i) => el.classList.toggle("on", i < report.score));
  }
  const label = $(`${prefix}-strength-label`);
  if (label) label.textContent = report.label;
  const problems = $(`${prefix}-problems`);
  if (problems) {
    problems.textContent = report.problems[0] || (pass ? "Passphrase is acceptable." : "");
  }
  return report;
}

function handleGenerate(prefix) {
  let pass;
  try {
    pass = generatePassphrase();
  } catch (err) {
    setMsg(`${prefix}-msg`, err.message || "Could not generate a passphrase.");
    return;
  }
  $(`${prefix}-pass`).value = pass;
  $(`${prefix}-confirm`).value = pass;
  const generated = $(`${prefix}-generated`);
  generated.textContent = `${pass}  ·  ~${ENTROPY_BITS} BITS`;
  generated.hidden = false;
  $(`${prefix}-copy-gen`).hidden = false;
  paintStrength(pass, prefix);
  setMsg(`${prefix}-msg`, "");
  beep("copy");
}

/* ------------------------------------------------------------------ */
/* key file + security key in setup                                    */
/* ------------------------------------------------------------------ */

function makeSetupKeyfile() {
  state.setupKeyfile = randomBytes(KEYFILE_BYTES);
  const digestBytes = state.setupKeyfile;
  $("setup-keyfile-status").textContent =
    `KEY FILE READY · ${KEYFILE_BYTES} RANDOM BYTES · ${bytesToBase64Sync(digestBytes).slice(0, 8)}…`;
  $("setup-keyfile-download").hidden = false;
  $("setup-ack-keyfile").checked = false;
  beep("copy");
}

function downloadSetupKeyfile() {
  if (!state.setupKeyfile) return;
  downloadBytes(state.setupKeyfile.slice(), `crack-it-${dateStamp()}.key`);
  toast("Key file downloaded. Store it apart from the backup file.");
}

async function enrollSetupSecurityKey() {
  if (!guard()) return;
  $("setup-hw-enroll").disabled = true;
  $("setup-hw-status").textContent = "WAITING FOR THE KEY…";
  try {
    const enrolled = await enrollSecurityKey({ label: "crack-it vault" });
    state.setupSecurity = enrolled;
    $("setup-hw-status").textContent = `ENROLLED · ${enrolled.block.label} · ${enrolled.block.credentialId.slice(0, 10)}…`;
    $("setup-hw-on").checked = true;
    beep("ok");
  } catch (err) {
    $("setup-hw-status").textContent = err.message;
    $("setup-hw-on").checked = false;
    state.setupSecurity = null;
    beep("bad");
  } finally {
    $("setup-hw-enroll").disabled = !webauthnSupported();
  }
}

/* ------------------------------------------------------------------ */
/* setup + unlock                                                      */
/* ------------------------------------------------------------------ */

async function onSetup(event) {
  event.preventDefault();
  if (state.busy || !guard()) return;

  const pass = $("setup-pass").value;
  const confirm = $("setup-confirm").value;
  const report = paintStrength(pass, "setup");

  if (!report.ok) {
    setMsg("setup-msg", report.problems[0] || "Passphrase is too weak.");
    $("setup-pass").focus();
    return;
  }
  if (pass !== confirm) {
    setMsg("setup-msg", "Passphrases do not match.");
    $("setup-confirm").focus();
    return;
  }
  if (!state.setupKeyfile) {
    setMsg("setup-msg", "Make a .key file first. It is required at every unlock.");
    return;
  }
  if (!$("setup-ack-keyfile").checked) {
    setMsg("setup-msg", "Confirm that you saved the .key file. It cannot be recovered.");
    return;
  }
  if (!$("setup-ack").checked) {
    setMsg("setup-msg", "Confirm that you understand there is no recovery.");
    return;
  }

  let shares = null;
  if ($("setup-shares-on").checked) {
    const threshold = Number($("setup-share-m").value);
    const total = Number($("setup-share-n").value);
    if (!(threshold >= 2 && total >= threshold && total <= 16)) {
      setMsg("setup-msg", "Share plan: 2 to 16 shares, threshold at least 2.");
      return;
    }
    shares = { threshold, total };
  }
  const webauthnBlock = $("setup-hw-on").checked && state.setupSecurity
    ? state.setupSecurity.block
    : null;
  const prfOutput = $("setup-hw-on").checked && state.setupSecurity ? state.setupSecurity.prfOutput : null;

  setBusy(true, "setup-submit", "FORGING KEY…");
  setMsg("setup-msg", "Argon2id is using 64 MiB of RAM. This takes a moment.");
  try {
    const payload = emptyPayload();
    const result = await createVault({
      passphrase: pass,
      keyfileBytes: state.setupKeyfile,
      prfOutput,
      webauthnBlock,
      payload,
      shares,
    });
    await DB.putVaultRecord(result.record);
    await DB.putMeta("backoff", { fails: 0, until: 0, updatedAt: Date.now() });
    state.record = result.record;
    state.key = result.key;
    state.masterKeyBytes = result.masterKeyBytes;
    state.keyfileBytes = state.setupKeyfile.slice();
    state.shareList = result.shareList;
    state.payload = payload;
    state.fails = 0;
    state.lockUntil = 0;
    zeroize(state.setupKeyfile);
    state.setupKeyfile = null;
    state.setupSecurity = null;
    showSetupScreen();
    await commit("VAULT CREATED");
    enterVault();
    if (result.shareList) {
      openShareManage();
      toast("Vault created. Download and hand out the key shares now.");
    } else {
      toast("Vault created. Export an encrypted backup now.");
    }
    beep("ok");
  } catch (err) {
    setMsg("setup-msg", err instanceof VaultError ? err.message : "Could not create the vault. Is storage enabled?");
  } finally {
    setBusy(false, "setup-submit");
  }
}

async function readKeyfileInput(id) {
  const input = $(id);
  const file = input.files && input.files[0];
  if (!file) return null;
  if (file.size < KEYFILE_BYTES || file.size > 4096) {
    throw new VaultError("BAD_KEYFILE", "That file is not a CRACK IT key file.");
  }
  return new Uint8Array(await file.arrayBuffer());
}

async function onUnlock(event) {
  event?.preventDefault();
  if (state.busy || !guard()) return;
  if (activeLockoutUntil()) {
    renderLockout();
    return;
  }
  const pass = $("unlock-pass").value;
  if (!pass) {
    setMsg("unlock-msg", "Enter your passphrase.");
    return;
  }

  setBusy(true, "unlock-submit", "DERIVING…");
  setMsg("unlock-msg", "Argon2id · 64 MiB · 3 passes. This takes a moment.");
  try {
    const keyfileBytes = await readKeyfileInput("unlock-keyfile");
    if (!keyfileBytes) throw new VaultError("KEYFILE_MISSING", "Choose the .key file for this vault.");
    let prfOutput = null;
    if (state.record.webauthn) {
      setMsg("unlock-msg", "Touch your security key…");
      prfOutput = await readSecurityKey(state.record.webauthn);
    }
    const { key, masterKeyBytes, payload } = await unlockVault({
      passphrase: pass,
      keyfileBytes,
      prfOutput,
      record: state.record,
    });
    state.fails = 0;
    state.lockUntil = 0;
    try {
      await DB.putMeta("backoff", { fails: 0, until: 0, updatedAt: Date.now() });
    } catch {
      /* counter is best effort */
    }
    state.key = key;
    state.masterKeyBytes = masterKeyBytes;
    state.keyfileBytes = keyfileBytes.slice();
    state.payload = normalizePayload(payload);
    $("unlock-pass").value = "";
    $("unlock-keyfile").value = "";
    setMsg("unlock-msg", "");
    await commit("VAULT UNLOCKED");
    enterVault();
    toast("Vault unlocked.");
    beep("ok");
  } catch (err) {
    if (err instanceof VaultError && err.code === "KEYFILE_MISSING") {
      setMsg("unlock-msg", err.message);
    } else if (err instanceof VaultError && err.code === "NEED_SECURITY_KEY") {
      setMsg("unlock-msg", err.message);
    } else {
      await registerFailure(err instanceof VaultError && err.code !== "DECRYPT_FAILED" ? err.message : null);
    }
  } finally {
    setBusy(false, "unlock-submit");
    renderLockout();
  }
}

async function registerFailure(customMessage = null) {
  state.fails += 1;
  const seconds = lockoutSeconds(state.fails);
  state.lockUntil = seconds > 0 ? Date.now() + seconds * 1000 : 0;
  try {
    await DB.putMeta("backoff", { fails: state.fails, until: state.lockUntil, updatedAt: Date.now() });
  } catch {
    /* ignore */
  }
  // One message for every wrong factor: no oracle.
  setMsg("unlock-msg", customMessage || "ACCESS DENIED. Wrong passphrase, wrong key file, or damaged vault.");
  updateKpis();
  paintIdleTimer();
  renderLockout();
  beep("bad");
}

function renderLockout() {
  const remaining = activeLockoutUntil();
  const locked = remaining > 0;
  const box = $("lockout-msg");
  box.hidden = !locked;
  if (locked) {
    box.textContent = `LOCKOUT ACTIVE — RETRY IN ${formatDuration((remaining - Date.now()) / 1000)}`;
  }
  $("unlock-submit").disabled = locked || state.busy;
  $("unlock-pass").disabled = locked || state.busy;
}

function activeLockoutUntil() {
  return state.lockUntil > Date.now() ? state.lockUntil : 0;
}

function setBusy(busy, buttonId, busyText) {
  state.busy = busy;
  const btn = $(buttonId);
  if (!btn) return;
  if (busy) {
    btn.dataset.label = btn.textContent;
    if (busyText) btn.textContent = busyText;
    btn.disabled = true;
  } else {
    if (btn.dataset.label) btn.textContent = btn.dataset.label;
    btn.disabled = false;
  }
}

/* ------------------------------------------------------------------ */
/* data render                                                         */
/* ------------------------------------------------------------------ */

function pushAudit(event) {
  if (!state.payload) return;
  state.payload.audit.push({ ts: Date.now(), event });
  if (state.payload.audit.length > 200) {
    state.payload.audit.splice(0, state.payload.audit.length - 200);
  }
}

async function savePayload() {
  if (!state.key || !state.payload) return;
  state.payload.updatedAt = Date.now();
  try {
    const sealed = await sealWithKey(state.key, state.payload, state.record.vaultId);
    state.record = { ...state.record, data: sealed };
    await DB.putVaultRecord(state.record);
    updateKpis();
    renderStored();
  } catch (err) {
    await state.sentinel?.report("STORAGE_FAILURE", err.message);
    toast(`Save failed: ${err.message}`, true);
  }
}

async function commit(event) {
  if (!state.payload) return;
  if (event) pushAudit(event);
  await savePayload();
  renderSecrets();
  renderFiles();
  renderAudit();
}

function updateKpis() {
  const p = state.payload;
  $("kpi-secrets").textContent = String(p ? p.secrets.length : 0).padStart(2, "0");
  $("kpi-events").textContent = String(p ? p.audit.length : 0).padStart(2, "0");
  $("kpi-fails").textContent = String(state.fails).padStart(2, "0");
  $("kpi-saved").textContent = p
    ? new Date(p.updatedAt).toLocaleTimeString([], { hour12: false })
    : "--:--";
  $("kpi-files").textContent = String(p ? p.files.length : 0).padStart(2, "0");
}

function renderSecrets() {
  const list = $("secret-list");
  list.replaceChildren();
  const secrets = state.payload ? state.payload.secrets : [];
  $("secret-count").textContent = `${secrets.length} ITEM${secrets.length === 1 ? "" : "S"}`;
  $("empty-secrets").hidden = secrets.length > 0;

  for (const item of secrets) {
    const li = document.createElement("li");
    li.className = "secret";

    const meta = document.createElement("div");
    meta.className = "secret-meta";
    const label = document.createElement("b");
    label.textContent = item.label;
    const value = document.createElement("code");
    value.className = "secret-value";
    value.dataset.revealed = "0";
    value.textContent = "••••••••••••";
    meta.append(label, value);

    const actions = document.createElement("div");
    actions.className = "secret-actions";

    const showBtn = makeButton("SHOW", "", () => {
      const shown = value.dataset.revealed === "1";
      if (!shown && state.payload.settings.shield) {
        const ok = window.confirm(`SHIELD is ON. Show the value of "${item.label}" on screen?`);
        if (!ok) return;
      }
      value.dataset.revealed = shown ? "0" : "1";
      value.textContent = shown ? "••••••••••••" : item.secret;
      showBtn.textContent = shown ? "SHOW" : "HIDE";
    });

    actions.append(
      showBtn,
      makeButton("COPY", "", () => {
        if (state.payload.settings.shield) {
          const ok = window.confirm(`SHIELD is ON. Copy "${item.label}" to the clipboard?`);
          if (!ok) return;
        }
        copyText(item.secret, `Copied "${item.label}"`);
      }),
      makeButton("DEL", "danger", () => deleteSecret(item)),
    );

    li.append(meta, actions);
    list.append(li);
  }
}

function renderFiles() {
  const list = $("file-list");
  if (!list) return;
  list.replaceChildren();
  const files = state.payload ? state.payload.files : [];
  $("file-count").textContent = `${files.length} FILE${files.length === 1 ? "" : "S"}`;
  $("empty-files").hidden = files.length > 0;
  for (const file of files) {
    const li = document.createElement("li");
    li.className = "file-row";
    const meta = document.createElement("div");
    meta.className = "file-meta";
    const name = document.createElement("b");
    name.textContent = file.name;
    const info = document.createElement("code");
    info.className = "mono-dim small";
    info.textContent = `${formatBytes(file.size)} · ${file.type}`;
    meta.append(name, info);
    const actions = document.createElement("div");
    actions.className = "secret-actions";
    actions.append(
      makeButton("VIEW", "", () => openViewer(file)),
      makeButton("DEL", "danger", () => deleteFile(file)),
    );
    li.append(meta, actions);
    list.append(li);
  }
}

async function deleteSecret(item) {
  if (!state.payload) return;
  if (!window.confirm(`Delete "${item.label}"? This cannot be undone.`)) return;
  state.payload.secrets = state.payload.secrets.filter((s) => s.id !== item.id);
  await commit(`SECRET DELETED · ${item.label}`);
  toast("Secret deleted.");
}

async function deleteFile(file) {
  if (!state.payload) return;
  if (!window.confirm(`Delete "${file.name}" from the vault?`)) return;
  state.payload.files = state.payload.files.filter((f) => f.id !== file.id);
  await commit(`FILE DELETED · ${file.name}`);
  toast("File deleted from the vault.");
}

function renderAudit() {
  const list = $("audit-list");
  list.replaceChildren();
  if (!state.payload) return;
  const entries = state.payload.audit.slice(-60).reverse();
  for (const entry of entries) {
    const li = document.createElement("li");
    const time = document.createElement("time");
    time.textContent = new Date(entry.ts).toLocaleTimeString([], { hour12: false });
    const text = document.createElement("span");
    text.textContent = entry.event;
    li.append(time, text);
    list.append(li);
  }
}

function renderStored() {
  const dl = $("stored-fields");
  dl.replaceChildren();
  const record = state.record;
  if (!record) return;
  const rows = [
    ["version", String(record.version)],
    ["vault id", record.vaultId],
    ["kdf", `Argon2id · m=${record.kdf.memoryKiB} KiB · t=${record.kdf.iterations} · p=${record.kdf.parallelism}`],
    ["salt · base64", record.salt],
    ["key file digest", `${record.keyfile.digest.slice(0, 22)}…`],
    ["security key", record.webauthn ? `enrolled · ${credentialIdBase64(record.webauthn).slice(0, 12)}…` : "none"],
    ["key shares", record.shares ? `${record.shares.required}-of-${record.shares.total}` : "none"],
    ["wrapped key · iv", record.envelope.iv],
    ["data · iv", record.data.iv],
    ["ciphertext", formatBytes(base64ToBytes(record.data.ciphertext).length)],
  ];
  for (const [key, value] of rows) {
    const dt = document.createElement("dt");
    dt.textContent = key;
    const dd = document.createElement("dd");
    dd.textContent = value;
    dl.append(dt, dd);
  }
}

function renderShield() {
  const on = Boolean(state.payload && state.payload.settings.shield);
  $("shield-state").textContent = on ? "ON" : "OFF";
  $("shield-state").classList.toggle("danger", on);
  $("btn-shield").textContent = on ? "DISABLE SHIELD" : "ENABLE SHIELD";
  $("btn-shield").setAttribute("aria-pressed", String(on));
}

/* ------------------------------------------------------------------ */
/* in-memory viewer                                                    */
/* ------------------------------------------------------------------ */

function openViewer(file) {
  if (!guard()) return;
  closeViewer();
  let bytes;
  try {
    bytes = base64ToBytes(file.data);
  } catch {
    toast("That file cannot be read.", true);
    return;
  }
  const blob = new Blob([bytes], { type: file.type || "application/octet-stream" });
  const url = URL.createObjectURL(blob);
  state.viewerUrls.push(url);

  $("viewer-title").textContent = file.name;
  $("viewer-note").textContent =
    "Decrypted in RAM only. Nothing is written to disk. Close the viewer to drop it.";
  const body = $("viewer-body");
  body.replaceChildren();

  if (file.type.startsWith("image/")) {
    const img = document.createElement("img");
    img.className = "viewer-image";
    img.src = url;
    img.alt = file.name;
    body.append(img);
  } else if (file.type === "application/pdf") {
    const frame = document.createElement("iframe");
    frame.className = "viewer-frame";
    frame.src = url;
    frame.title = file.name;
    body.append(frame);
  } else if (
    file.type.startsWith("text/") ||
    file.type === "application/json" ||
    /\.(txt|md|csv|json|log|xml|ya?ml)$/i.test(file.name)
  ) {
    const limited = bytes.subarray(0, 256 * 1024);
    const pre = document.createElement("pre");
    pre.className = "viewer-text";
    pre.textContent = new TextDecoder().decode(limited);
    body.append(pre);
    if (bytes.length > limited.length) {
      const note = document.createElement("p");
      note.className = "hint";
      note.textContent = "Showing the first 256 KB.";
      body.append(note);
    }
  } else {
    const note = document.createElement("p");
    note.className = "hint";
    note.textContent =
      "No in-memory preview for this type. The bytes are decrypted here but this page will not write them to disk.";
    body.append(note);
  }
  zeroize(bytes);
  openModal("viewer-modal");
}

function closeViewer() {
  for (const url of state.viewerUrls) URL.revokeObjectURL(url);
  state.viewerUrls = [];
  const body = $("viewer-body");
  if (body) body.replaceChildren();
  if ($("viewer-modal")) $("viewer-modal").hidden = true;
}

/* ------------------------------------------------------------------ */
/* vault actions                                                       */
/* ------------------------------------------------------------------ */

async function onAdd(event) {
  event.preventDefault();
  if (!state.payload || !guard()) return;
  const label = $("add-label").value.trim();
  const secret = $("add-secret").value;
  if (!label) {
    setMsg("add-msg", "Give the secret a label.");
    $("add-label").focus();
    return;
  }
  if (!secret) {
    setMsg("add-msg", "The secret value is empty.");
    $("add-secret").focus();
    return;
  }
  state.payload.secrets.push({ id: uid(), label, secret, createdAt: Date.now() });
  await commit(`SECRET ADDED · ${label}`);
  $("add-label").value = "";
  $("add-secret").value = "";
  setMsg("add-msg", "Encrypted and saved with a new IV.", true);
  toast("Secret encrypted and stored.");
  beep("ok");
}

async function onAddFiles() {
  if (!state.payload || !guard()) return;
  const input = $("file-input");
  const picked = Array.from(input.files || []);
  if (picked.length === 0) {
    setMsg("file-msg", "Choose one or more files.");
    return;
  }
  let total = state.payload.files.reduce((sum, f) => sum + f.size, 0);
  let added = 0;
  for (const file of picked) {
    if (state.payload.files.length >= MAX_FILES) {
      setMsg("file-msg", `The vault holds at most ${MAX_FILES} files.`);
      break;
    }
    if (file.size > MAX_FILE_BYTES) {
      setMsg("file-msg", `"${file.name}" is larger than ${formatBytes(MAX_FILE_BYTES)}.`);
      continue;
    }
    if (total + file.size > MAX_TOTAL_FILE_BYTES) {
      setMsg("file-msg", `The vault holds at most ${formatBytes(MAX_TOTAL_FILE_BYTES)} of files.`);
      break;
    }
    const bytes = new Uint8Array(await file.arrayBuffer());
    state.payload.files.push({
      id: uid(),
      name: file.name.slice(0, 120),
      type: (file.type || "application/octet-stream").slice(0, 120),
      size: bytes.length,
      createdAt: Date.now(),
      data: bytesToBase64Sync(bytes),
    });
    zeroize(bytes);
    total += file.size;
    added += 1;
  }
  input.value = "";
  if (added === 0) return;
  await commit(`FILE${added === 1 ? "" : "S"} ADDED · ${added}`);
  renderFiles();
  setMsg("file-msg", `${added} file${added === 1 ? "" : "s"} encrypted into the vault.`, true);
  toast(`${added} file${added === 1 ? "" : "s"} encrypted.`);
  beep("ok");
}

async function onShield() {
  if (!state.payload) return;
  state.payload.settings.shield = !state.payload.settings.shield;
  await commit(null);
  renderShield();
  renderSecrets();
  toast(state.payload.settings.shield ? "Shield on: values stay masked." : "Shield off.");
}

async function exportBackup(ext = "crackit") {
  if (!state.record || !state.payload || !guard()) return;
  const suffix = ext === "ckt" ? "ckt" : "crackit";
  try {
    const bytes = await packVaultFile({ record: state.record, signing: state.payload.signing });
    downloadBytes(bytes, `crack-it-vault-${dateStamp()}.${suffix}`, "application/octet-stream");
    await commit("BACKUP EXPORTED · SIGNED");
    toast("Signed encrypted backup downloaded.");
    beep("ok");
  } catch (err) {
    toast(`Export failed: ${err.message}`, true);
  }
}

function openModal(id) {
  $(id).hidden = false;
  const focusable = $(id).querySelector("input, button");
  if (focusable && window.matchMedia("(pointer: fine)").matches) {
    setTimeout(() => focusable.focus(), 30);
  }
}

function closeModal(id) {
  $(id).hidden = true;
}

function openImport() {
  if (!guard()) return;
  state.pendingImport = null;
  state.pendingImportLegacy = null;
  $("import-file").value = "";
  $("import-pass").value = "";
  $("import-keyfile").value = "";
  $("import-preview").textContent = "No file selected.";
  $("import-submit").disabled = true;
  setMsg("import-msg", "");
  openModal("import-modal");
}

async function onImportFile() {
  const file = $("import-file").files && $("import-file").files[0];
  state.pendingImport = null;
  state.pendingImportLegacy = null;
  $("import-submit").disabled = true;
  setMsg("import-msg", "");
  if (!file) {
    $("import-preview").textContent = "No file selected.";
    return;
  }
  if (file.size > 64 * 1024 * 1024) {
    setMsg("import-msg", "That file is too large for this vault.");
    return;
  }
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (looksLikeCrackit(bytes)) {
      const { meta, record, signature } = await unpackVaultFile(bytes);
      validateRecord(record);
      state.pendingImport = record;
      const signText =
        signature === "valid"
          ? `SIGNATURE VALID · ${meta.signature.alg}`
          : signature === "invalid"
            ? "SIGNATURE INVALID"
            : "NOT SIGNED";
      $("import-preview").textContent =
        `CRACKIT v${meta.format} · ${meta.exportedAt.slice(0, 19)} · ` +
        `${formatBytes(meta.ciphertextLength)} · ${signText}`;
      if (signature === "invalid") {
        setMsg("import-msg", "Warning: the signature does not match. Do not trust this file.", true);
      }
      $("import-submit").disabled = false;
      return;
    }

    const text = new TextDecoder().decode(bytes);
    const parsed = JSON.parse(text);
    const record = parsed && parsed.vault ? parsed.vault : parsed;
    validateRecord(record);
    if (record.version === 1) {
      state.pendingImportLegacy = record;
      $("import-preview").textContent =
        `LEGACY v1 BACKUP · ${record.kdf.iterations.toLocaleString()} PBKDF2 rounds. ` +
        "It will be re-sealed as v2 with a new .key file.";
      $("import-submit").disabled = false;
      return;
    }
    state.pendingImport = record;
    $("import-preview").textContent = `CRACKIT v${record.version} · ${formatBytes(base64ToBytes(record.data.ciphertext).length)}`;
    $("import-submit").disabled = false;
  } catch (err) {
    $("import-preview").textContent = "INVALID FILE";
    setMsg("import-msg", err instanceof VaultError ? err.message : "This is not a CRACK IT file.");
  }
}

async function onImport(event) {
  event.preventDefault();
  if (state.busy || !guard()) return;
  if (!state.pendingImport && !state.pendingImportLegacy) {
    setMsg("import-msg", "Choose a .crackit or .ckt file first.");
    return;
  }
  const pass = $("import-pass").value;
  if (!pass) {
    setMsg("import-msg", "Enter the passphrase for this file.");
    return;
  }
  setBusy(true, "import-submit", "VERIFYING…");
  try {
    if (state.pendingImportLegacy) {
      const payload = normalizePayload(await unlockLegacyV1(pass, state.pendingImportLegacy));
      const keyfileBytes = randomBytes(KEYFILE_BYTES);
      const result = await createVault({ passphrase: pass, keyfileBytes, payload });
      await DB.putVaultRecord(result.record);
      state.record = result.record;
      state.key = result.key;
      state.masterKeyBytes = result.masterKeyBytes;
      state.keyfileBytes = keyfileBytes.slice();
      state.payload = payload;
      state.pendingImportLegacy = null;
      closeModal("import-modal");
      downloadBytes(keyfileBytes.slice(), `crack-it-${dateStamp()}.key`);
      await commit("LEGACY BACKUP IMPORTED · RE-KEYED TO v2");
      enterVault();
      toast("Legacy backup upgraded. Keep the new .key file!");
      beep("ok");
      return;
    }

    const keyfileBytes = await readKeyfileInput("import-keyfile");
    if (!keyfileBytes) throw new VaultError("KEYFILE_MISSING", "This file needs its .key file.");
    let prfOutput = null;
    if (state.pendingImport.webauthn) {
      setMsg("import-msg", "Touch the enrolled security key…");
      prfOutput = await readSecurityKey(state.pendingImport.webauthn);
    }
    const { key, masterKeyBytes, payload } = await unlockVault({
      passphrase: pass,
      keyfileBytes,
      prfOutput,
      record: state.pendingImport,
    });
    await DB.putVaultRecord(state.pendingImport);
    state.record = state.pendingImport;
    state.key = key;
    state.masterKeyBytes = masterKeyBytes;
    state.keyfileBytes = keyfileBytes.slice();
    state.payload = normalizePayload(payload);
    state.pendingImport = null;
    closeModal("import-modal");
    await commit("BACKUP IMPORTED");
    enterVault();
    toast("Backup imported and unlocked.");
    beep("ok");
  } catch (err) {
    if (err instanceof VaultError && err.code === "KEYFILE_MISSING") {
      setMsg("import-msg", err.message);
    } else {
      setMsg("import-msg", "ACCESS DENIED. Wrong passphrase, wrong key file, or damaged vault.");
    }
    beep("bad");
  } finally {
    setBusy(false, "import-submit");
  }
}

function openForge() {
  if (!state.payload || !guard()) return;
  $("forge-pass").value = "";
  $("forge-confirm").value = "";
  $("forge-generated").hidden = true;
  $("forge-copy-gen").hidden = true;
  $("forge-generate").textContent = "GENERATE RANDOM";
  paintStrength("", "forge");
  setMsg("forge-msg", "");
  openModal("forge-modal");
}

async function onForge(event) {
  event.preventDefault();
  if (state.busy || !state.payload || !state.masterKeyBytes || !guard()) return;
  const pass = $("forge-pass").value;
  const confirm = $("forge-confirm").value;
  const report = paintStrength(pass, "forge");
  if (!report.ok) {
    setMsg("forge-msg", report.problems[0] || "Passphrase is too weak.");
    return;
  }
  if (pass !== confirm) {
    setMsg("forge-msg", "Passphrases do not match.");
    return;
  }
  setBusy(true, "forge-submit", "RE-KEYING…");
  setMsg("forge-msg", "New salt, new wrapped key. Re-wrapping the same data key.");
  try {
    const result = await rewrapVault({
      record: state.record,
      masterKeyBytes: state.masterKeyBytes,
      passphrase: pass,
      keyfileBytes: state.keyfileBytes,
      shares: null,
    });
    await DB.putVaultRecord(result.record);
    state.record = result.record;
    state.shareList = null;
    $("forge-pass").value = "";
    $("forge-confirm").value = "";
    await commit("VAULT RE-KEYED · NEW SALT · SHARES CLEARED");
    closeModal("forge-modal");
    toast("Vault re-keyed. Old passphrase and old shares no longer work.");
    beep("ok");
  } catch (err) {
    setMsg("forge-msg", err instanceof VaultError ? err.message : "Re-key failed.");
  } finally {
    setBusy(false, "forge-submit");
  }
}

/* ------------------------------------------------------------------ */
/* key shares                                                          */
/* ------------------------------------------------------------------ */

function openShareManage() {
  if (!state.payload || !guard()) return;
  $("share-manage-msg").textContent = "";
  $("share-m").value = state.record.shares ? state.record.shares.required : 3;
  $("share-n").value = state.record.shares ? state.record.shares.total : 5;
  renderShareList();
  openModal("share-manage-modal");
}

function renderShareList() {
  const list = $("share-download-list");
  list.replaceChildren();
  if (!state.shareList) {
    const p = document.createElement("p");
    p.className = "hint";
    p.textContent = state.record && state.record.shares
      ? "This vault has a share plan. Make the share files with the button above."
      : "This vault has no key shares yet.";
    list.append(p);
    return;
  }
  state.shareList.forEach((share, i) => {
    const row = document.createElement("div");
    row.className = "share-row";
    const label = document.createElement("span");
    label.textContent = `SHARE ${i + 1} OF ${state.shareList.length}`;
    const btn = makeButton("DOWNLOAD", "", async () => {
      const text = await formatShareFile({
        record: state.record,
        share: share.data,
        index: share.index,
        total: state.shareList.length,
        threshold: state.record.shares.required,
      });
      downloadBytes(new TextEncoder().encode(text), `crack-it-share-${share.index}-of-${state.shareList.length}.share`, "text/plain");
      toast(`Share ${share.index} downloaded. Give it to one person only.`);
    });
    row.append(label, btn);
    list.append(row);
  });
}

async function makeShareSet() {
  if (!state.payload || !state.masterKeyBytes || !guard()) return;
  const threshold = Number($("share-m").value);
  const total = Number($("share-n").value);
  try {
    const result = await rewrapVault({
      record: state.record,
      masterKeyBytes: state.masterKeyBytes,
      passphrase: null,
      keyfileBytes: state.keyfileBytes,
      shares: { threshold, total },
    });
    await DB.putVaultRecord(result.record);
    state.record = result.record;
    state.shareList = result.shareList;
    await commit(`KEY SHARES CREATED · ${threshold}-OF-${total}`);
    renderStored();
    renderShareList();
    $("share-manage-msg").textContent =
      "New share set made. Any earlier share files no longer work. Download these now.";
    toast("New key shares are ready to download.");
    beep("ok");
  } catch (err) {
    $("share-manage-msg").textContent = err.message;
  }
}

function openShareUnlock() {
  if (!state.record || !state.record.shares || !guard()) return;
  state.shareUnlock = [];
  $("share-unlock-files").value = "";
  $("share-unlock-list").replaceChildren();
  setMsg("share-unlock-msg", "");
  $("share-unlock-submit").disabled = true;
  $("share-unlock-plan").textContent =
    `THIS VAULT NEEDS ${state.record.shares.required} OF ${state.record.shares.total} SHARES.`;
  openModal("share-unlock-modal");
}

async function onShareFiles() {
  const files = Array.from($("share-unlock-files").files || []);
  setMsg("share-unlock-msg", "");
  for (const file of files) {
    if (file.size > 16 * 1024) continue;
    try {
      const text = await file.text();
      const parsed = await parseShareFile(text, state.record.vaultId);
      if (state.shareUnlock.some((s) => s.index === parsed.index)) continue;
      state.shareUnlock.push(parsed);
    } catch (err) {
      await state.sentinel?.report("SHARE_TAMPER", `${file.name}: ${err.message}`);
      setMsg("share-unlock-msg", `${file.name}: ${err.message}`, true);
    }
  }
  const list = $("share-unlock-list");
  list.replaceChildren();
  for (const share of state.shareUnlock) {
    const li = document.createElement("li");
    li.textContent = `SHARE ${share.index} · ${share.label} · CHECKSUM OK`;
    list.append(li);
  }
  $("share-unlock-submit").disabled = state.shareUnlock.length < state.record.shares.required;
}

async function onShareUnlock() {
  if (state.busy || !guard()) return;
  setBusy(true, "share-unlock-submit", "COMBINING…");
  try {
    const { key, masterKeyBytes, payload } = await unlockWithShares(state.record, state.shareUnlock);
    state.key = key;
    state.masterKeyBytes = masterKeyBytes;
    state.payload = normalizePayload(payload);
    state.fails = 0;
    state.lockUntil = 0;
    state.shareUnlock = [];
    closeModal("share-unlock-modal");
    await commit("VAULT UNLOCKED WITH SHARES");
    enterVault();
    toast("Vault unlocked with key shares.");
    beep("ok");
  } catch (err) {
    setMsg("share-unlock-msg", err.message);
    await state.sentinel?.report("SHARE_TAMPER", err.message);
    beep("bad");
  } finally {
    setBusy(false, "share-unlock-submit");
  }
}

/* ------------------------------------------------------------------ */
/* security key (enrol while unlocked)                                 */
/* ------------------------------------------------------------------ */

async function enrollFromVault() {
  if (!state.payload || !state.masterKeyBytes || !guard()) return;
  const pass = window.prompt(
    "Type your passphrase to re-wrap the vault key with the security key.\nThe passphrase is used once and not stored.",
  );
  if (!pass) return;
  $("btn-hw-enroll").disabled = true;
  try {
    const enrolled = await enrollSecurityKey({ label: "crack-it vault" });
    const result = await rewrapVault({
      record: state.record,
      masterKeyBytes: state.masterKeyBytes,
      passphrase: pass,
      keyfileBytes: state.keyfileBytes,
      prfOutput: enrolled.prfOutput,
      webauthnBlock: enrolled.block,
      shares: state.record.shares
        ? { threshold: state.record.shares.required, total: state.record.shares.total }
        : null,
    });
    await DB.putVaultRecord(result.record);
    state.record = result.record;
    if (result.shareList) state.shareList = result.shareList;
    await commit("SECURITY KEY ENROLLED");
    renderStored();
    toast("Security key enrolled. Every unlock now needs it.");
    beep("ok");
  } catch (err) {
    toast(`Security key enrolment failed: ${err.message}`, true);
    beep("bad");
  } finally {
    $("btn-hw-enroll").disabled = false;
  }
}

/* ------------------------------------------------------------------ */
/* wipe                                                                */
/* ------------------------------------------------------------------ */

function openWipe() {
  if (!guard()) return;
  $("wipe-input").value = "";
  $("wipe-confirm").disabled = true;
  setMsg("wipe-msg", "");
  openModal("wipe-modal");
}

function onWipeInput() {
  $("wipe-confirm").disabled = $("wipe-input").value.trim() !== WIPE_PHRASE;
}

async function onWipe() {
  if ($("wipe-input").value.trim() !== WIPE_PHRASE) return;
  $("wipe-confirm").disabled = true;
  try {
    await DB.deleteAll();
  } catch (err) {
    setMsg("wipe-msg", `Wipe failed: ${err.message}`);
    return;
  }
  state.record = null;
  state.key = null;
  state.payload = null;
  state.fails = 0;
  state.lockUntil = 0;
  state.shareList = null;
  state.shareUnlock = [];
  state.pendingImport = null;
  state.pendingImportLegacy = null;
  zeroize(state.masterKeyBytes);
  state.masterKeyBytes = null;
  zeroize(state.keyfileBytes);
  state.keyfileBytes = null;
  state.sentinel = null;
  closeViewer();
  $("secret-list").replaceChildren();
  $("file-list").replaceChildren();
  $("audit-list").replaceChildren();
  $("stored-fields").replaceChildren();
  closeModal("wipe-modal");
  showSetupScreen();
  updateKpis();
  toast("Vault deleted from this browser.");
}

/* ------------------------------------------------------------------ */
/* idle + timers                                                       */
/* ------------------------------------------------------------------ */

function paintIdleTimer() {
  if (!state.key) {
    $("idle-timer").textContent = "AUTO-LOCK --:--";
    return;
  }
  const left = Math.max(0, IDLE_MS - (Date.now() - state.lastActivity));
  const total = Math.ceil(left / 1000);
  const m = String(Math.floor(total / 60)).padStart(2, "0");
  const s = String(total % 60).padStart(2, "0");
  $("idle-timer").textContent = `AUTO-LOCK ${m}:${s}`;
}

function noteActivity() {
  if (!state.key) return;
  state.lastActivity = Date.now();
}

/* ------------------------------------------------------------------ */
/* radar (decorative)                                                  */
/* ------------------------------------------------------------------ */

function startRadar(canvasId) {
  const canvas = $(canvasId);
  if (!canvas) return;
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  let angle = Math.PI * 0.4;
  const blips = [
    { a: 0.7, r: 0.55 },
    { a: 2.2, r: 0.78 },
    { a: 3.9, r: 0.42 },
    { a: 5.1, r: 0.86 },
    { a: 4.5, r: 0.62 },
  ];

  function draw() {
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(1, rect.width || 200);
    const h = Math.max(1, rect.height || 200);
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
    }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const R = Math.min(w, h) * 0.42;
    const cx = w / 2;
    const cy = h / 2;

    ctx.strokeStyle = "rgba(0,255,102,0.18)";
    ctx.lineWidth = 1;
    for (let i = 1; i <= 4; i += 1) {
      ctx.beginPath();
      ctx.arc(cx, cy, (R * i) / 4, 0, Math.PI * 2);
      ctx.stroke();
    }
    ctx.beginPath();
    ctx.moveTo(cx - R, cy);
    ctx.lineTo(cx + R, cy);
    ctx.moveTo(cx, cy - R);
    ctx.lineTo(cx, cy + R);
    ctx.stroke();

    for (let i = 0; i < 22; i += 1) {
      ctx.fillStyle = `rgba(0,255,102,${(1 - i / 22) * 0.2})`;
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.arc(cx, cy, R, angle - (i + 1) * 0.035, angle - i * 0.035);
      ctx.closePath();
      ctx.fill();
    }
    ctx.strokeStyle = "rgba(0,255,102,0.85)";
    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.lineTo(cx + Math.cos(angle) * R, cy + Math.sin(angle) * R);
    ctx.stroke();

    for (const blip of blips) {
      const x = cx + Math.cos(blip.a) * R * blip.r;
      const y = cy + Math.sin(blip.a) * R * blip.r;
      const raw = Math.abs(angle - blip.a) % (Math.PI * 2);
      const near = Math.min(raw, Math.PI * 2 - raw);
      const alpha = Math.max(0.16, 1 - near / 1.4);
      ctx.fillStyle = `rgba(0,255,102,${alpha})`;
      ctx.fillRect(x - 2, y - 2, 4, 4);
    }
  }

  function frame() {
    draw();
    angle = (angle + 0.014) % (Math.PI * 2);
    if (!reduced) requestAnimationFrame(frame);
  }
  frame();
}

/* ------------------------------------------------------------------ */
/* wiring                                                              */
/* ------------------------------------------------------------------ */

function bindEvents() {
  $("setup-form").addEventListener("submit", onSetup);
  $("unlock-form").addEventListener("submit", onUnlock);
  $("add-form").addEventListener("submit", onAdd);

  $("setup-pass").addEventListener("input", (e) => paintStrength(e.target.value, "setup"));
  $("forge-pass").addEventListener("input", (e) => paintStrength(e.target.value, "forge"));
  $("setup-generate").addEventListener("click", () => handleGenerate("setup"));
  $("forge-generate").addEventListener("click", () => handleGenerate("forge"));
  $("setup-copy-gen").addEventListener("click", () => copyText($("setup-pass").value, "Passphrase copied"));
  $("forge-copy-gen").addEventListener("click", () => copyText($("forge-pass").value, "Passphrase copied"));

  $("setup-keyfile-make").addEventListener("click", makeSetupKeyfile);
  $("setup-keyfile-download").addEventListener("click", downloadSetupKeyfile);
  $("setup-shares-on").addEventListener("change", (e) => {
    $("setup-share-options").hidden = !e.target.checked;
  });
  $("setup-hw-enroll").addEventListener("click", enrollSetupSecurityKey);

  $("btn-lock").addEventListener("click", () => lock("manual lock"));
  $("btn-shield").addEventListener("click", onShield);
  $("btn-export").addEventListener("click", () => exportBackup("crackit"));
  $("btn-export-ckt").addEventListener("click", () => exportBackup("ckt"));
  $("btn-import").addEventListener("click", openImport);
  $("gate-import").addEventListener("click", openImport);
  $("setup-import").addEventListener("click", openImport);
  $("btn-forge").addEventListener("click", openForge);
  $("btn-wipe").addEventListener("click", openWipe);
  $("btn-share-manage").addEventListener("click", openShareManage);
  $("btn-hw-enroll").addEventListener("click", enrollFromVault);
  $("gate-shares").addEventListener("click", openShareUnlock);
  $("btn-run-tests").addEventListener("click", () => runDiagnostics({ manual: true }));
  $("btn-diagnostics").addEventListener("click", () => runDiagnostics({ manual: true }));

  $("btn-add-files").addEventListener("click", onAddFiles);
  $("file-input").addEventListener("change", () => setMsg("file-msg", ""));

  for (const btn of document.querySelectorAll("[data-close]")) {
    btn.addEventListener("click", () => closeModal(btn.dataset.close));
  }

  $("share-make").addEventListener("click", makeShareSet);
  $("share-unlock-files").addEventListener("change", onShareFiles);
  $("share-unlock-submit").addEventListener("click", onShareUnlock);
  $("viewer-close").addEventListener("click", closeViewer);

  $("btn-crt").addEventListener("click", () => {
    state.ui.crt = !state.ui.crt;
    saveUiPrefs();
    applyUiPrefs();
    beep("copy");
  });
  $("btn-sound").addEventListener("click", () => {
    state.ui.sfx = !state.ui.sfx;
    saveUiPrefs();
    applyUiPrefs();
    if (state.ui.sfx) beep("copy");
  });

  const openSecurity = () => openModal("security-modal");
  $("btn-security").addEventListener("click", openSecurity);
  $("gate-security").addEventListener("click", openSecurity);
  $("foot-security").addEventListener("click", openSecurity);
  $("security-close").addEventListener("click", () => closeModal("security-modal"));

  $("forge-form").addEventListener("submit", onForge);
  $("forge-close").addEventListener("click", () => closeModal("forge-modal"));
  $("import-form").addEventListener("submit", onImport);
  $("import-close").addEventListener("click", () => closeModal("import-modal"));
  $("import-file").addEventListener("change", onImportFile);
  $("wipe-cancel").addEventListener("click", () => closeModal("wipe-modal"));
  $("wipe-confirm").addEventListener("click", onWipe);
  $("wipe-input").addEventListener("input", onWipeInput);

  for (const modal of document.querySelectorAll(".modal")) {
    modal.addEventListener("click", (event) => {
      if (event.target === modal) modal.hidden = true;
    });
  }
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      for (const modal of document.querySelectorAll(".modal")) {
        if (!modal.hidden) modal.hidden = true;
      }
      closeViewer();
    }
  });

  for (const type of ["pointerdown", "keydown", "focusin"]) {
    document.addEventListener(type, noteActivity, { passive: true });
  }
  document.addEventListener("visibilitychange", () => {
    if (document.hidden && state.key) lock("tab hidden");
  });
  window.addEventListener("beforeunload", () => {
    zeroize(state.masterKeyBytes);
    zeroize(state.keyfileBytes);
    clearClipboard();
  });
}

/* ------------------------------------------------------------------ */
/* boot                                                                */
/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/* install + offline shell                                             */
/* ------------------------------------------------------------------ */

let installPrompt = null;

/* A desktop or Android shell ships its own files: no install prompt, no service worker. */
const isAppShell =
  Boolean(window.crackitDesktop) || navigator.userAgent.includes("; wv)");

function registerAppShell() {
  if (isAppShell) return;
  if (!("serviceWorker" in navigator)) return;
  navigator.serviceWorker
    .register("sw.js", { scope: "./" })
    .catch(() => {
      /* the app still works without the offline copy */
    });
}

function setupInstall() {
  const btn = $("btn-install");
  if (!btn) return;
  if (isAppShell) {
    btn.hidden = true;
    return;
  }
  const standalone =
    window.matchMedia("(display-mode: standalone)").matches || window.navigator.standalone === true;
  const isIos = /iphone|ipad|ipod/i.test(navigator.userAgent);

  const showButton = () => {
    btn.hidden = standalone;
  };
  showButton();
  const hint = $("install-ios-hint");
  if (hint) hint.hidden = !isIos;

  btn.addEventListener("click", async () => {
    if (!installPrompt) {
      openModal("install-modal");
      return;
    }
    installPrompt.prompt();
    try {
      await installPrompt.userChoice;
    } catch {
      /* the user closed the prompt */
    }
    installPrompt = null;
    btn.hidden = true;
  });

  window.addEventListener("beforeinstallprompt", (event) => {
    event.preventDefault();
    installPrompt = event;
    btn.hidden = false;
  });
  window.addEventListener("appinstalled", () => {
    installPrompt = null;
    btn.hidden = true;
    toast("App installed. It runs offline from now on.");
    beep("ok");
  });
}

async function boot() {
  loadUiPrefs();
  applyUiPrefs();
  registerAppShell();
  setupInstall();
  startRadar("radar");
  startRadar("radar-mini");
  bindEvents();
  renderFiles();
  await startSentinel();
  setInterval(sentinelTick, 1000);

  try {
    const record = await DB.getVaultRecord();
    state.record = record || null;
    const backoff = await DB.getMeta("backoff");
    if (backoff) {
      state.fails = Number(backoff.fails) || 0;
      state.lockUntil = Number(backoff.until) || 0;
    }
  } catch (err) {
    await state.sentinel?.report("STORAGE_FAILURE", err.message);
  }

  if (state.record) {
    try {
      validateRecord(state.record);
    } catch (err) {
      state.record = null;
      await state.sentinel?.report("STORAGE_TAMPER", err.message);
      toast("The stored vault record failed its checks. Sentinel quarantined the app.", true);
    }
  }

  if (state.record) {
    showGate("unlock");
  } else {
    showSetupScreen();
  }
  updateKpis();
  if (!webauthnSupported()) $("btn-hw-enroll").disabled = true;
}

boot().catch(async (err) => {
  console.error("CRACKIT_BOOT_FAILED", err);
  try {
    await state.sentinel?.report("STORAGE_FAILURE", err.message);
  } catch {
    /* nothing left to do */
  }
  toast(`Startup failed: ${err.message}`, true);
});

export const __test = { state };
