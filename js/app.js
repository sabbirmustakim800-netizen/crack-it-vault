/*
 * CRACK IT — app logic.
 *
 * Zero-knowledge flow:
 *   setup  -> new random salt -> PBKDF2 key -> encrypt payload -> IndexedDB
 *   unlock -> derive key -> GCM tag check -> decrypt payload
 *   save   -> new random IV -> encrypt whole payload -> IndexedDB
 *   lock   -> drop key and payload from memory, clear the screen
 */

import {
  VAULT_VERSION,
  createVault,
  unlockVault,
  sealWithKey,
  normalizePayload,
  emptyPayload,
  passphraseReport,
  validateRecord,
  bytesToBase64,
  VaultError,
} from "./crypto.js";
import * as DB from "./db.js";
import { lockoutSeconds, formatDuration } from "./backoff.js";
import { generatePassphrase, ENTROPY_BITS } from "./words.js";

const IDLE_MS = 5 * 60 * 1000;
const CLIPBOARD_CLEAR_MS = 30 * 1000;
const WIPE_PHRASE = "DELETE MY VAULT";
const UI_PREFS_KEY = "crackit.ui";

const $ = (id) => document.getElementById(id);

const state = {
  record: null,
  key: null,
  payload: null,
  fails: 0,
  lockUntil: 0,
  lastActivity: Date.now(),
  clipboardTimer: 0,
  busy: false,
  pendingImport: null,
  ui: { crt: true, sfx: true },
  toastTimer: 0,
};

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

function uid() {
  const c = globalThis.crypto;
  if (c && typeof c.randomUUID === "function") return c.randomUUID();
  const bytes = new Uint8Array(16);
  c.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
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
  }, 4200);
}

function makeButton(text, variant, onClick) {
  const b = document.createElement("button");
  b.type = "button";
  b.className = `btn tiny${variant ? ` ${variant}` : ""}`;
  b.textContent = text;
  b.addEventListener("click", onClick);
  return b;
}

function ciphertextBytes(b64) {
  const padding = (b64.match(/=+$/) || [""])[0].length;
  return Math.max(0, Math.floor((b64.length * 3) / 4) - padding);
}

function activeLockoutUntil() {
  return state.lockUntil > Date.now() ? state.lockUntil : 0;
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
    $("unlock-meta").textContent =
      `RECORD v${state.record.version} · ${state.record.kdf.name}-${state.record.kdf.hash} ` +
      `${state.record.kdf.iterations.toLocaleString()} · SALT ${state.record.salt.slice(0, 8)}…`;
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
  renderSecrets();
  renderAudit();
  renderStored();
  renderShield();
  updateKpis();
  paintIdleTimer();
}

function showSetupScreen() {
  showGate("setup");
  $("setup-pass").value = "";
  $("setup-confirm").value = "";
  $("setup-ack").checked = false;
  $("setup-generated").hidden = true;
  $("setup-copy-gen").hidden = true;
  $("setup-generate").textContent = "GENERATE RANDOM";
  paintStrength("", "setup");
}

async function lock(reasonText) {
  if (!state.key) return;
  state.key = null;
  state.payload = null;
  clearClipboard();
  $("secret-list").replaceChildren();
  $("audit-list").replaceChildren();
  $("stored-fields").replaceChildren();
  $("add-label").value = "";
  $("add-secret").value = "";
  $("unlock-pass").value = "";
  setMsg("unlock-msg", "");
  state.lastActivity = Date.now();
  showGate("unlock");
  $("unlock-hint").textContent = reasonText
    ? `Locked: ${reasonText}. Enter your passphrase.`
    : "Enter your passphrase to derive the key.";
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
    setMsg(`${prefix}-msg`, err.message || "Could not generate a passphrase.", false);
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
  const hint = $(`${prefix}-problems`);
  if (hint) hint.textContent = `Write it down now. ~${ENTROPY_BITS} bits from ${pass.split("-").length} random words.`;
}

/* ------------------------------------------------------------------ */
/* setup + unlock                                                      */
/* ------------------------------------------------------------------ */

async function onSetup(event) {
  event.preventDefault();
  if (state.busy) return;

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
  if (!$("setup-ack").checked) {
    setMsg("setup-msg", "Confirm that you understand there is no recovery.");
    return;
  }

  setBusy(true, "setup-submit", "FORGING KEY…");
  setMsg("setup-msg", "New salt. 600,000 rounds. This takes a moment.");
  try {
    const payload = emptyPayload();
    const { record, key } = await createVault(pass, payload);
    await DB.putVaultRecord(record);
    await DB.putMeta("backoff", { fails: 0, until: 0, updatedAt: Date.now() });
    state.record = record;
    state.key = key;
    state.payload = payload;
    state.fails = 0;
    state.lockUntil = 0;
    $("setup-pass").value = "";
    $("setup-confirm").value = "";
    $("setup-ack").checked = false;
    $("setup-generated").hidden = true;
    $("setup-copy-gen").hidden = true;
    $("setup-generate").textContent = "GENERATE RANDOM";
    setMsg("setup-msg", "");
    await commit("VAULT CREATED");
    enterVault();
    toast("Vault created. Export an encrypted backup now.");
    beep("ok");
  } catch (err) {
    setMsg("setup-msg", err instanceof VaultError ? err.message : "Could not create the vault. Is storage enabled?");
  } finally {
    setBusy(false, "setup-submit");
  }
}

async function onUnlock(event) {
  event.preventDefault();
  if (state.busy) return;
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
  setMsg("unlock-msg", "PBKDF2-SHA256 · 600,000 rounds.");
  try {
    const { key, payload } = await unlockVault(pass, state.record);
    state.fails = 0;
    state.lockUntil = 0;
    try {
      await DB.putMeta("backoff", { fails: 0, until: 0, updatedAt: Date.now() });
    } catch {
      /* counter is best effort */
    }
    state.key = key;
    state.payload = normalizePayload(payload);
    $("unlock-pass").value = "";
    setMsg("unlock-msg", "");
    await commit("VAULT UNLOCKED");
    enterVault();
    toast("Vault unlocked.");
    beep("ok");
  } catch (err) {
    await registerFailure();
  } finally {
    setBusy(false, "unlock-submit");
    renderLockout();
  }
}

async function registerFailure() {
  state.fails += 1;
  const seconds = lockoutSeconds(state.fails);
  state.lockUntil = seconds > 0 ? Date.now() + seconds * 1000 : 0;
  try {
    await DB.putMeta("backoff", {
      fails: state.fails,
      until: state.lockUntil,
      updatedAt: Date.now(),
    });
  } catch {
    /* ignore */
  }
  // One message for every failure: no oracle about the passphrase.
  setMsg("unlock-msg", "ACCESS DENIED. Wrong passphrase or damaged vault.");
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
    const sealed = await sealWithKey(
      state.key,
      state.payload,
      state.record.salt,
      state.record.kdf.iterations,
    );
    state.record = { ...state.record, iv: sealed.iv, ciphertext: sealed.ciphertext };
    await DB.putVaultRecord(state.record);
    updateKpis();
    renderStored();
  } catch (err) {
    toast(`Save failed: ${err.message}`, true);
  }
}

async function commit(event) {
  if (!state.payload) return;
  if (event) pushAudit(event);
  await savePayload();
  renderSecrets();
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

async function deleteSecret(item) {
  if (!state.payload) return;
  const ok = window.confirm(`Delete "${item.label}"? This cannot be undone.`);
  if (!ok) return;
  state.payload.secrets = state.payload.secrets.filter((s) => s.id !== item.id);
  await commit(`SECRET DELETED · ${item.label}`);
  toast("Secret deleted.");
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
    ["kdf", `${record.kdf.name} · ${record.kdf.hash}`],
    ["iterations", record.kdf.iterations.toLocaleString()],
    ["salt · base64", record.salt],
    ["iv · base64", record.iv],
    ["ciphertext", `${ciphertextBytes(record.ciphertext).toLocaleString()} bytes`],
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
/* vault actions                                                       */
/* ------------------------------------------------------------------ */

async function onAdd(event) {
  event.preventDefault();
  if (!state.payload) return;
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

async function onShield() {
  if (!state.payload) return;
  state.payload.settings.shield = !state.payload.settings.shield;
  await commit(null);
  renderShield();
  renderSecrets();
  toast(state.payload.settings.shield ? "Shield on: values stay masked." : "Shield off.");
}

async function exportBackup() {
  if (!state.record || !state.payload) return;
  const file = {
    app: "crack-it-vault",
    format: 1,
    exportedAt: new Date().toISOString(),
    note: "Encrypted vault record. Your passphrase is required to open it.",
    vault: state.record,
  };
  const stamp = new Date().toISOString().slice(0, 10).replace(/-/g, "");
  const blob = new Blob([JSON.stringify(file, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `crack-it-vault-${stamp}.crackit`;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 3000);
  await commit("BACKUP EXPORTED");
  toast("Encrypted backup downloaded.");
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

async function openImport() {
  state.pendingImport = null;
  $("import-file").value = "";
  $("import-pass").value = "";
  $("import-preview").textContent = "No file selected.";
  $("import-submit").disabled = true;
  setMsg("import-msg", "");
  openModal("import-modal");
}

async function onImportFile() {
  const file = $("import-file").files && $("import-file").files[0];
  state.pendingImport = null;
  $("import-submit").disabled = true;
  setMsg("import-msg", "");
  if (!file) {
    $("import-preview").textContent = "No file selected.";
    return;
  }
  if (file.size > 8 * 1024 * 1024) {
    setMsg("import-msg", "That file is too large to be a vault record.");
    return;
  }
  try {
    const text = await file.text();
    const parsed = JSON.parse(text);
    const record = parsed && parsed.vault ? parsed.vault : parsed;
    validateRecord(record);
    state.pendingImport = record;
    $("import-preview").textContent =
      `OK · v${record.version} · ${record.kdf.iterations.toLocaleString()} rounds · ` +
      `${ciphertextBytes(record.ciphertext).toLocaleString()} bytes`;
    $("import-submit").disabled = false;
  } catch (err) {
    $("import-preview").textContent = "INVALID FILE";
    setMsg(
      "import-msg",
      err instanceof VaultError ? err.message : "This is not a CRACK IT backup file.",
    );
  }
}

async function onImport(event) {
  event.preventDefault();
  if (state.busy) return;
  if (!state.pendingImport) {
    setMsg("import-msg", "Choose a .crackit file first.");
    return;
  }
  const pass = $("import-pass").value;
  if (!pass) {
    setMsg("import-msg", "Enter the passphrase for this file.");
    return;
  }
  setBusy(true, "import-submit", "VERIFYING…");
  setMsg("import-msg", "Checking the GCM tag with this passphrase.");
  try {
    const { key, payload } = await unlockVault(pass, state.pendingImport);
    await DB.putVaultRecord(state.pendingImport);
    state.record = state.pendingImport;
    state.key = key;
    state.payload = normalizePayload(payload);
    state.pendingImport = null;
    closeModal("import-modal");
    await commit("BACKUP IMPORTED");
    enterVault();
    toast("Backup imported and unlocked.");
    beep("ok");
  } catch (err) {
    setMsg("import-msg", "ACCESS DENIED. Wrong passphrase or damaged vault.");
    beep("bad");
  } finally {
    setBusy(false, "import-submit");
  }
}

function openForge() {
  if (!state.payload) return;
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
  if (state.busy || !state.payload) return;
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
  setMsg("forge-msg", "New salt. New key. Re-encrypting the current data.");
  try {
    const { record, key } = await createVault(pass, state.payload);
    await DB.putVaultRecord(record);
    state.record = record;
    state.key = key;
    $("forge-pass").value = "";
    $("forge-confirm").value = "";
    await commit("VAULT RE-KEYED · NEW SALT");
    closeModal("forge-modal");
    toast("Vault re-keyed. The old passphrase no longer works.");
    beep("ok");
  } catch (err) {
    setMsg("forge-msg", err instanceof VaultError ? err.message : "Re-key failed.");
  } finally {
    setBusy(false, "forge-submit");
  }
}

function openWipe() {
  $("wipe-input").value = "";
  $("wipe-confirm").disabled = true;
  setMsg("wipe-msg", "");
  openModal("wipe-modal");
}

function onWipeInput() {
  const ok = $("wipe-input").value.trim() === WIPE_PHRASE;
  $("wipe-confirm").disabled = !ok;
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
  state.pendingImport = null;
  state.lastActivity = Date.now();
  $("secret-list").replaceChildren();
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

function startTimers() {
  setInterval(() => {
    if (state.record && !state.key && state.lockUntil) renderLockout();
    if (state.key) {
      paintIdleTimer();
      if (Date.now() - state.lastActivity >= IDLE_MS) {
        lock("5 min idle");
      }
    }
  }, 1000);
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
  $("setup-copy-gen").addEventListener("click", () =>
    copyText($("setup-pass").value, "Passphrase copied"),
  );
  $("forge-copy-gen").addEventListener("click", () =>
    copyText($("forge-pass").value, "Passphrase copied"),
  );

  $("btn-lock").addEventListener("click", () => lock("manual lock"));
  $("btn-shield").addEventListener("click", onShield);
  $("btn-export").addEventListener("click", exportBackup);
  $("btn-import").addEventListener("click", openImport);
  $("gate-import").addEventListener("click", openImport);
  $("btn-forge").addEventListener("click", openForge);
  $("btn-wipe").addEventListener("click", openWipe);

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
      if (event.target === modal && modal.id !== "import-modal") closeModal(modal.id);
    });
  }

  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    for (const modal of document.querySelectorAll(".modal")) {
      if (!modal.hidden) closeModal(modal.id);
    }
  });

  const activity = () => noteActivity();
  document.addEventListener("pointerdown", activity, { passive: true });
  document.addEventListener("keydown", activity);
  document.addEventListener("touchstart", activity, { passive: true });
  let lastMove = 0;
  document.addEventListener(
    "mousemove",
    () => {
      const now = Date.now();
      if (now - lastMove < 800) return;
      lastMove = now;
      activity();
    },
    { passive: true },
  );

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden" && state.key) {
      lock("tab hidden");
    }
  });
  window.addEventListener("pagehide", clearClipboard);
}

async function boot() {
  loadUiPrefs();
  applyUiPrefs();
  bindEvents();
  startRadar("radar");
  startRadar("radar-mini");
  startTimers();

  try {
    state.record = await DB.getVaultRecord();
    const backoff = await DB.getMeta("backoff");
    if (backoff) {
      if (Number.isInteger(backoff.fails)) state.fails = backoff.fails;
      if (Number.isFinite(backoff.until)) state.lockUntil = backoff.until;
    }
  } catch (err) {
    toast(`Storage is not available: ${err.message}`, true);
  }

  if (state.record) {
    showGate("unlock");
  } else {
    showSetupScreen();
  }

  if (!globalThis.isSecureContext) {
    toast("This page is not in a secure context. WebCrypto may not work.", true);
  }
  document.body.dataset.ready = "true";
}

boot();
