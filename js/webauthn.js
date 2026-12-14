/*
 * CRACK IT — hardware security key (WebAuthn / FIDO2) as the third factor.
 *
 * The key is not a login token here. It produces a secret with the WebAuthn
 * PRF extension, and that secret is mixed into the key encryption key. No PRF
 * output, no unlock.
 *
 * Limits, stated plainly:
 *  - PRF is a WebAuthn extension. Not every security key or browser has it.
 *    Enrolment refuses a key that cannot return PRF output, so the app never
 *    pretends to need a hardware key when it does not.
 *  - The browser must allow WebAuthn for this origin (HTTPS or localhost).
 */

import { VaultError, base64ToBytes, bytesToBase64, encoder, randomBytes } from "./base.js";

export const PRF_SALT_BYTES = 32;

export function webauthnSupported() {
  return Boolean(
    typeof window !== "undefined" &&
      window.isSecureContext &&
      typeof window.PublicKeyCredential === "function" &&
      navigator.credentials &&
      typeof navigator.credentials.create === "function",
  );
}

function rpId() {
  return location.hostname;
}

async function prfResult(credential) {
  const extensions = credential.getClientExtensionResults
    ? credential.getClientExtensionResults()
    : {};
  const prf = extensions && extensions.prf;
  if (prf && prf.results && prf.results.first) {
    return new Uint8Array(prf.results.first);
  }
  if (prf && prf.enabled) {
    throw new VaultError(
      "NO_PRF_OUTPUT",
      "The security key supports PRF but the browser returned no secret. Try Chrome or Edge.",
    );
  }
  throw new VaultError(
    "NO_PRF",
    "This security key does not support the WebAuthn PRF extension. Use a key that does.",
  );
}

async function assertWithPrf({ credentialId, salt }) {
  const publicKey = {
    challenge: randomBytes(32),
    rpId: rpId(),
    allowCredentials: [
      { type: "public-key", id: base64ToBytes(credentialId), transports: ["usb", "nfc", "ble", "internal"] },
    ],
    userVerification: "required",
    timeout: 90000,
    extensions: { prf: { eval: { first: base64ToBytes(salt) } } },
  };
  let credential;
  try {
    credential = await navigator.credentials.get({ publicKey });
  } catch (err) {
    throw new VaultError("SECURITY_KEY_FAILED", `Security key check failed: ${err.message}`);
  }
  if (!credential) throw new VaultError("SECURITY_KEY_FAILED", "No security key response.");
  return prfResult(credential);
}

/**
 * Enrol a security key. Returns { block, prfOutput }.
 * The caller must keep the block in the vault record: credentialId + PRF salt.
 */
export async function enrollSecurityKey({ label = "security key" } = {}) {
  if (!webauthnSupported()) {
    throw new VaultError("NO_WEBAUTHN", "This browser cannot use a security key here. Use HTTPS.");
  }
  const salt = randomBytes(PRF_SALT_BYTES);
  const challenge = randomBytes(32);
  const userId = randomBytes(16);

  let credential;
  try {
    credential = await navigator.credentials.create({
      publicKey: {
        challenge,
        rp: { name: "CRACK IT", id: rpId() },
        user: {
          id: userId,
          name: `crack-it-${label}`.slice(0, 60),
          displayName: label.slice(0, 60),
        },
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -8 },
        ],
        authenticatorSelection: {
          residentKey: "preferred",
          userVerification: "required",
        },
        attestation: "none",
        timeout: 90000,
        extensions: { prf: { eval: { first: salt } } },
      },
    });
  } catch (err) {
    throw new VaultError("SECURITY_KEY_FAILED", `Security key setup failed: ${err.message}`);
  }
  if (!credential) throw new VaultError("SECURITY_KEY_FAILED", "No security key was created.");

  const rawId = new Uint8Array(credential.rawId);
  const credentialId = bytesToBase64(rawId);
  const saltB64 = bytesToBase64(salt);
  const prfOutput = await assertWithPrf({ credentialId, salt: saltB64 });

  return {
    block: {
      credentialId,
      salt: saltB64,
      label: label.slice(0, 60),
    },
    prfOutput,
    transports: credential.response && credential.response.getTransports
      ? credential.response.getTransports()
      : [],
  };
}

/** Ask the enrolled key for its PRF secret. Throws if it cannot. */
export async function readSecurityKey(block) {
  if (!block || typeof block.credentialId !== "string" || typeof block.salt !== "string") {
    throw new VaultError("NO_SECURITY_KEY", "No security key is enrolled in this vault.");
  }
  return assertWithPrf({ credentialId: block.credentialId, salt: block.salt });
}

/** The credential id is already base64 in the vault record. */
export function credentialIdBase64(block) {
  return block && typeof block.credentialId === "string" ? block.credentialId : "";
}

export const __test = { encoder };
