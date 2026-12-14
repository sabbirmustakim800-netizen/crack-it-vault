/*
 * Shamir's Secret Sharing over GF(256), byte by byte.
 *
 * A 32-byte master key is split into N shares. Any M of them rebuild it.
 * Fewer than M shares carry no usable information about the key.
 *
 * Field: GF(2^8) with the AES polynomial x^8 + x^4 + x^3 + x + 1 (0x11b).
 */

import { VaultError, randomBytes, zeroize } from "./base.js";

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);

(function buildTables() {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    EXP[i] = x;
    LOG[x] = i;
    // x = x * 3 in GF(256) because 3 is a generator.
    let next = x ^ (x << 1);
    if (next & 0x100) next ^= 0x11b;
    x = next & 0xff;
  }
  for (let i = 255; i < 512; i += 1) EXP[i] = EXP[i - 255];
})();

function mul(a, b) {
  if (a === 0 || b === 0) return 0;
  return EXP[LOG[a] + LOG[b]];
}

function div(a, b) {
  if (b === 0) throw new VaultError("SHAMIR", "Invalid share: zero denominator.");
  if (a === 0) return 0;
  return EXP[(LOG[a] - LOG[b] + 255) % 255];
}

/** Evaluate a polynomial (little-endian coefficients) at x, in GF(256). */
function evaluate(coefficients, x) {
  let result = 0;
  for (let i = coefficients.length - 1; i >= 0; i -= 1) {
    result = mul(result, x) ^ coefficients[i];
  }
  return result;
}

export function assertSharePlan(threshold, total) {
  const m = Number(threshold);
  const n = Number(total);
  if (!Number.isInteger(m) || !Number.isInteger(n)) {
    throw new VaultError("SHAMIR", "Share counts must be whole numbers.");
  }
  if (n < 2 || n > 16) {
    throw new VaultError("SHAMIR", "Use between 2 and 16 shares.");
  }
  if (m < 2 || m > n) {
    throw new VaultError("SHAMIR", "The threshold must be at least 2 and not more than the total.");
  }
  return { threshold: m, total: n };
}

/**
 * Split a secret into shares.
 * Returns [{ index (1-based), data: Uint8Array }].
 */
export function splitSecret(secret, threshold, total) {
  if (!(secret instanceof Uint8Array) || secret.length === 0) {
    throw new VaultError("SHAMIR", "Nothing to split.");
  }
  const plan = assertSharePlan(threshold, total);
  const shares = [];
  for (let i = 1; i <= plan.total; i += 1) {
    shares.push({ index: i, data: new Uint8Array(secret.length) });
  }

  for (let byteIndex = 0; byteIndex < secret.length; byteIndex += 1) {
    const coefficients = new Uint8Array(plan.threshold);
    coefficients[0] = secret[byteIndex];
    const noise = randomBytes(plan.threshold - 1);
    coefficients.set(noise, 1);
    zeroize(noise);
    for (const share of shares) {
      share.data[byteIndex] = evaluate(coefficients, share.index);
    }
    zeroize(coefficients);
  }
  return shares;
}

/**
 * Rebuild the secret from shares. Throws if the shares are inconsistent:
 * a forged share changes the result, and the caller must prove the key
 * with the GCM tag or the stored key verifier.
 */
export function combineShares(shares) {
  if (!Array.isArray(shares) || shares.length < 2) {
    throw new VaultError("SHAMIR", "At least two shares are needed.");
  }
  const length = shares[0].data.length;
  const seen = new Set();
  for (const share of shares) {
    const index = Number(share.index);
    if (!Number.isInteger(index) || index < 1 || index > 255) {
      throw new VaultError("SHAMIR", "A share has an invalid index.");
    }
    if (seen.has(index)) {
      throw new VaultError("SHAMIR", "The same share was given twice.");
    }
    seen.add(index);
    if (!(share.data instanceof Uint8Array) || share.data.length !== length) {
      throw new VaultError("SHAMIR", "The shares have different lengths.");
    }
  }

  const secret = new Uint8Array(length);
  for (let byteIndex = 0; byteIndex < length; byteIndex += 1) {
    let accumulator = 0;
    for (let i = 0; i < shares.length; i += 1) {
      const xi = shares[i].index;
      let basis = 1;
      for (let j = 0; j < shares.length; j += 1) {
        if (i === j) continue;
        const xj = shares[j].index;
        basis = mul(basis, div(xj, xi ^ xj));
      }
      accumulator ^= mul(shares[i].data[byteIndex], basis);
    }
    secret[byteIndex] = accumulator;
  }
  return secret;
}
