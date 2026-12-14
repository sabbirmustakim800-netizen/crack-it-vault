/*
 * CRACK IT — file formats.
 *
 * Two formats live here:
 *
 * 1. The `.crackit` container. A real binary file with a magic number, like a
 *    PNG or a ZIP:
 *
 *      offset  size  content
 *      0       10    "CRCKIT\r\n\x1a" + format byte 2
 *      10      4     big-endian length of the meta block
 *      14      n     meta block, UTF-8 JSON (no secret data)
 *      14+n    4     big-endian length of the record block
 *      18+n    m     record block, UTF-8 JSON, ciphertext field empty
 *      18+n+m  k     raw ciphertext bytes
 *
 * 2. The text share file. One Shamir share, easy to print, hand over or
 *    store on a USB stick.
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
  sha256,
  signBytes,
  verifyBytes,
  zeroize,
} from "./crypto.js";

export const MAGIC = new Uint8Array([0x43, 0x52, 0x43, 0x4b, 0x49, 0x54, 0x0d, 0x0a, 0x1a, 0x02]);
export const FILE_FORMAT = 2;

function writeU32(value) {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, false);
  return out;
}

function readU32(bytes, offset) {
  if (offset + 4 > bytes.length) throw new VaultError("BAD_FILE", "This file is truncated.");
  return new DataView(bytes.buffer, bytes.byteOffset + offset, 4).getUint32(0, false);
}

export function looksLikeCrackit(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 14) return false;
  if (!constantTimeEqual(bytes.subarray(0, 10), MAGIC)) return false;
  return true;
}

function signingMaterial(meta, record, ciphertextBytes) {
  return concatBytes(
    encoder.encode(`${canonicalJson(meta)}\n${canonicalJson(record)}\n`),
    ciphertextBytes,
  );
}

/**
 * Build a `.crackit` file.
 * @param {object} options
 * @param {object} options.record   vault record
 * @param {object|null} options.signing  payload.signing identity, or null
 */
export async function packVaultFile({ record, signing, appVersion = "2.0" }) {
  if (!record || !record.data || !record.data.ciphertext) {
    throw new VaultError("BAD_RECORD", "Nothing to export.");
  }
  const ciphertextBytes = base64ToBytes(record.data.ciphertext);

  const meta = {
    app: "crack-it-vault",
    format: FILE_FORMAT,
    appVersion,
    exportedAt: new Date().toISOString(),
    vaultId: record.vaultId,
    ciphertextLength: ciphertextBytes.length,
    ciphertextSha256: bytesToBase64(await sha256(ciphertextBytes)),
    kdf: record.kdf,
    keyfileRequired: true,
    securityKeyEnrolled: Boolean(record.webauthn),
    sharePlan: record.shares ? { required: record.shares.required, total: record.shares.total } : null,
    signature: null,
  };

  const recordNoCiphertext = {
    ...record,
    data: { ...record.data, ciphertext: "" },
  };

  if (signing && signing.privateJwk) {
    const signature = await signBytes(signing, signingMaterial(meta, recordNoCiphertext, ciphertextBytes));
    meta.signature = {
      alg: signing.alg,
      publicKeyJwk: signing.publicJwk,
      value: signature,
    };
  }

  const metaBytes = encoder.encode(JSON.stringify(meta));
  const recordBytes = encoder.encode(JSON.stringify(recordNoCiphertext));
  return concatBytes(
    MAGIC,
    writeU32(metaBytes.length),
    metaBytes,
    writeU32(recordBytes.length),
    recordBytes,
    ciphertextBytes,
  );
}

/** Read a `.crackit` file and check its structure, checksum and signature. */
export async function unpackVaultFile(bytes) {
  if (!looksLikeCrackit(bytes)) {
    throw new VaultError("BAD_FILE", "This is not a CRACK IT container file.");
  }
  const metaLength = readU32(bytes, 10);
  if (metaLength === 0 || 14 + metaLength + 4 > bytes.length) {
    throw new VaultError("BAD_FILE", "The file header is damaged.");
  }
  const metaBytes = bytes.subarray(14, 14 + metaLength);
  const recordLength = readU32(bytes, 14 + metaLength);
  const recordStart = 18 + metaLength;
  if (recordLength === 0 || recordStart + recordLength > bytes.length) {
    throw new VaultError("BAD_FILE", "The file body is damaged.");
  }
  const recordBytes = bytes.subarray(recordStart, recordStart + recordLength);
  const ciphertextBytes = bytes.subarray(recordStart + recordLength);

  let meta;
  let recordAsWritten;
  try {
    meta = JSON.parse(decoder.decode(metaBytes));
    recordAsWritten = JSON.parse(decoder.decode(recordBytes));
  } catch {
    throw new VaultError("BAD_FILE", "The file is not valid JSON in a CRACK IT container.");
  }
  if (meta.app !== "crack-it-vault" || meta.format !== FILE_FORMAT) {
    throw new VaultError("BAD_FILE", "Unsupported CRACK IT file format.");
  }
  if (meta.ciphertextLength !== ciphertextBytes.length) {
    throw new VaultError("BAD_FILE", "Ciphertext length does not match the header.");
  }
  const digest = await sha256(ciphertextBytes);
  if (!constantTimeEqual(digest, base64ToBytes(meta.ciphertextSha256))) {
    throw new VaultError("BAD_FILE", "The ciphertext was changed after export.");
  }

  const record = {
    ...recordAsWritten,
    data: { ...recordAsWritten.data, ciphertext: bytesToBase64(ciphertextBytes) },
  };

  let signature = "none";
  if (meta.signature) {
    const { publicKeyJwk, alg, value } = meta.signature;
    // Rebuild the exact bytes that were signed: meta without the signature
    // block, the record block as written, and the ciphertext.
    const unsignedMeta = { ...meta, signature: null };
    const material = concatBytes(
      encoder.encode(`${canonicalJson(unsignedMeta)}\n${canonicalJson(recordAsWritten)}\n`),
      ciphertextBytes,
    );
    signature = (await verifyBytes(publicKeyJwk, alg, material, value)) ? "valid" : "invalid";
  }

  return { meta, record, signature };
}

/* ------------------------------------------------------------------ */
/* Shamir share files                                                  */
/* ------------------------------------------------------------------ */

export const SHARE_BEGIN = "-----BEGIN CRACKIT SHARE-----";
export const SHARE_END = "-----END CRACKIT SHARE-----";

async function shareChecksum(vaultId, index, shareB64) {
  return bytesToBase64(await sha256(encoder.encode(`crackit-share|1|${vaultId}|${index}|${shareB64}`)));
}

export async function formatShareFile({ record, share, index, total, threshold, label = "" }) {
  const shareB64 = bytesToBase64(share);
  const checksum = await shareChecksum(record.vaultId, index, shareB64);
  return [
    SHARE_BEGIN,
    "format: 1",
    `vault: ${record.vaultId}`,
    `label: ${String(label).replace(/\s+/g, " ").slice(0, 60) || "crack-it-vault"}`,
    `index: ${index}-of-${total}`,
    `threshold: ${threshold}`,
    `created: ${new Date().toISOString()}`,
    `share: ${shareB64}`,
    `checksum: ${checksum}`,
    SHARE_END,
    "",
    `Any ${threshold} of the ${total} shares open the vault without the passphrase.`,
    "One share alone opens nothing. Keep each share with a different person.",
    "",
  ].join("\n");
}

export async function parseShareFile(text, expectedVaultId = null) {
  const lines = String(text)
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  const start = lines.indexOf(SHARE_BEGIN);
  const end = lines.indexOf(SHARE_END);
  if (start < 0 || end < 0 || end <= start) {
    throw new VaultError("BAD_SHARE", "This is not a CRACK IT share file.");
  }
  const fields = {};
  for (const line of lines.slice(start + 1, end)) {
    const at = line.indexOf(":");
    if (at < 0) continue;
    fields[line.slice(0, at).trim()] = line.slice(at + 1).trim();
  }
  if (fields.format !== "1") throw new VaultError("BAD_SHARE", "Unsupported share format.");
  if (!fields.vault || !fields.index || !fields.threshold || !fields.share || !fields.checksum) {
    throw new VaultError("BAD_SHARE", "The share file is incomplete.");
  }
  const index = Number(String(fields.index).split("-")[0]);
  if (!Number.isInteger(index) || index < 1 || index > 255) {
    throw new VaultError("BAD_SHARE", "The share index is invalid.");
  }
  if (expectedVaultId && fields.vault !== expectedVaultId) {
    throw new VaultError("BAD_SHARE", "This share belongs to a different vault.");
  }
  const expected = await shareChecksum(fields.vault, String(fields.index).split("-")[0], fields.share);
  if (!constantTimeEqual(encoder.encode(expected), encoder.encode(fields.checksum))) {
    throw new VaultError("BAD_SHARE", "The share checksum does not match. The file was changed.");
  }
  const data = base64ToBytes(fields.share);
  if (data.length !== 32) {
    zeroize(data);
    throw new VaultError("BAD_SHARE", "The share has the wrong length.");
  }
  return {
    vaultId: fields.vault,
    label: fields.label || "crack-it-vault",
    index,
    threshold: Number(fields.threshold) || 0,
    data,
  };
}
