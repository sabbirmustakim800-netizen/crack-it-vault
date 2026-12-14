/*
 * Load the vendored Argon2id engine the same way the browser does.
 * The UMD file writes to globalThis.hashwasm; in Node we give it an
 * `exports` object so the same code path runs.
 */

import { readFileSync } from "node:fs";

const source = readFileSync(
  new URL("../js/vendor/hash-wasm-argon2.umd.min.js", import.meta.url),
  "utf8",
);

if (!globalThis.hashwasm) {
  const shim = {};
  new Function("exports", "module", "define", source)(shim, { exports: shim }, undefined);
  globalThis.hashwasm = shim;
}

if (typeof globalThis.hashwasm.argon2id !== "function") {
  throw new Error("Argon2id engine did not load");
}
