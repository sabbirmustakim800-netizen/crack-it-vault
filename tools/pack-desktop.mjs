#!/usr/bin/env node
/*
 * Copy the web app into native/desktop/www, so the desktop shell ships exactly the
 * files that the repository root serves. Run by the scripts in
 * native/desktop/package.json; you can also run it by hand:
 *
 *   node tools/pack-desktop.mjs
 *
 * No dependencies. Output (www/ and build/icon.png) is generated and ignored by git.
 */
import { cp, mkdir, rm, copyFile, stat } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");
const desktop = join(root, "native", "desktop");
const out = join(desktop, "www");
const build = join(desktop, "build");

const ENTRIES = [
  "index.html",
  "manifest.webmanifest",
  "css",
  "js",
  "fonts",
  "icons",
];

await rm(out, { recursive: true, force: true });
await mkdir(out, { recursive: true });

for (const entry of ENTRIES) {
  const from = join(root, entry);
  try {
    await stat(from);
  } catch {
    throw new Error(`missing web app file: ${entry}`);
  }
  await cp(from, join(out, entry), { recursive: true });
}

await mkdir(build, { recursive: true });
await copyFile(join(root, "icons", "icon-512.png"), join(build, "icon.png"));

console.log(`packed ${ENTRIES.length} entries into native/desktop/www`);
