#!/usr/bin/env node
/*
 * Copy the web app into the Android shell's assets, and the app icon into res/mipmap.
 *
 *   node tools/pack-android.mjs
 *
 * No dependencies. The output (assets/www, res/mipmap) is generated and ignored by git.
 */
import { cp, mkdir, rm, copyFile, stat } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");
const app = join(root, "native", "android", "app", "src", "main");
const out = join(app, "assets", "www");

const ENTRIES = ["index.html", "manifest.webmanifest", "css", "js", "fonts", "icons"];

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

const mipmap = join(app, "res", "mipmap");
await mkdir(mipmap, { recursive: true });
await copyFile(join(root, "icons", "icon-512.png"), join(mipmap, "ic_launcher.png"));

console.log(`packed ${ENTRIES.length} entries into native/android/app/src/main/assets/www`);
