/*
 * CRACK IT — desktop shell (Electron).
 *
 * The web app in the repository root runs unchanged inside one window. This shell
 * adds what a browser cannot promise:
 *   - every network request is cancelled in the main process;
 *   - no permission prompts, no navigation away, no new windows;
 *   - the app is served from the bundled files through an in-memory scheme
 *     (app://crackit), so no server and no port is opened.
 *
 * It does not hold the key and it does not decrypt anything: the crypto stays in
 * the page, as documented in docs/THREAT-MODEL.md.
 */
"use strict";

const { app, BrowserWindow, Menu, protocol, session, shell } = require("electron");
const fs = require("node:fs/promises");
const path = require("node:path");

const SCHEME = "app";
const HOST = "crackit";
const ROOT = path.join(__dirname, "www");

const CSP =
  "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; " +
  "style-src 'self'; font-src 'self'; img-src 'self' data: blob:; frame-src blob:; " +
  "connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; " +
  "frame-ancestors 'none'";

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".webmanifest": "application/manifest+json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
  ".wasm": "application/wasm",
  ".txt": "text/plain; charset=utf-8",
};

protocol.registerSchemesAsPrivileged([
  {
    scheme: SCHEME,
    privileges: {
      standard: true,
      secure: true,
      supportFetchAPI: true,
      corsEnabled: true,
      stream: true,
    },
  },
]);

function registerHandler() {
  protocol.handle(SCHEME, async (request) => {
    let pathname;
    try {
      pathname = decodeURIComponent(new URL(request.url).pathname);
    } catch {
      return new Response("Bad request", { status: 400 });
    }
    if (pathname === "/" || pathname === "") pathname = "/index.html";

    const full = path.normalize(path.join(ROOT, pathname));
    if (full !== ROOT && !full.startsWith(ROOT + path.sep)) {
      return new Response("Not found", { status: 404 });
    }

    try {
      const data = await fs.readFile(full);
      return new Response(data, {
        status: 200,
        headers: {
          "content-type": MIME[path.extname(full).toLowerCase()] || "application/octet-stream",
          "content-security-policy": CSP,
          "x-content-type-options": "nosniff",
          "referrer-policy": "no-referrer",
          "cache-control": "no-store",
        },
      });
    } catch {
      return new Response("Not found", { status: 404 });
    }
  });
}

/* Cancel every request that does not come from the bundled app. */
function sealNetwork(ses) {
  const allowed = new Set([`${SCHEME}:`, "blob:", "data:", "devtools:", "chrome-extension:"]);
  ses.webRequest.onBeforeRequest((details, callback) => {
    let scheme = "";
    try {
      scheme = new URL(details.url).protocol;
    } catch {
      /* a URL we cannot parse is not one we want */
    }
    if (allowed.has(scheme)) return callback({});
    return callback({ cancel: true });
  });

  ses.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
  ses.setPermissionCheckHandler(() => false);
}

function createWindow() {
  const win = new BrowserWindow({
    width: 1180,
    height: 820,
    minWidth: 360,
    minHeight: 520,
    backgroundColor: "#050605",
    autoHideMenuBar: true,
    title: "CRACK IT",
    show: false,
    webPreferences: {
      preload: path.join(__dirname, "preload.cjs"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      spellcheck: false,
      devTools: !app.isPackaged,
    },
  });

  win.once("ready-to-show", () => win.show());

  /* No new windows, no navigation, no webviews. */
  win.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  win.webContents.on("will-navigate", (event, url) => {
    if (!url.startsWith(`${SCHEME}://${HOST}/`)) event.preventDefault();
  });
  win.webContents.on("will-attach-webview", (event) => event.preventDefault());

  win.loadURL(`${SCHEME}://${HOST}/index.html`);
  return win;
}

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on("second-instance", () => {
    const win = BrowserWindow.getAllWindows()[0];
    if (win) {
      if (win.isMinimized()) win.restore();
      win.focus();
    }
  });

  app.whenReady().then(() => {
    Menu.setApplicationMenu(null);
    registerHandler();
    sealNetwork(session.defaultSession);
    createWindow();

    app.on("activate", () => {
      if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
  });

  app.on("web-contents-created", (_event, contents) => {
    contents.on("will-attach-webview", (event) => event.preventDefault());
  });

  app.on("window-all-closed", () => {
    if (process.platform !== "darwin") app.quit();
  });

  /* Never hand a URL to the OS browser: the app must not leak what it opens. */
  shell.openExternal = async () => {};
}
