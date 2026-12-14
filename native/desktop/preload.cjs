/*
 * The page needs to know one thing: it runs inside the desktop shell, so it must
 * not ask the browser to install it and it must not register a service worker.
 * Nothing else crosses this bridge. The page gets no filesystem and no network.
 */
"use strict";

const { contextBridge } = require("electron");

contextBridge.exposeInMainWorld("crackitDesktop", Object.freeze({ shell: "electron" }));
