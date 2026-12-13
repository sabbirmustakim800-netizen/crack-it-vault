/*
 * IndexedDB storage.
 *
 * "vault" store: one record, keyed by "main".
 *   {version, kdf:{name,hash,iterations}, salt, iv, ciphertext}
 * "meta" store: small bookkeeping, keyed by name.
 *   backoff -> {fails, until, updatedAt}
 *
 * No plaintext ever reaches these stores.
 */

const DB_NAME = "crack-it-vault";
const DB_VERSION = 1;
const VAULT_STORE = "vault";
const META_STORE = "meta";
const VAULT_KEY = "main";

let dbPromise = null;

function openDb() {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    if (!globalThis.indexedDB) {
      reject(new Error("IndexedDB is not available in this browser."));
      return;
    }
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(VAULT_STORE)) db.createObjectStore(VAULT_STORE);
      if (!db.objectStoreNames.contains(META_STORE)) db.createObjectStore(META_STORE);
    };
    request.onsuccess = () => {
      const db = request.result;
      db.onversionchange = () => db.close();
      resolve(db);
    };
    request.onerror = () => reject(request.error || new Error("IndexedDB open failed."));
    request.onblocked = () => reject(new Error("IndexedDB is blocked by another tab."));
  });
  return dbPromise;
}

function run(storeName, mode, action) {
  return openDb().then(
    (db) =>
      new Promise((resolve, reject) => {
        const tx = db.transaction(storeName, mode);
        const store = tx.objectStore(storeName);
        let request;
        try {
          request = action(store);
        } catch (err) {
          reject(err);
          return;
        }
        tx.oncomplete = () => resolve(request ? request.result : undefined);
        tx.onerror = () => reject(tx.error || new Error("IndexedDB transaction failed."));
        tx.onabort = () => reject(tx.error || new Error("IndexedDB transaction aborted."));
      }),
  );
}

export async function getVaultRecord() {
  const record = await run(VAULT_STORE, "readonly", (store) => store.get(VAULT_KEY));
  return record || null;
}

export async function putVaultRecord(record) {
  await run(VAULT_STORE, "readwrite", (store) => store.put(record, VAULT_KEY));
}

export async function deleteVaultRecord() {
  await run(VAULT_STORE, "readwrite", (store) => store.delete(VAULT_KEY));
}

export async function getMeta(key) {
  const value = await run(META_STORE, "readonly", (store) => store.get(key));
  return value || null;
}

export async function putMeta(key, value) {
  await run(META_STORE, "readwrite", (store) => store.put(value, key));
}

export async function deleteAll() {
  if (dbPromise) {
    try {
      const db = await dbPromise;
      db.close();
    } catch {
      /* ignore */
    }
    dbPromise = null;
  }
  await new Promise((resolve, reject) => {
    if (!globalThis.indexedDB) {
      resolve();
      return;
    }
    const request = indexedDB.deleteDatabase(DB_NAME);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error || new Error("Could not delete the database."));
    request.onblocked = () => resolve();
  });
}
