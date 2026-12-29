// Self-healing first-party storage across cookie + localStorage + IndexedDB (dual-tier zero-PII device identity).

const DID_COOKIE = '_fd_did';
const CLS_KEY = '_fd_cls';
const IDB_DB_NAME = 'fd_idb_store';
const IDB_STORE_NAME = 'kv';
const IDB_DID_KEY = 'did';
const IDB_CLS_KEY = 'cls';
const COOKIE_MAX_AGE = 60 * 60 * 24 * 365; // 1 year

const SAFE_ID_SUFFIX_RE = /^[A-Za-z0-9]{8,128}$/;

function isValidStoredId(val: string | null | undefined, prefix: string): val is string {
  if (typeof val !== 'string' || !val.startsWith(prefix)) return false;
  return SAFE_ID_SUFFIX_RE.test(val.slice(prefix.length));
}

function readCookie(name: string): string | null {
  try {
    if (typeof document === 'undefined' || !document.cookie) return null;
    const prefix = `${encodeURIComponent(name)}=`;
    const parts = document.cookie.split(';');
    for (const part of parts) {
      const trimmed = part.trim();
      if (trimmed.startsWith(prefix)) {
        return decodeURIComponent(trimmed.slice(prefix.length));
      }
    }
  } catch {
    // Blocked cookies or sandboxed frame
  }
  return null;
}

function writeCookie(name: string, value: string): void {
  try {
    if (typeof document === 'undefined') return;
    const secure = typeof location !== 'undefined' && location.protocol === 'https:' ? '; Secure' : '';
    document.cookie = `${encodeURIComponent(name)}=${encodeURIComponent(value)}; Max-Age=${COOKIE_MAX_AGE}; Path=/; SameSite=Lax${secure}`;
  } catch {
    // Ignore storage errors
  }
}

function readLocalStorage(key: string): string | null {
  try {
    if (typeof localStorage === 'undefined') return null;
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeLocalStorage(key: string, value: string): void {
  try {
    if (typeof localStorage === 'undefined') return;
    localStorage.setItem(key, value);
  } catch {
    // Private browsing or quota exceeded
  }
}

function openIdb(): Promise<IDBDatabase | null> {
  return new Promise((resolve) => {
    try {
      if (typeof indexedDB === 'undefined') {
        resolve(null);
        return;
      }
      const req = indexedDB.open(IDB_DB_NAME, 1);
      req.onupgradeneeded = () => {
        try {
          const db = req.result;
          if (!db.objectStoreNames.contains(IDB_STORE_NAME)) {
            db.createObjectStore(IDB_STORE_NAME);
          }
        } catch {
          // ignore
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
      req.onblocked = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

async function readIdb(key: string): Promise<string | null> {
  const db = await openIdb();
  if (!db) return null;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE_NAME, 'readonly');
      const store = tx.objectStore(IDB_STORE_NAME);
      const req = store.get(key);
      req.onsuccess = () => {
        const val = req.result;
        db.close();
        resolve(typeof val === 'string' ? val : null);
      };
      req.onerror = () => {
        db.close();
        resolve(null);
      };
    } catch {
      try {
        db.close();
      } catch {
        // ignore
      }
      resolve(null);
    }
  });
}

async function writeIdb(key: string, value: string): Promise<void> {
  const db = await openIdb();
  if (!db) return;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE_NAME, 'readwrite');
      tx.objectStore(IDB_STORE_NAME).put(value, key);
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        resolve();
      };
      tx.onabort = () => {
        db.close();
        resolve();
      };
    } catch {
      try {
        db.close();
      } catch {
        // ignore
      }
      resolve();
    }
  });
}

export interface HealedIdentity {
  deviceId: string | null;
  clusterId: string | null;
  healedFrom: 'cookie' | 'localStorage' | 'indexedDB' | 'none';
  repairedTiers: Array<'cookie' | 'localStorage' | 'indexedDB'>;
}

/**
 * Reads `fd_did_*` from cookie, localStorage, and IndexedDB in order.
 * If any tier survived while others were cleared, restores the missing tiers automatically.
 */
export async function readAndHealIdentity(): Promise<HealedIdentity> {
  const cookieDid = readCookie(DID_COOKIE);
  const lsDid = readLocalStorage(DID_COOKIE);
  const idbDid = await readIdb(IDB_DID_KEY);

  const validCookie = isValidStoredId(cookieDid, 'fd_did_') ? cookieDid : null;
  const validLs = isValidStoredId(lsDid, 'fd_did_') ? lsDid : null;
  const validIdb = isValidStoredId(idbDid, 'fd_did_') ? idbDid : null;

  const chosen = validCookie ?? validLs ?? validIdb;
  const healedFrom: HealedIdentity['healedFrom'] = validCookie
    ? 'cookie'
    : validLs
      ? 'localStorage'
      : validIdb
        ? 'indexedDB'
        : 'none';

  const repairedTiers: HealedIdentity['repairedTiers'] = [];
  if (chosen) {
    if (validCookie !== chosen) {
      writeCookie(DID_COOKIE, chosen);
      repairedTiers.push('cookie');
    }
    if (validLs !== chosen) {
      writeLocalStorage(DID_COOKIE, chosen);
      repairedTiers.push('localStorage');
    }
    if (validIdb !== chosen) {
      await writeIdb(IDB_DID_KEY, chosen);
      repairedTiers.push('indexedDB');
    }
  }

  const lsCls = readLocalStorage(CLS_KEY);
  const idbCls = await readIdb(IDB_CLS_KEY);
  const validLsCls = isValidStoredId(lsCls, 'fd_cls_') ? lsCls : null;
  const validIdbCls = isValidStoredId(idbCls, 'fd_cls_') ? idbCls : null;
  const clusterId = validLsCls ?? validIdbCls;
  if (clusterId) {
    if (validLsCls !== clusterId) {
      writeLocalStorage(CLS_KEY, clusterId);
    }
    if (validIdbCls !== clusterId) {
      await writeIdb(IDB_CLS_KEY, clusterId);
    }
  }

  return { deviceId: chosen, clusterId, healedFrom, repairedTiers };
}

export function readIdentitySync(): { deviceId: string | null; clusterId: string | null } {
  const cookieDid = readCookie(DID_COOKIE);
  const lsDid = readLocalStorage(DID_COOKIE);
  const deviceId = isValidStoredId(cookieDid, 'fd_did_')
    ? cookieDid
    : isValidStoredId(lsDid, 'fd_did_')
      ? lsDid
      : null;

  const lsCls = readLocalStorage(CLS_KEY);
  const clusterId = isValidStoredId(lsCls, 'fd_cls_') ? lsCls : null;
  return { deviceId, clusterId };
}

export async function persistDeviceId(deviceId: string): Promise<void> {
  if (!isValidStoredId(deviceId, 'fd_did_')) return;
  writeCookie(DID_COOKIE, deviceId);
  writeLocalStorage(DID_COOKIE, deviceId);
  await writeIdb(IDB_DID_KEY, deviceId);
}

export async function persistClusterId(clusterId: string): Promise<void> {
  if (!isValidStoredId(clusterId, 'fd_cls_')) return;
  writeLocalStorage(CLS_KEY, clusterId);
  await writeIdb(IDB_CLS_KEY, clusterId);
}
