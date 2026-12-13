/*
 * Lockout schedule. Stored in IndexedDB so a refresh does not reset it.
 * 5 wrong tries -> 30s, 6 -> 60s, 7 -> 120s ... capped at 10 minutes.
 */

export const FREE_ATTEMPTS = 4;
export const MAX_LOCKOUT_SECONDS = 600;

export function lockoutSeconds(fails) {
  const n = Number.isInteger(fails) ? fails : 0;
  if (n < 5) return 0;
  return Math.min(MAX_LOCKOUT_SECONDS, 30 * 2 ** (n - 5));
}

export function formatDuration(seconds) {
  const total = Math.max(0, Math.ceil(seconds));
  const m = Math.floor(total / 60);
  const s = total % 60;
  if (m === 0) return `${s}s`;
  return `${m}m ${String(s).padStart(2, "0")}s`;
}
