// middleware/securityHardening.js
// Origin/CSRF check · login brute-force lockout · startup password strength warning

'use strict';

// ─── In-memory brute-force state (per process — Render restarts clear it) ───
// key = email (lowercased). value = { count, firstAt, lockedUntil }
const loginState = new Map();

const MAX_FAILED_BEFORE_LOCK = 10;
const LOCK_DURATION_MS = 60 * 60 * 1000;     // 1 hour
const ATTEMPT_WINDOW_MS = 60 * 60 * 1000;    // 1 hour rolling window

function getLoginRecord(email) {
  const k = String(email || '').toLowerCase();
  let r = loginState.get(k);
  const now = Date.now();
  if (!r) {
    r = { count: 0, firstAt: now, lockedUntil: 0 };
    loginState.set(k, r);
  }
  // Clear expired
  if (r.lockedUntil && r.lockedUntil < now) {
    r.lockedUntil = 0;
    r.count = 0;
    r.firstAt = now;
  }
  if (r.count > 0 && now - r.firstAt > ATTEMPT_WINDOW_MS) {
    r.count = 0;
    r.firstAt = now;
  }
  return r;
}

function isLocked(email) {
  const r = getLoginRecord(email);
  return r.lockedUntil > Date.now();
}

function recordLoginFailure(email) {
  const r = getLoginRecord(email);
  r.count += 1;
  if (r.count >= MAX_FAILED_BEFORE_LOCK && !r.lockedUntil) {
    r.lockedUntil = Date.now() + LOCK_DURATION_MS;
    return { locked: true, attempts: r.count };
  }
  return { locked: false, attempts: r.count };
}

function clearLoginFailures(email) {
  loginState.delete(String(email || '').toLowerCase());
}

// ─── CSRF: Origin check on state-changing requests ───
// Relies on the browser always sending an Origin header on POST/PATCH/DELETE.
// If Origin is present and doesn't match our host → reject.
// If Origin is missing (older browser / curl) → allow (curl can't be CSRF'd).
function originCheck(req, res, next) {
  const method = req.method;
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return next();

  const origin = req.get('origin') || req.get('referer') || '';
  if (!origin) return next();    // curl / server-to-server — not a browser CSRF

  const host = req.get('host') || '';
  const allowed = (process.env.ALLOWED_ORIGINS || '')
    .split(',').map(s => s.trim()).filter(Boolean);
  if (allowed.length === 0 && host) {
    // Derive allowed from host — belt-and-braces
    const scheme = (req.get('x-forwarded-proto') || req.protocol || 'https').split(',')[0].trim();
    allowed.push(`${scheme}://${host}`);
  }

  try {
    const originHost = new URL(origin).origin;
    const ok = allowed.some(a => originHost === a.replace(/\/$/, ''));
    if (!ok) {
      return res.status(403).json({ error: 'Forbidden origin' });
    }
  } catch (_) {
    // Unparseable Origin — reject in prod, allow in dev
    if (process.env.NODE_ENV === 'production') {
      return res.status(403).json({ error: 'Forbidden origin' });
    }
  }
  return next();
}

// ─── Password strength check at startup ───
function checkAdminPasswordStrength() {
  const pw = process.env.ADMIN_PASSWORD || '';
  if (!pw) return { ok: false, reason: 'not set' };

  const issues = [];
  if (pw.length < 12) issues.push('less than 12 characters');
  if (!/[a-z]/.test(pw)) issues.push('no lowercase letter');
  if (!/[A-Z]/.test(pw)) issues.push('no uppercase letter');
  if (!/[0-9]/.test(pw)) issues.push('no digit');
  if (!/[^A-Za-z0-9]/.test(pw)) issues.push('no symbol');

  if (issues.length) {
    console.warn(`[SECURITY] ADMIN_PASSWORD is weak: ${issues.join(', ')}.`);
    console.warn('[SECURITY] For production, use: openssl rand -base64 24');
  }
  return { ok: issues.length === 0, issues };
}

module.exports = {
  originCheck,
  isLocked,
  recordLoginFailure,
  clearLoginFailures,
  checkAdminPasswordStrength,
  MAX_FAILED_BEFORE_LOCK,
  LOCK_DURATION_MS,
};
