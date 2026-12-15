// middleware/apkAdminAuth.js — admin session auth with brute-force protection
'use strict';

const hardening = require('./securityHardening');
const alerts = require('../services/alertService');

const ADMIN_EMAILS = (process.env.ADMIN_EMAILS || '')
  .split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';

function requireAdmin(req, res, next) {
  const sessionEmail = req.session && req.session.user && req.session.user.email;
  if (sessionEmail && ADMIN_EMAILS.includes(sessionEmail.toLowerCase())) {
    req.admin = { email: sessionEmail.toLowerCase() };
    return next();
  }
  if (process.env.NODE_ENV !== 'production') {
    const devEmail = (req.headers['x-admin-email'] || '').toString().toLowerCase();
    if (devEmail && ADMIN_EMAILS.includes(devEmail)) {
      req.admin = { email: devEmail };
      return next();
    }
  }
  return res.status(401).json({ error: 'Admin authentication required' });
}

function adminLogin(req, res) {
  const { email, password } = req.body || {};
  if (!email || typeof email !== 'string') {
    return res.status(400).json({ error: 'email required' });
  }
  const normalized = email.trim().toLowerCase();

  // ─── Brute-force lockout check (before password check) ───
  if (hardening.isLocked(normalized)) {
    return res.status(429).json({ error: 'Account temporarily locked. Try again later.' });
  }

  // ─── Allowlist check ───
  if (!ADMIN_EMAILS.includes(normalized)) {
    // Generic failure — do not leak whether email exists
    const result = hardening.recordLoginFailure(normalized);
    if (result.locked) {
      alerts.alertFailedLogin({ email: normalized, ip: req.ip, attempts: result.attempts });
    }
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  if (!ADMIN_PASSWORD) {
    return res.status(500).json({ error: 'ADMIN_PASSWORD not configured' });
  }

  // ─── Password check (constant-time-ish via direct compare is fine for a single shared pw) ───
  if (!password || typeof password !== 'string' || password !== ADMIN_PASSWORD) {
    const result = hardening.recordLoginFailure(normalized);
    if (result.locked) {
      alerts.alertFailedLogin({ email: normalized, ip: req.ip, attempts: result.attempts });
      return res.status(429).json({ error: 'Too many failed attempts. Account locked for 1 hour.' });
    }
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  // ─── Success ───
  hardening.clearLoginFailures(normalized);
  if (!req.session) {
    return res.status(500).json({ error: 'Session middleware not configured' });
  }

  // Session regeneration — prevents session fixation
  return req.session.regenerate((err) => {
    if (err) {
      console.error('[login] session regenerate failed:', err);
      return res.status(500).json({ error: 'Login failed' });
    }
    req.session.user = { email: normalized, role: 'admin' };
    req.session.save((saveErr) => {
      if (saveErr) {
        console.error('[login] session save failed:', saveErr);
        return res.status(500).json({ error: 'Login failed' });
      }
      return res.json({ ok: true, email: normalized });
    });
  });
}

function adminLogout(req, res) {
  if (!req.session) return res.json({ ok: true });
  req.session.destroy((err) => {
    if (err) {
      console.error('[logout] session destroy failed:', err);
      return res.status(500).json({ error: 'Logout failed' });
    }
    res.clearCookie('dist.sid');
    return res.json({ ok: true });
  });
}

module.exports = { requireAdmin, adminLogin, adminLogout };
