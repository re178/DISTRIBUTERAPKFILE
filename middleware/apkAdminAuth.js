// middleware/apkAdminAuth.js — self-contained admin auth for APK distribution
// Separate from your existing middleware/adminAuth.js so we don't overwrite it.

'use strict';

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
  if (!ADMIN_EMAILS.includes(normalized)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  if (!ADMIN_PASSWORD) {
    return res.status(500).json({ error: 'ADMIN_PASSWORD not configured' });
  }
  if (!password || typeof password !== 'string' || password !== ADMIN_PASSWORD) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  if (!req.session) {
    return res.status(500).json({ error: 'Session middleware not configured' });
  }
  req.session.user = { email: normalized, role: 'admin' };
  return res.json({ ok: true, email: normalized });
}

function adminLogout(req, res) {
  if (!req.session) return res.json({ ok: true });
  req.session.destroy((err) => {
    if (err) {
      console.error('[logout] session destroy failed:', err);
      return res.status(500).json({ error: 'Logout failed' });
    }
    res.clearCookie('jooust.sid');
    return res.json({ ok: true });
  });
}

module.exports = { requireAdmin, adminLogin, adminLogout };
