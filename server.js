'use strict';

require('dotenv').config();

const path = require('path');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const session = require('express-session');
const MongoStore = require('connect-mongo');
const mongoose = require('mongoose');

const { requireAdmin, adminLogin, adminLogout } = require('./middleware/apkAdminAuth');

// ──────────────── Defensive guards ────────────────
if (typeof adminLogin !== 'function') {
  console.error('FATAL: adminLogin is not a function — check middleware/apkAdminAuth.js exports');
  process.exit(1);
}
if (typeof adminLogout !== 'function') {
  console.error('FATAL: adminLogout is not a function — check middleware/apkAdminAuth.js exports');
  process.exit(1);
}
if (typeof requireAdmin !== 'function') {
  console.error('FATAL: requireAdmin is not a function — check middleware/apkAdminAuth.js exports');
  process.exit(1);
}

// ──────────────── Config ────────────────
const PORT = parseInt(process.env.PORT || '3000', 10);
const MONGO_URI = process.env.MONGO_URI;
const NODE_ENV = process.env.NODE_ENV || 'development';
const SESSION_SECRET = process.env.SESSION_SECRET;

if (!MONGO_URI) {
  console.error('FATAL: MONGO_URI is not set. Set it in .env or Render env.');
  process.exit(1);
}
if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  console.error('FATAL: SESSION_SECRET must be at least 32 chars. Generate: openssl rand -hex 32');
  process.exit(1);
}

// ──────────────── Express app ────────────────
const app = express();
app.set('trust proxy', 1);

// ──────────────── Security middleware ────────────────
app.use(helmet({
  contentSecurityPolicy: false,
  crossOriginEmbedderPolicy: false,
}));

const allowedOrigins = (process.env.ALLOWED_ORIGINS || '')
  .split(',').map(s => s.trim()).filter(Boolean);
app.use(cors({
  origin: allowedOrigins.length ? allowedOrigins : true,
  credentials: true,
}));

app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true, limit: '1mb' }));

// ──────────────── Session ────────────────
app.use(session({
  name: 'dist.sid',
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  store: MongoStore.create({
    mongoUrl: MONGO_URI,
    collectionName: 'admin_sessions',
    ttl: 24 * 60 * 60,
    autoRemove: 'native',
  }),
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: NODE_ENV === 'production',
    maxAge: 24 * 60 * 60 * 1000,
  },
}));

// ──────────────── Root landing page ────────────────
app.get('/', (req, res) => {
  res.status(200).type('html').send(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Distributor Software — Secure APK Distribution</title>
<style>
  * { box-sizing: border-box; }
  body { font-family: system-ui, Arial, sans-serif; margin: 0; background: #f4f6fa; color: #111;
         min-height: 100vh; display: flex; align-items: center; justify-content: center; }
  .card { background: #fff; border: 1px solid #dde3ee; border-radius: 10px; padding: 40px 44px;
          max-width: 560px; box-shadow: 0 6px 24px rgba(26,58,108,.08); }
  h1 { color: #1a3a6c; margin: 0 0 8px; font-size: 22px; }
  .sub { color: #5a6a85; font-size: 14px; margin-bottom: 28px; }
  p { line-height: 1.55; margin: 10px 0; }
  .btn { display: inline-block; background: #1a3a6c; color: #fff; padding: 12px 22px;
         border-radius: 6px; text-decoration: none; font-weight: bold; margin-top: 18px; }
  .btn:hover { background: #14305a; }
  .note { font-size: 12px; color: #888; margin-top: 22px; }
</style>
</head>
<body>
  <div class="card">
    <h1>Distributor Software</h1>
    <div class="sub">Secure APK Distribution Portal</div>
    <p>If you received a download link by email, please use that link.</p>
    <p>Each download link is <strong>single-use</strong> and tied to your recipient email.</p>
    <a class="btn" href="/admin/apk">Admin Panel →</a>
    <div class="note">Authorized administrators only.</div>
  </div>
</body>
</html>`);
});

// Convenience shortcut: /admin → /admin/apk
app.get('/admin', (req, res) => res.redirect(302, '/admin/apk'));

// ──────────────── Health check ────────────────
app.get('/health', (req, res) => {
  res.json({
    ok: true,
    db: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected',
    uptime: process.uptime(),
    env: NODE_ENV,
  });
});

// ──────────────── Admin auth routes ────────────────
app.post('/api/admin/login', adminLogin);
app.post('/api/admin/logout', adminLogout);
app.get('/api/admin/me', requireAdmin, (req, res) => {
  res.json({ ok: true, email: req.admin.email });
});

// ──────────────── APK Distribution routes ────────────────
app.use('/api/admin/apk', require('./routes/apkAdminRoutes'));
app.use('/api/apk', require('./routes/apkDownloadRoutes'));

// ──────────────── Admin page ────────────────
app.get('/admin/apk', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin-apk.html'));
});

// ──────────────── Static assets ────────────────
app.use('/static', express.static(path.join(__dirname, 'public', 'static')));

// ──────────────── YOUR EXISTING ROUTES ────────────────

// ──────────────── 404 handler ────────────────
app.use((req, res) => {
  res.status(404).json({ error: 'Not found', path: req.path });
});

// ──────────────── Error handler ────────────────
app.use((err, req, res, next) => {
  console.error('[ERROR]', new Date().toISOString(), err.stack || err);
  if (res.headersSent) return next(err);
  const status = err.status || 500;
  res.status(status).json({
    error: NODE_ENV === 'production' ? 'Server error' : err.message,
  });
});

// ──────────────── Startup ────────────────
async function start() {
  try {
    console.log('[boot] connecting to MongoDB…');
    await mongoose.connect(MONGO_URI, {
      serverSelectionTimeoutMS: 10000,
      socketTimeoutMS: 45000,
      maxPoolSize: 10,
    });
    console.log('[boot] MongoDB connected');

    const { ApkRelease, DownloadEntitlement, DownloadEvent, AuditLog } =
      require('./models/apkModels');
    await Promise.all([
      ApkRelease.init(),
      DownloadEntitlement.init(),
      DownloadEvent.init(),
      AuditLog.init(),
    ]);
    console.log('[boot] APK distribution indexes ensured');

    const server = app.listen(PORT, () => {
      console.log(`[boot] server listening on port ${PORT} (${NODE_ENV})`);
      console.log(`[boot] admin page: http://localhost:${PORT}/admin/apk`);
      console.log(`[boot] health:     http://localhost:${PORT}/health`);
    });

    const shutdown = (signal) => {
      console.log(`[shutdown] ${signal} received, closing…`);
      server.close(async () => {
        try { await mongoose.connection.close(); } catch (_) {}
        process.exit(0);
      });
      setTimeout(() => process.exit(1), 10000).unref();
    };
    process.on('SIGTERM', () => shutdown('SIGTERM'));
    process.on('SIGINT', () => shutdown('SIGINT'));

  } catch (err) {
    console.error('[boot] failed to start:', err);
    process.exit(1);
  }
}

start();

// ──────────────── Safety nets ────────────────
process.on('unhandledRejection', (reason) => {
  console.error('[unhandledRejection]', reason);
});
process.on('uncaughtException', (err) => {
  console.error('[uncaughtException]', err);
  process.exit(1);
});
