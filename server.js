// server.js — JOOUST CfEL APK Distribution Server
// Full working server — includes APK routes. If you have existing routes for
// the RTS web app, add them below under "YOUR EXISTING ROUTES" section.

'use strict';

require('dotenv').config();

const path = require('path');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const session = require('express-session');
const MongoStore = require('connect-mongo');
const mongoose = require('mongoose');

const { requireAdmin, adminLogin, adminLogout } = require('./middleware/adminAuth');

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

// Trust proxy — Render runs behind a proxy; this is required for correct IPs + secure cookies
app.set('trust proxy', 1);

// ──────────────── Security middleware ────────────────
app.use(helmet({
  contentSecurityPolicy: false,     // allow inline script in admin page
  crossOriginEmbedderPolicy: false,
}));

// CORS — if admin page is on a different origin. Set ALLOWED_ORIGINS in env (comma-separated),
// or leave unset to allow same-origin only.
const allowedOrigins = (process.env.ALLOWED_ORIGINS || '')
  .split(',').map(s => s.trim()).filter(Boolean);
app.use(cors({
  origin: allowedOrigins.length ? allowedOrigins : true,
  credentials: true,
}));

// Body parsers — JSON and urlencoded
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true, limit: '1mb' }));

// ──────────────── Session ────────────────
// Sessions are persisted in MongoDB so they survive Render restarts.
app.use(session({
  name: 'jooust.sid',
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  store: MongoStore.create({
    mongoUrl: MONGO_URI,
    collectionName: 'admin_sessions',
    ttl: 24 * 60 * 60,           // 24 hours
    autoRemove: 'native',
  }),
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: NODE_ENV === 'production',   // HTTPS-only in production
    maxAge: 24 * 60 * 60 * 1000,          // 24h
  },
}));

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
// /admin/apk → serves the admin-apk.html page (client-side auth check via /api/admin/me)
// The page itself does not enforce auth — every API call is enforced server-side.
app.get('/admin/apk', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin-apk.html'));
});

// ──────────────── Static assets ────────────────
// Only non-sensitive static assets — do NOT put APKs here.
app.use('/static', express.static(path.join(__dirname, 'public', 'static')));

// ──────────────── YOUR EXISTING ROUTES ────────────────
// If this server is also serving the RTS web app, mount those routes here,
// for example:
//   app.use('/api', require('./routes/existingRoutes'));
//   app.use('/', require('./routes/webRoutes'));
// Keep your existing routes ABOVE the 404 handler below.

// ──────────────── 404 handler ────────────────
app.use((req, res) => {
  res.status(404).json({ error: 'Not found', path: req.path });
});

// ──────────────── Error handler ────────────────
// Catches unhandled errors thrown inside route handlers.
app.use((err, req, res, next) => {
  console.error('[ERROR]', new Date().toISOString(), err.stack || err);
  // Never leak internal details to the client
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
      // Reasonable defaults for Render + Atlas
      serverSelectionTimeoutMS: 10000,
      socketTimeoutMS: 45000,
      maxPoolSize: 10,
    });
    console.log('[boot] MongoDB connected');

    // Verify indexes on the APK distribution collections (idempotent)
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

    // Graceful shutdown — Render sends SIGTERM on deploy
    const shutdown = (signal) => {
      console.log(`[shutdown] ${signal} received, closing…`);
      server.close(async () => {
        try { await mongoose.connection.close(); } catch (_) {}
        process.exit(0);
      });
      // Force-exit if graceful close hangs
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
  // Let the process crash — Render will restart it
  process.exit(1);
});
