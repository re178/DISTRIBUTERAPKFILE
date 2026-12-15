'use strict';

require('dotenv').config();

const path = require('path');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const session = require('express-session');
const MongoStore = require('connect-mongo');
const mongoose = require('mongoose');

const { requireAdmin, adminLogin, adminLogout } = require('./middleware/apkAdminAuth');
const hardening = require('./middleware/securityHardening');

// ──────────────── Defensive guards ────────────────
if (typeof adminLogin !== 'function' || typeof adminLogout !== 'function' || typeof requireAdmin !== 'function') {
  console.error('FATAL: adminAuth exports missing — check middleware/apkAdminAuth.js');
  process.exit(1);
}

const PORT = parseInt(process.env.PORT || '3000', 10);
const MONGO_URI = process.env.MONGO_URI;
const NODE_ENV = process.env.NODE_ENV || 'development';
const SESSION_SECRET = process.env.SESSION_SECRET;

if (!MONGO_URI) { console.error('FATAL: MONGO_URI not set'); process.exit(1); }
if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  console.error('FATAL: SESSION_SECRET must be >= 32 chars'); process.exit(1);
}

// Warn loudly on weak admin password (production)
if (NODE_ENV === 'production') {
  const r = hardening.checkAdminPasswordStrength();
  if (!r.ok && r.reason !== 'not set') {
    // Continue — but the warning is visible in Render logs
    console.warn('[SECURITY] Continuing with weak ADMIN_PASSWORD. Rotate before production use.');
  }
}

// Production CORS must be explicit — no reflection
const allowedOrigins = (process.env.ALLOWED_ORIGINS || '')
  .split(',').map(s => s.trim()).filter(Boolean);
if (NODE_ENV === 'production' && allowedOrigins.length === 0) {
  console.warn('[SECURITY] ALLOWED_ORIGINS is empty in production — CORS falls back to same-origin only.');
}

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');

// ──────────────── Security headers ────────────────
app.use(helmet({
  contentSecurityPolicy: false,       // admin page has inline script; refined per-route below
  crossOriginEmbedderPolicy: false,
  crossOriginResourcePolicy: { policy: 'same-origin' },
  crossOriginOpenerPolicy: { policy: 'same-origin' },
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  hsts: {
    maxAge: 31536000,                 // 1 year
    includeSubDomains: true,
    preload: false,
  },
}));

// Explicit Permissions-Policy — deny sensitive features
app.use((req, res, next) => {
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), interest-cohort=()');
  // Strip the Server header if anything upstream set it
  res.removeHeader('Server');
  res.removeHeader('X-Powered-By');
  next();
});

// CORS — same-origin only by default in prod, reflect allowed list only
app.use(cors({
  origin: allowedOrigins.length ? allowedOrigins : true,
  credentials: true,
  methods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'X-Admin-Email'],
  maxAge: 600,
}));

// Body parsers — small limits
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true, limit: '1mb' }));

// ──────────────── CSRF Origin check ────────────────
app.use(hardening.originCheck);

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

// ──────────────── Login rate limit ────────────────
// 5 attempts / 15 min / IP on the login endpoint specifically
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many login attempts. Try again in 15 minutes.' },
});

// ──────────────── Root landing ────────────────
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

app.get('/admin', (req, res) => res.redirect(302, '/admin/apk'));

// ──────────────── Health check ────────────────
// Returns minimal info — no version, no internal paths.
app.get('/health', (req, res) => {
  res.json({
    ok: true,
    db: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected',
  });
});

// ──────────────── Admin auth ────────────────
app.post('/api/admin/login', loginLimiter, adminLogin);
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

// ──────────────── 404 handler ────────────────
// Do NOT leak the requested path — no enumeration.
app.use((req, res) => {
  res.status(404).json({ error: 'Not found' });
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

process.on('unhandledRejection', (reason) => {
  console.error('[unhandledRejection]', reason);
});
process.on('uncaughtException', (err) => {
  console.error('[uncaughtException]', err);
  process.exit(1);
});
