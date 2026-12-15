const express = require('express');
const multer = require('multer');
const rateLimit = require('express-rate-limit');
const svc = require('../services/apkDistributionService');
const { ApkRelease, DownloadEntitlement, AuditLog } = require('../models/apkModels');
const { requireAdmin } = require('../middleware/adminAuth');  // ← your existing admin check

const router = express.Router();
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 50 * 1024 * 1024 },  // 50 MB
});

// Light rate limit per admin (protect against runaway scripts)
const adminLimiter = rateLimit({ windowMs: 60_000, max: 60 });
router.use(adminLimiter);

router.use(requireAdmin);

// --- upload release ---
router.post('/upload', upload.single('apk'), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'apk file required' });
    const { version, description = '' } = req.body;
    if (!version) return res.status(400).json({ error: 'version required' });

    const release = await svc.uploadApk({
      buffer: req.file.buffer, version, description,
      uploadedBy: req.admin.email, ip: req.ip,
    });
    res.json({
      id: release._id, version: release.version, sha256: release.sha256,
      size: release.size, uploadedAt: release.uploadedAt,
    });
  } catch (e) {
    res.status(400).json({ error: e.message, code: e.code });
  }
});

// --- list releases ---
router.get('/releases', async (_req, res) => {
  const releases = await ApkRelease.find().sort({ uploadedAt: -1 }).lean();
  res.json(releases.map(r => ({
    id: r._id, version: r.version, sha256: r.sha256, size: r.size,
    uploadedAt: r.uploadedAt, isActive: r.isActive,
  })));
});

// --- disable release ---
router.patch('/releases/:id/disable', async (req, res) => {
  const r = await ApkRelease.findByIdAndUpdate(req.params.id, { isActive: false }, { new: true });
  if (!r) return res.status(404).json({ error: 'not found' });
  await AuditLog.create({
    actorEmail: req.admin.email, action: 'release.disable',
    targetType: 'ApkRelease', targetId: r._id,
  });
  res.json({ ok: true });
});

// --- issue entitlement (send email) ---
router.post('/entitlements', async (req, res) => {
  try {
    const { releaseId, recipientEmail } = req.body;
    if (!releaseId || !recipientEmail) return res.status(400).json({ error: 'releaseId and recipientEmail required' });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(recipientEmail)) return res.status(400).json({ error: 'invalid email' });

    const { entitlement } = await svc.issueEntitlement({
      releaseId, recipientEmail, adminEmail: req.admin.email, ip: req.ip,
    });
    res.json({
      id: entitlement._id, recipientEmail: entitlement.recipientEmail,
      status: entitlement.status, expiresAt: entitlement.expiresAt,
    });
  } catch (e) {
    res.status(400).json({ error: e.message, code: e.code });
  }
});

// --- list entitlements ---
router.get('/entitlements', async (req, res) => {
  const q = {};
  if (req.query.status) q.status = req.query.status;
  if (req.query.releaseId) q.releaseId = req.query.releaseId;
  if (req.query.email) q.recipientEmail = req.query.email.toLowerCase();

  const list = await DownloadEntitlement.find(q).sort({ createdAt: -1 }).limit(200).lean();
  res.json(list.map(e => ({
    id: e._id, recipientEmail: e.recipientEmail, releaseId: e.releaseId,
    status: e.status, createdAt: e.createdAt, expiresAt: e.expiresAt,
    downloadedAt: e.downloadedAt, downloadCount: e.downloadCount,
  })));
});

// --- revoke entitlement ---
router.post('/entitlements/:id/revoke', async (req, res) => {
  const e = await DownloadEntitlement.findByIdAndUpdate(req.params.id,
    { $set: { status: 'EXPIRED' } }, { new: true });
  if (!e) return res.status(404).json({ error: 'not found' });
  await AuditLog.create({
    actorEmail: req.admin.email, action: 'entitlement.revoke',
    targetType: 'DownloadEntitlement', targetId: e._id,
  });
  res.json({ ok: true });
});

// --- recent audit log ---
router.get('/audit', async (_req, res) => {
  const logs = await AuditLog.find().sort({ timestamp: -1 }).limit(200).lean();
  res.json(logs);
});

module.exports = router;
