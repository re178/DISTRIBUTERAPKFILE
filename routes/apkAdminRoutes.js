const express = require('express');
const mongoose = require('mongoose');
const multer = require('multer');
const rateLimit = require('express-rate-limit');
const svc = require('../services/apkDistributionService');
const { ApkRelease, DownloadEntitlement, DownloadEvent, AuditLog } = require('../models/apkModels');
const { requireAdmin } = require('../middleware/apkAdminAuth');

const router = express.Router();
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 50 * 1024 * 1024 },
});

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

// --- disable release (soft) ---
router.patch('/releases/:id/disable', async (req, res) => {
  const r = await ApkRelease.findByIdAndUpdate(req.params.id, { isActive: false }, { new: true });
  if (!r) return res.status(404).json({ error: 'not found' });
  await AuditLog.create({
    actorEmail: req.admin.email, action: 'release.disable',
    targetType: 'ApkRelease', targetId: r._id, ip: req.ip,
  });
  res.json({ ok: true });
});

// --- delete release (hard) — also removes GridFS file ---
router.delete('/releases/:id', async (req, res) => {
  const r = await ApkRelease.findByIdAndDelete(req.params.id);
  if (!r) return res.status(404).json({ error: 'not found' });

  // Remove the file from GridFS
  try {
    const bucket = new mongoose.mongo.GridFSBucket(mongoose.connection.db, { bucketName: 'apk_files' });
    await bucket.delete(r.gridFsId);
  } catch (err) {
    console.error('[release.delete] GridFS delete failed:', err.message);
    // Continue — the DB row is gone; orphan GridFS file is harmless
  }

  await AuditLog.create({
    actorEmail: req.admin.email, action: 'release.delete',
    targetType: 'ApkRelease', targetId: r._id,
    metadata: { version: r.version, sha256: r.sha256 }, ip: req.ip,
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
    deviceFingerprint: e.deviceFingerprint || null,
    activatedAt: e.activatedAt || null,
  })));
});

// --- get single entitlement (for edit dialog) ---
router.get('/entitlements/:id', async (req, res) => {
  const e = await DownloadEntitlement.findById(req.params.id).lean();
  if (!e) return res.status(404).json({ error: 'not found' });
  res.json({
    id: e._id, recipientEmail: e.recipientEmail, releaseId: e.releaseId,
    status: e.status, createdAt: e.createdAt, expiresAt: e.expiresAt,
    downloadedAt: e.downloadedAt, downloadedCount: e.downloadCount,
    deviceFingerprint: e.deviceFingerprint || null,
    activatedAt: e.activatedAt || null,
  });
});

// --- edit entitlement (email and/or expiry) ---
router.patch('/entitlements/:id', async (req, res) => {
  const { recipientEmail, expiresAt } = req.body || {};
  const update = {};

  if (recipientEmail !== undefined) {
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(recipientEmail)) {
      return res.status(400).json({ error: 'invalid email' });
    }
    update.recipientEmail = recipientEmail.toLowerCase();
  }
  if (expiresAt !== undefined) {
    const d = new Date(expiresAt);
    if (isNaN(d.getTime())) return res.status(400).json({ error: 'invalid expiresAt' });
    update.expiresAt = d;
  }
  if (!Object.keys(update).length) return res.status(400).json({ error: 'nothing to update' });

  const e = await DownloadEntitlement.findByIdAndUpdate(
    req.params.id, { $set: update }, { new: true }
  );
  if (!e) return res.status(404).json({ error: 'not found' });

  await AuditLog.create({
    actorEmail: req.admin.email, action: 'entitlement.edit',
    targetType: 'DownloadEntitlement', targetId: e._id,
    metadata: update, ip: req.ip,
  });
  res.json({ ok: true });
});

// --- revoke entitlement (soft) ---
router.post('/entitlements/:id/revoke', async (req, res) => {
  const e = await DownloadEntitlement.findByIdAndUpdate(req.params.id,
    { $set: { status: 'EXPIRED' } }, { new: true });
  if (!e) return res.status(404).json({ error: 'not found' });
  await AuditLog.create({
    actorEmail: req.admin.email, action: 'entitlement.revoke',
    targetType: 'DownloadEntitlement', targetId: e._id, ip: req.ip,
  });
  res.json({ ok: true });
});

// --- delete entitlement (hard) ---
router.delete('/entitlements/:id', async (req, res) => {
  const e = await DownloadEntitlement.findByIdAndDelete(req.params.id);
  if (!e) return res.status(404).json({ error: 'not found' });
  await AuditLog.create({
    actorEmail: req.admin.email, action: 'entitlement.delete',
    targetType: 'DownloadEntitlement', targetId: e._id,
    metadata: { recipientEmail: e.recipientEmail, status: e.status }, ip: req.ip,
  });
  res.json({ ok: true });
});

// --- events for one entitlement ---
router.get('/entitlements/:id/events', async (req, res) => {
  const events = await DownloadEvent.find({ entitlementId: req.params.id })
    .sort({ timestamp: -1 }).limit(50).lean();
  res.json(events.map(ev => ({
    id: ev._id, eventType: ev.eventType, reason: ev.reason || null,
    ip: ev.ip || null, userAgent: ev.userAgent || null,
    bytesSent: ev.bytesSent || 0,
    timestamp: ev.timestamp,
  })));
});

// --- recent audit log ---
router.get('/audit', async (_req, res) => {
  const logs = await AuditLog.find().sort({ timestamp: -1 }).limit(200).lean();
  res.json(logs);
});

module.exports = router;
