const express = require('express');
const rateLimit = require('express-rate-limit');
const svc = require('../services/apkDistributionService');
const alerts = require('../services/alertService');
const { DownloadEvent } = require('../models/apkModels');

const router = express.Router();

const downloadLimiter = rateLimit({
  windowMs: 60_000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  skipSuccessfulRequests: false,
});

const activationLimiter = rateLimit({
  windowMs: 60_000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
});

// Per-IP tracking of invalid activation attempts (rolling 60s window)
const invalidCodeTracking = new Map();
const INVALID_WINDOW_MS = 60_000;
const INVALID_THRESHOLD = 5;

function bumpInvalidCode(ip) {
  const now = Date.now();
  let rec = invalidCodeTracking.get(ip);
  if (!rec || now - rec.firstAt > INVALID_WINDOW_MS) {
    rec = { count: 0, firstAt: now };
    invalidCodeTracking.set(ip, rec);
  }
  rec.count += 1;
  return rec.count;
}

// Periodic cleanup of the tracking map (every 5 min)
setInterval(() => {
  const cutoff = Date.now() - INVALID_WINDOW_MS;
  for (const [ip, rec] of invalidCodeTracking.entries()) {
    if (rec.firstAt < cutoff) invalidCodeTracking.delete(ip);
  }
}, 5 * 60_000).unref();

// ─── one-time download endpoint ───
router.get('/download/:token', downloadLimiter, async (req, res) => {
  const { token } = req.params;
  const ip = req.ip;
  const ua = (req.get('user-agent') || '').slice(0, 200);

  try {
    const claim = await svc.claimForDownload(token);

    if (!claim.ok) {
      await DownloadEvent.create({
        entitlementId: claim.entitlement?._id,
        releaseId: claim.entitlement?.releaseId,
        eventType: 'REJECTED',
        reason: claim.reason,
        ip, userAgent: ua,
      });

      // Alert admin on link re-use / expiry — implies the link may be leaked
      if (claim.reason === 'already_used' || claim.reason === 'expired') {
        alerts.alertDownloadRejected({
          ip,
          reason: claim.reason,
          email: claim.entitlement?.recipientEmail || null,
        }).catch(() => {});
      }

      return sendPlainError(res, claim.reason);
    }

    const ent = claim.entitlement;
    await DownloadEvent.create({
      entitlementId: ent._id, releaseId: ent.releaseId,
      eventType: 'STARTED', ip, userAgent: ua,
    });

    let bytesSent = 0;
    try {
      bytesSent = await svc.streamApkToResponse(ent, res, req);
    } catch (streamErr) {
      await svc.markFailed(ent, streamErr.message);
      if (!res.headersSent) sendPlainError(res, 'stream_failed');
      return;
    }

    await svc.markUsed(ent, bytesSent);
  } catch (err) {
    console.error('download error', err);
    if (!res.headersSent) res.status(500).send('Server error');
  }
});

// ─── activation endpoint ───
router.post('/activate', activationLimiter, async (req, res) => {
  const { code, deviceFingerprint } = req.body || {};
  if (!code || typeof code !== 'string') {
    return res.status(400).json({ ok: false, error: 'activation code required' });
  }
  if (!deviceFingerprint || typeof deviceFingerprint !== 'string') {
    return res.status(400).json({ ok: false, error: 'device fingerprint required' });
  }

  try {
    const result = await svc.claimActivation(code, deviceFingerprint);

    if (!result.ok) {
      // ── Alert cases ──
      if (result.reason === 'already_bound') {
        // Somebody's trying to activate a code that's already bound → APK/code was shared
        alerts.alertActivationMismatch({
          email: result.entitlement?.recipientEmail || null,
          ip: req.ip,
          codePrefix: String(code).toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 4),
        }).catch(() => {});
      } else if (result.reason === 'not_found') {
        // Possible invalid-code flood
        const count = bumpInvalidCode(req.ip);
        if (count >= INVALID_THRESHOLD) {
          alerts.alertInvalidCodeFlood({ ip: req.ip, count }).catch(() => {});
        }
      }

      const map = {
        not_found:     { status: 404, msg: 'Invalid activation code.' },
        already_bound: { status: 409, msg: 'This activation code has already been used on another device.' },
      };
      const m = map[result.reason] || { status: 400, msg: 'Activation failed.' };
      return res.status(m.status).json({ ok: false, error: m.msg });
    }

    return res.json({ ok: true, alreadyBound: !!result.alreadyBound });
  } catch (err) {
    console.error('activate error', err);
    return res.status(500).json({ ok: false, error: 'Server error' });
  }
});

function sendPlainError(res, reason) {
  const map = {
    not_found:    { code: 404, msg: 'This download link is not valid.' },
    already_used: { code: 410, msg: 'This download link has already been used. Contact the distributor.' },
    expired:      { code: 410, msg: 'This download link has expired. Contact the distributor.' },
    in_progress:  { code: 409, msg: 'A download is already in progress.' },
    stream_failed:{ code: 500, msg: 'Download failed. Please try again or contact the distributor.' },
  };
  const { code, msg } = map[reason] || { code: 400, msg: 'Download unavailable.' };
  res.status(code).set('Content-Type', 'text/plain; charset=utf-8').send(msg);
}

module.exports = router;
