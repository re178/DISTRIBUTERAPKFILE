const express = require('express');
const rateLimit = require('express-rate-limit');
const svc = require('../services/apkDistributionService');
const { DownloadEvent } = require('../models/apkModels');

const router = express.Router();

// Rate limit — protect from scraping/abuse
const downloadLimiter = rateLimit({
  windowMs: 60_000,
  max: 20,                  // 20 attempts per minute per IP
  standardHeaders: true,
  legacyHeaders: false,
  skipSuccessfulRequests: false,
});

// One-time download endpoint — the URL in the email
router.get('/download/:token', downloadLimiter, async (req, res) => {
  const { token } = req.params;
  const ip = req.ip;
  const ua = (req.get('user-agent') || '').slice(0, 200);

  try {
    const claim = await svc.claimForDownload(token);

    if (!claim.ok) {
      // Log the rejection for the admin to see
      await DownloadEvent.create({
        entitlementId: claim.entitlement?._id,
        releaseId: claim.entitlement?.releaseId,
        eventType: 'REJECTED',
        reason: claim.reason,
        ip, userAgent: ua,
      });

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
