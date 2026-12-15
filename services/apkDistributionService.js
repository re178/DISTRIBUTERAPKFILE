const crypto = require('crypto');
const mongoose = require('mongoose');
const { Readable } = require('stream');
const { ApkRelease, DownloadEntitlement, DownloadEvent, AuditLog } = require('../models/apkModels');

// ---------- constants ----------
const TOKEN_TTL_HOURS = parseInt(process.env.DOWNLOAD_TOKEN_TTL_HOURS || '168', 10);
const DOWNLOADING_STALE_MINUTES = 10;

// ---------- helpers ----------
function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function generateToken() {
  // 32 bytes = 256 bits; base64url is URL-safe and short-ish
  return crypto.randomBytes(32).toString('base64url');
}

function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function getGridFsBucket() {
  // mongoose.connection.db is the native Mongo db
  return new mongoose.mongo.GridFSBucket(mongoose.connection.db, { bucketName: 'apk_files' });
}

// ---------- upload release ----------
async function uploadApk({ buffer, version, description, uploadedBy, ip }) {
  // 1. Validate file magic bytes: PK\x03\x04 (ZIP-based, all APKs)
  if (buffer.length < 4 || buffer.readUInt32BE(0) !== 0x504B0304) {
    const err = new Error('File is not a valid APK (missing ZIP magic header)');
    err.code = 'INVALID_APK'; throw err;
  }
  // 2. Compute checksum BEFORE storing
  const sha = sha256(buffer);
  const size = buffer.length;

  // 3. Store the file in GridFS
  const bucket = getGridFsBucket();
  const gridFsId = await new Promise((resolve, reject) => {
    const uploadStream = bucket.openUploadStream(`release-${version}-${Date.now()}.apk`, {
      metadata: { sha256: sha, version, uploadedBy },
    });
    Readable.from(buffer).pipe(uploadStream)
      .on('error', reject)
      .on('finish', () => resolve(uploadStream.id));
  });

  // 4. Save release record
  const release = await ApkRelease.create({
    version, description, sha256: sha, size, gridFsId,
    uploadedBy, isActive: true,
  });

  await AuditLog.create({
    actorEmail: uploadedBy, action: 'apk.upload',
    targetType: 'ApkRelease', targetId: release._id,
    metadata: { version, sha256: sha, size }, ip,
  });

  return release;
}

// ---------- issue entitlement + send email ----------
async function issueEntitlement({ releaseId, recipientEmail, adminEmail, ip }) {
  const release = await ApkRelease.findById(releaseId);
  if (!release || !release.isActive) {
    const err = new Error('Release not found or inactive'); err.code = 'RELEASE_INACTIVE'; throw err;
  }

  const token = generateToken();
  const tokenHash = hashToken(token);
  const expiresAt = new Date(Date.now() + TOKEN_TTL_HOURS * 3600 * 1000);

  const entitlement = await DownloadEntitlement.create({
    recipientEmail: recipientEmail.toLowerCase(),
    releaseId, tokenHash, status: 'PENDING',
    expiresAt, issuedBy: adminEmail,
  });

  // Compose link — the token is only ever in the email and URL
  const downloadUrl = `${process.env.BASE_URL}/api/apk/download/${token}`;

  // Email via Brevo (see emailService below)
  await sendBrevoEmail({
    to: recipientEmail,
    subject: 'Your JOOUST Demonstration Application Is Ready',
    htmlContent: buildEmailHtml(downloadUrl, release.version),
  });

  await AuditLog.create({
    actorEmail: adminEmail, action: 'entitlement.issue',
    targetType: 'DownloadEntitlement', targetId: entitlement._id,
    metadata: { recipientEmail, releaseId, version: release.version, expiresAt }, ip,
  });

  return { entitlement, downloadUrl };
}

// ---------- Brevo email ----------
async function sendBrevoEmail({ to, subject, htmlContent }) {
  const resp = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: {
      'api-key': process.env.BREVO_API_KEY,
      'Content-Type': 'application/json',
      'Accept': 'application/json',
    },
    body: JSON.stringify({
      sender: {
        name: process.env.BREVO_SENDER_NAME || 'JOOUST CfEL',
        email: process.env.BREVO_SENDER_EMAIL,
      },
      to: [{ email: to }],
      subject,
      htmlContent,
    }),
  });
  if (!resp.ok) {
    const t = await resp.text();
    throw new Error(`Brevo send failed: ${resp.status} ${t}`);
  }
}

function buildEmailHtml(downloadUrl, version) {
  // Keep it plain, one button, no raw URL visible
  return `
  <div style="font-family:Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px">
    <h2 style="color:#1a3a6c">JOOUST CfEL — Demonstration Application</h2>
    <p>Your JOOUST Safe Exam demonstration build (version ${version}) is ready for download.</p>
    <p>This link is valid for <strong>one download</strong> and expires in 7 days.</p>
    <p style="margin:28px 0">
      <a href="${downloadUrl}"
         style="background:#1a3a6c;color:#fff;padding:14px 24px;text-decoration:none;border-radius:6px;font-weight:bold">
         DOWNLOAD JOOUST DEMO APK
      </a>
    </p>
    <p style="font-size:12px;color:#666">
      If the button does not work, contact CfEL — do not forward this email.
    </p>
  </div>`;
}

// ---------- ATOMIC: claim entitlement for download ----------
// Returns { ok, entitlement, reason }
async function claimForDownload(token) {
  const tokenHash = hashToken(token);
  const now = new Date();

  // First: check exists (for better error messages)
  const found = await DownloadEntitlement.findOne({ tokenHash });
  if (!found) return { ok: false, reason: 'not_found' };
  if (found.status === 'USED') return { ok: false, reason: 'already_used', entitlement: found };
  if (found.status === 'EXPIRED') return { ok: false, reason: 'expired', entitlement: found };
  if (found.expiresAt < now && found.status === 'PENDING') {
    await DownloadEntitlement.updateOne({ _id: found._id }, { $set: { status: 'EXPIRED' } });
    return { ok: false, reason: 'expired', entitlement: found };
  }
  if (found.status === 'DOWNLOADING') {
    // Check stale (crashed server / abandoned download)
    const staleCutoff = new Date(Date.now() - DOWNLOADING_STALE_MINUTES * 60000);
    if (found.startedAt && found.startedAt < staleCutoff) {
      // Allow re-claim — previous attempt died
      // fall through to atomic update
    } else {
      return { ok: false, reason: 'in_progress', entitlement: found };
    }
  }

  // ATOMIC: only one request can flip PENDING→DOWNLOADING
  const claimed = await DownloadEntitlement.findOneAndUpdate(
    { tokenHash, status: { $in: ['PENDING'] }, expiresAt: { $gt: now } },
    { $set: { status: 'DOWNLOADING', startedAt: now, downloadCount: found.downloadCount + 1 } },
    { new: true }
  );
  if (!claimed) {
    // Lost the race
    return { ok: false, reason: 'already_used' };
  }
  return { ok: true, entitlement: claimed };
}

// ---------- stream APK to response ----------
async function streamApkToResponse(entitlement, res, req) {
  const release = await ApkRelease.findById(entitlement.releaseId);
  if (!release) throw new Error('Release disappeared');

  const bucket = getGridFsBucket();
  const downloadStream = bucket.openDownloadStream(release.gridFsId);

  // Headers — direct download, no browser preview
  res.setHeader('Content-Type', 'application/vnd.android.package-archive');
  res.setHeader('Content-Disposition', `attachment; filename="JOOUST-Demo-${release.version}.apk"`);
  res.setHeader('Content-Length', String(release.size));
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');

  let bytesSent = 0;
  downloadStream.on('data', (c) => { bytesSent += c.length; });

  await new Promise((resolve, reject) => {
    downloadStream.on('error', reject);
    res.on('finish', resolve);
    res.on('close', () => {
      if (!res.writableEnded) reject(new Error('client aborted'));
    });
    downloadStream.pipe(res);
  });

  return bytesSent;
}

// ---------- finalize success ----------
async function markUsed(entitlement, bytesSent) {
  await DownloadEntitlement.updateOne(
    { _id: entitlement._id, status: 'DOWNLOADING' },
    { $set: { status: 'USED', downloadedAt: new Date(), bytesSent } }
  );
  await DownloadEvent.create({
    entitlementId: entitlement._id, releaseId: entitlement.releaseId,
    eventType: 'COMPLETED', bytesSent,
  });
}

// ---------- finalize failure ----------
async function markFailed(entitlement, reason) {
  await DownloadEntitlement.updateOne(
    { _id: entitlement._id, status: 'DOWNLOADING' },
    { $set: { status: 'FAILED' } }
  );
  await DownloadEvent.create({
    entitlementId: entitlement._id, releaseId: entitlement.releaseId,
    eventType: 'FAILED', reason,
  });
}

module.exports = {
  uploadApk, issueEntitlement, claimForDownload,
  streamApkToResponse, markUsed, markFailed,
  hashToken,
};
