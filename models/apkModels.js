const mongoose = require('mongoose');
const { Schema } = mongoose;

// ---------- apk_releases ----------
const ApkReleaseSchema = new Schema({
  version:     { type: String, required: true, trim: true },
  description: { type: String, default: '' },
  sha256:      { type: String, required: true, index: true },
  size:        { type: Number, required: true },
  gridFsId:    { type: Schema.Types.ObjectId, required: true },   // the APK file in GridFS
  uploadedBy:  { type: String, required: true },
  uploadedAt:  { type: Date, default: Date.now },
  isActive:    { type: Boolean, default: true },
}, { collection: 'apk_releases' });

// ---------- download_entitlements ----------
const EntitlementSchema = new Schema({
  recipientEmail: { type: String, required: true, lowercase: true, index: true },
  releaseId:      { type: Schema.Types.ObjectId, ref: 'ApkRelease', required: true },
  tokenHash:      { type: String, required: true, unique: true, index: true },  // SHA-256(token)
  status: {
    type: String,
    enum: ['PENDING','DOWNLOADING','USED','EXPIRED','FAILED'],
    default: 'PENDING',
    index: true,
  },
  downloadCount:  { type: Number, default: 0 },
  maxDownloads:   { type: Number, default: 1 },
  createdAt:      { type: Date, default: Date.now },
  expiresAt:      { type: Date, required: true },
  startedAt:      { type: Date, default: null },   // when DOWNLOADING started
  downloadedAt:   { type: Date, default: null },   // when USED
  bytesSent:      { type: Number, default: 0 },
  issuedBy:       { type: String, required: true },  // admin email
}, { collection: 'download_entitlements' });

// Prevent duplicate active entitlement for same (email, release)
EntitlementSchema.index(
  { recipientEmail: 1, releaseId: 1, status: 1 },
  { partialFilterExpression: { status: { $in: ['PENDING','DOWNLOADING','USED'] } } }
);

// ---------- download_events ----------
const DownloadEventSchema = new Schema({
  entitlementId: { type: Schema.Types.ObjectId, ref: 'DownloadEntitlement', index: true },
  releaseId:     { type: Schema.Types.ObjectId, ref: 'ApkRelease', index: true },
  eventType:     { type: String, enum: ['REQUEST','STARTED','COMPLETED','FAILED','REJECTED'], required: true },
  ip:            { type: String },
  userAgent:     { type: String },
  reason:        { type: String },     // for REJECTED: 'already_used', 'expired', 'not_found'
  bytesSent:     { type: Number, default: 0 },
  timestamp:     { type: Date, default: Date.now, index: true },
}, { collection: 'download_events' });

// ---------- distribution_audit_logs ----------
const AuditLogSchema = new Schema({
  actorEmail:   { type: String, required: true },
  action:       { type: String, required: true },   // 'apk.upload', 'entitlement.issue', 'release.disable', …
  targetType:   { type: String, required: true },   // 'ApkRelease', 'DownloadEntitlement'
  targetId:     { type: Schema.Types.ObjectId },
  metadata:     { type: Schema.Types.Mixed, default: {} },
  ip:           { type: String },
  timestamp:    { type: Date, default: Date.now, index: true },
}, { collection: 'distribution_audit_logs' });

module.exports = {
  ApkRelease:          mongoose.model('ApkRelease', ApkReleaseSchema),
  DownloadEntitlement: mongoose.model('DownloadEntitlement', EntitlementSchema),
  DownloadEvent:       mongoose.model('DownloadEvent', DownloadEventSchema),
  AuditLog:            mongoose.model('AuditLog', AuditLogSchema),
};
