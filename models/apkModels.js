const mongoose = require('mongoose');
const { Schema } = mongoose;

// ---------- apk_releases ----------
const ApkReleaseSchema = new Schema({
  version:     { type: String, required: true, trim: true },
  description: { type: String, default: '' },
  sha256:      { type: String, required: true, index: true },
  size:        { type: Number, required: true },
  gridFsId:    { type: Schema.Types.ObjectId, required: true },
  uploadedBy:  { type: String, required: true },
  uploadedAt:  { type: Date, default: Date.now },
  isActive:    { type: Boolean, default: true },
}, { collection: 'apk_releases' });

// ---------- download_entitlements ----------
const EntitlementSchema = new Schema({
  recipientEmail: { type: String, required: true, lowercase: true, index: true },
  releaseId:      { type: Schema.Types.ObjectId, ref: 'ApkRelease', required: true },
  tokenHash:      { type: String, required: true, unique: true, index: true },
  activationCodeHash: { type: String, unique: true, sparse: true, index: true },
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
  startedAt:      { type: Date, default: null },
  downloadedAt:   { type: Date, default: null },
  bytesSent:      { type: Number, default: 0 },
  issuedBy:       { type: String, required: true },
  deviceFingerprint: { type: String, default: null, index: true },
  deviceClaimedAt:   { type: Date, default: null },
  activatedAt:       { type: Date, default: null },
}, { collection: 'download_entitlements' });

EntitlementSchema.index(
  { recipientEmail: 1, releaseId: 1, status: 1 },
  { partialFilterExpression: { status: { $in: ['PENDING','DOWNLOADING','USED'] } } }
);

// ---------- download_events ----------
const DownloadEventSchema = new Schema({
  entitlementId: { type: Schema.Types.ObjectId, ref: 'DownloadEntitlement', index: true },
  releaseId:     { type: Schema.Types.ObjectId, ref: 'ApkRelease', index: true },
  eventType:     { type: String, enum: ['REQUEST','STARTED','COMPLETED','FAILED','REJECTED','ACTIVATED'], required: true },
  ip:            { type: String },
  userAgent:     { type: String },
  reason:        { type: String },
  bytesSent:     { type: Number, default: 0 },
  timestamp:     { type: Date, default: Date.now, index: true },
}, { collection: 'download_events' });

// ---------- distribution_audit_logs ----------
const AuditLogSchema = new Schema({
  actorEmail:   { type: String, required: true },
  action:       { type: String, required: true },
  targetType:   { type: String, required: true },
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
