// services/alertService.js — admin security alerts via Brevo
// Sends to every address in ADMIN_EMAILS. Failures are logged, never thrown
// (so they never break the caller's path).

'use strict';

const ADMIN_EMAILS = (process.env.ADMIN_EMAILS || '')
  .split(',').map(s => s.trim()).filter(Boolean);

// Throttle identical alerts so an attacker can't flood admin inbox
const ALERT_COOLDOWN_MS = 60 * 1000;
const lastAlertAt = new Map();

function escapeHtml(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

async function sendAlert({ subject, body, severity = 'warn', key }) {
  if (!ADMIN_EMAILS.length) return;
  if (!process.env.BREVO_API_KEY || !process.env.BREVO_SENDER_EMAIL) return;

  // Cooldown per key — same event type can't spam more than 1/min
  const now = Date.now();
  if (key) {
    const prev = lastAlertAt.get(key) || 0;
    if (now - prev < ALERT_COOLDOWN_MS) return;
    lastAlertAt.set(key, now);
  }

  const color = severity === 'critical' ? '#b00020'
              : severity === 'info'     ? '#1a3a6c'
              : '#7a5a00';

  const html = `
  <div style="font-family:Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px">
    <div style="border-left:4px solid ${color};padding-left:12px;margin-bottom:16px">
      <div style="font-size:12px;color:#888;text-transform:uppercase">${escapeHtml(severity)}</div>
      <div style="font-size:16px;color:${color};font-weight:bold">${escapeHtml(subject)}</div>
    </div>
    <div style="font-size:14px;color:#333;line-height:1.55">${body}</div>
    <hr style="border:none;border-top:1px solid #ddd;margin:20px 0">
    <div style="font-size:11px;color:#888">
      Distributor Software · Admin Security Alert · ${new Date().toISOString()}
    </div>
  </div>`;

  try {
    const resp = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: {
        'api-key': process.env.BREVO_API_KEY,
        'Content-Type': 'application/json',
        'Accept': 'application/json',
      },
      body: JSON.stringify({
        sender: {
          name: process.env.BREVO_SENDER_NAME || 'Distributor Software',
          email: process.env.BREVO_SENDER_EMAIL,
        },
        to: ADMIN_EMAILS.map(email => ({ email })),
        subject: `[Security] ${subject}`,
        htmlContent: html,
      }),
    });
    if (!resp.ok) {
      const t = await resp.text();
      console.error('[alert] Brevo send failed:', resp.status, t);
    }
  } catch (err) {
    console.error('[alert] error:', err.message);
  }
}

// ─── Convenience wrappers ───

function alertFailedLogin({ email, ip, attempts }) {
  return sendAlert({
    severity: 'critical',
    subject: 'Multiple failed admin logins — account locked',
    key: `login-lock:${email}`,
    body: `
      <p>Account <strong>${escapeHtml(email)}</strong> was locked after <strong>${attempts}</strong> failed login attempts.</p>
      <p><strong>IP:</strong> ${escapeHtml(ip)}</p>
      <p>The account is locked for 1 hour. If this wasn't you, rotate <code>ADMIN_PASSWORD</code> immediately.</p>`,
  });
}

function alertActivationMismatch({ email, ip, codePrefix }) {
  return sendAlert({
    severity: 'critical',
    subject: 'Activation code used from a different device — rejected',
    key: `activation-mismatch:${codePrefix}`,
    body: `
      <p>Someone tried to activate an entitlement that is already bound to another device.</p>
      <p><strong>Entitlement email:</strong> ${escapeHtml(email || '—')}</p>
      <p><strong>Code prefix:</strong> <code>${escapeHtml(codePrefix)}…</code></p>
      <p><strong>Attacker IP:</strong> ${escapeHtml(ip)}</p>
      <p>This likely means the APK or activation code was shared. If you expected it, no action. Otherwise:</p>
      <ul>
        <li>Revoke the entitlement in the dashboard</li>
        <li>Issue a fresh one to the legitimate recipient</li>
      </ul>`,
  });
}

function alertInvalidCodeFlood({ ip, count }) {
  return sendAlert({
    severity: 'warn',
    subject: 'Repeated invalid activation code attempts',
    key: `invalid-code:${ip}`,
    body: `
      <p>IP <strong>${escapeHtml(ip)}</strong> sent <strong>${count}</strong> invalid activation codes in the last minute.</p>
      <p>This may be a scan or a brute-force. Rate-limit is already enforced (10/min).</p>`,
  });
}

function alertDownloadRejected({ ip, reason, email }) {
  return sendAlert({
    severity: 'warn',
    subject: 'Download rejected — possible leaked link',
    key: `dl-reject:${reason}:${ip}`,
    body: `
      <p>A download link was requested and rejected.</p>
      <p><strong>Reason:</strong> ${escapeHtml(reason)}</p>
      <p><strong>Entitlement email:</strong> ${escapeHtml(email || '—')}</p>
      <p><strong>IP:</strong> ${escapeHtml(ip)}</p>
      <p>Repeated rejections on the same link suggest the recipient forwarded the email. The link is already dead — but consider reissuing to the legitimate recipient.</p>`,
  });
}

module.exports = {
  sendAlert,
  alertFailedLogin,
  alertActivationMismatch,
  alertInvalidCodeFlood,
  alertDownloadRejected,
};
