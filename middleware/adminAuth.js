// middleware/adminAuth.js — ONLY if you have nothing existing
module.exports.requireAdmin = (req, res, next) => {
  // Adapt to your existing auth:
  // - express-session: req.session?.user?.role === 'admin'
  // - JWT: verify Bearer token, check role
  // - cookie: verify
  const email = req.session?.user?.email;
  const allowed = (process.env.ADMIN_EMAILS || '').split(',').map(s=>s.trim()).filter(Boolean);
  if (!email || !allowed.includes(email)) return res.status(401).json({ error: 'admin required' });
  req.admin = { email };
  next();
};
