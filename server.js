require('dotenv').config();
const express = require('express');
const path = require('path');
const crypto = require('crypto');
const session = require('express-session');
const {
  sanitizeNewRule,
  sanitizeRuleName,
  sanitizeSearchQuery,
} = require('./lib/sanitize');
const ps = require('./lib/powershell');

const app = express();
const PORT = process.env.PORT || 20005;
const HOST = '127.0.0.1';

// ── Auth configuration ────────────────────────────────────────────────────────
// Set credentials via environment variables, or fall back to defaults.
// IMPORTANT: change these before deploying!
//   FW_USERNAME=myuser FW_PASSWORD=mypassword node server.js
const AUTH_USERNAME = process.env.FW_USERNAME || 'admin';
const AUTH_PASSWORD = process.env.FW_PASSWORD || 'changeme';

// Rate limiting: max 10 failed attempts per IP per window
const RATE_WINDOW_MS = 15 * 60 * 1000; // 15 minutes
const MAX_ATTEMPTS   = 10;
const loginAttempts  = new Map(); // ip -> { count, resetAt }

function checkRateLimit(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry || now > entry.resetAt) {
    loginAttempts.set(ip, { count: 1, resetAt: now + RATE_WINDOW_MS });
    return true; // allowed
  }
  entry.count++;
  if (entry.count > MAX_ATTEMPTS) return false; // blocked
  return true;
}

function recordSuccess(ip) {
  loginAttempts.delete(ip);
}

// Constant-time string comparison to prevent timing attacks
function safeEqual(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) {
    // Still run timingSafeEqual on equal-length buffers to avoid short-circuit
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

// ── Middleware ────────────────────────────────────────────────────────────────
app.use(express.json({ limit: '32kb' }));

// Session middleware
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
app.use(session({
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  name: 'fw_sid',
  cookie: {
    httpOnly: true,
    sameSite: 'strict',
    maxAge: 8 * 60 * 60 * 1000, // 8 hours
  },
}));

// Serve login page without auth
app.get('/login', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'login.html'));
});
app.get('/styles.css', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'styles.css'));
});

// Auth endpoints (no auth guard)
app.post('/auth/login', (req, res) => {
  const ip = req.ip || req.connection.remoteAddress || 'unknown';

  if (!checkRateLimit(ip)) {
    return res.status(429).json({ error: 'Too many failed attempts. Please wait 15 minutes.' });
  }

  const { username, password } = req.body || {};
  const validUser = safeEqual(username || '', AUTH_USERNAME);
  const validPass = safeEqual(password || '', AUTH_PASSWORD);

  if (!validUser || !validPass) {
    return res.status(401).json({ error: 'Invalid username or password.' });
  }

  recordSuccess(ip);
  req.session.regenerate((err) => {
    if (err) return res.status(500).json({ error: 'Session error.' });
    req.session.authenticated = true;
    req.session.loginAt = Date.now();
    res.json({ ok: true });
  });
});

app.post('/auth/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('fw_sid');
    res.json({ ok: true });
  });
});

// ── Auth guard middleware ─────────────────────────────────────────────────────
function requireAuth(req, res, next) {
  if (req.session && req.session.authenticated) {
    return next();
  }
  // API requests get 401; page requests get redirect
  if (req.path.startsWith('/api/')) {
    return res.status(401).json({ error: 'Not authenticated.' });
  }
  res.redirect('/login');
}

// All routes below this require login
app.use(requireAuth);
app.use(express.static(path.join(__dirname, 'public')));

// ── Cache & helpers ───────────────────────────────────────────────────────────
let cachedRules = [];
let cacheTime = 0;
const CACHE_TTL_MS = 5000;

function invalidateCache() {
  cacheTime = 0;
}

async function loadRules(force = false) {
  const now = Date.now();
  if (!force && cacheTime && now - cacheTime < CACHE_TTL_MS) {
    return cachedRules;
  }
  const data = ps.getRules();
  cachedRules = Array.isArray(data) ? data : data ? [data] : [];
  cacheTime = now;
  return cachedRules;
}

function filterRules(rules, query) {
  if (!query) return rules;
  const q = query.toLowerCase();
  return rules.filter((rule) => {
    const name       = (rule.Name      || '').toLowerCase();
    const direction  = (rule.Direction || '').toLowerCase();
    const protocol   = (rule.Protocol  || '').toLowerCase();
    const localPort  = String(rule.LocalPort  || '').toLowerCase();
    const remotePort = String(rule.RemotePort || '').toLowerCase();
    return name.includes(q) || direction.includes(q) || protocol.includes(q)
        || localPort.includes(q) || remotePort.includes(q);
  });
}

function sendError(res, err, fallbackStatus = 500) {
  const status = err.statusCode || fallbackStatus;
  res.status(status).json({ error: err.message || 'An unexpected error occurred' });
}

// ── API routes (all protected) ────────────────────────────────────────────────
app.get('/api/health', (_req, res) => {
  res.json({ ok: true, isAdmin: ps.isAdmin(), host: HOST });
});

app.get('/api/rules', async (_req, res) => {
  try {
    const rules = await loadRules(true);
    res.json({ rules, count: rules.length });
  } catch (err) { sendError(res, err); }
});

app.get('/api/rules/search', async (req, res) => {
  try {
    const query   = sanitizeSearchQuery(req.query.q || '');
    const rules   = await loadRules();
    const filtered = filterRules(rules, query);
    res.json({ rules: filtered, count: filtered.length, query });
  } catch (err) { sendError(res, err, 400); }
});

app.post('/api/rules', async (req, res) => {
  try {
    const rule   = sanitizeNewRule(req.body || {});
    const result = ps.createRule(rule);
    invalidateCache();
    res.status(201).json(result);
  } catch (err) { sendError(res, err, 400); }
});

app.delete('/api/rules/:name', async (req, res) => {
  try {
    const name   = sanitizeRuleName(decodeURIComponent(req.params.name));
    const result = ps.removeRule(name);
    invalidateCache();
    res.json(result);
  } catch (err) { sendError(res, err, 400); }
});

app.patch('/api/rules/:name/toggle', async (req, res) => {
  try {
    const name   = sanitizeRuleName(decodeURIComponent(req.params.name));
    const result = ps.toggleRule(name);
    invalidateCache();
    res.json(result);
  } catch (err) { sendError(res, err, 400); }
});

app.use((_req, res) => {
  res.status(404).json({ error: 'Not found' });
});

// ── Start ─────────────────────────────────────────────────────────────────────
app.listen(PORT, HOST, () => {
  const admin = ps.isAdmin();
  console.log('');
  console.log('  Windows Firewall Manager');
  console.log('  --------------------------');
  console.log(`  URL:      http://${HOST}:${PORT}`);
  console.log(`  Admin:    ${admin ? 'Yes' : 'NO — restart as Administrator'}`);
  console.log(`  Auth:     Login required (user: ${AUTH_USERNAME})`);
  console.log('');
  if (AUTH_PASSWORD === 'changeme') {
    console.log('  ⚠  WARNING: Using default password!');
    console.log('     Set FW_USERNAME and FW_PASSWORD env vars before use.');
    console.log('');
  }
});
