// ================================================================
//  PARU PARU — Streaming Server v3.0
//  Copyright © 2024 Purtunatu (wanito). All rights reserved.
//  Anti-DDoS + Anti-Deface + Anti-Inspect + Session Protection
// ================================================================
'use strict';

const express      = require('express');
const path         = require('path');
const fs           = require('fs');
const crypto       = require('crypto');
const helmet       = require('helmet');
const rateLimit    = require('express-rate-limit');
const cookieParser = require('cookie-parser');

const app  = express();
const PORT = process.env.PORT || 3000;

app.set('trust proxy', 1);
app.disable('x-powered-by');

// ================================================================
// 1. SECURITY HEADERS (Helmet + CSP Nonce)
// ================================================================
app.use(helmet({
  contentSecurityPolicy: false,
  crossOriginEmbedderPolicy: false,
  crossOriginResourcePolicy: { policy: 'same-origin' },
  referrerPolicy: { policy: 'same-origin' },
  hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },
  xFrameOptions: { action: 'deny' }
}));

app.use((req, res, next) => {
  const nonce = crypto.randomBytes(16).toString('base64');
  res.locals.cspNonce = nonce;

  res.setHeader('Content-Security-Policy', [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}'`,
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data:",
    "media-src 'self' blob:",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    'upgrade-insecure-requests'
  ].join('; '));

  res.setHeader(
    'Permissions-Policy',
    'fullscreen=(self), geolocation=(), microphone=(), camera=(), payment=(), usb=()'
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive, nosnippet');
  next();
});

app.use(cookieParser());

// ================================================================
// 2. ANTI-DDoS (Mitigation Layer — rate limit + auto-ban)
//    NOTE: Real DDoS protection = Cloudflare in front of Railway.
// ================================================================

// Global limiter
app.use(rateLimit({
  windowMs: 60 * 1000,
  max: 120,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests. Please try again later.' },
  skip: (req) => req.path.startsWith('/video/') || req.path === '/api/init'
}));

// Video limiter (higher because of range requests)
const videoLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 400,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many video requests.' }
});

// Init limiter
const initLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many init requests.' }
});

// Auto-ban abusive IPs (in-memory)
const blocklist    = new Set();
const abuseCounter = new Map();
const ABUSE_THRESH = 80;
const ABUSE_WINDOW = 60 * 1000;
const BAN_DURATION = 10 * 60 * 1000;

function trackAbuse(ip) {
  const now = Date.now();
  const e = abuseCounter.get(ip) || { count: 0, reset: now + ABUSE_WINDOW };
  if (now > e.reset) {
    e.count = 0;
    e.reset = now + ABUSE_WINDOW;
  }
  e.count++;
  abuseCounter.set(ip, e);

  if (e.count > ABUSE_THRESH && !blocklist.has(ip)) {
    blocklist.add(ip);
    console.warn(`🚫 Auto-banned: ${ip}`);
    setTimeout(() => {
      blocklist.delete(ip);
      abuseCounter.delete(ip);
    }, BAN_DURATION);
  }
}

app.use((req, res, next) => {
  const ip = req.ip || 'unknown';
  if (blocklist.has(ip)) {
    return res.status(429).json({ error: 'Temporary block. Try again later.' });
  }
  trackAbuse(ip);
  next();
});

// Block suspicious paths (scanners/bots)
const SUSPICIOUS = /(\.\.\/|\.\.\\|wp-admin|wp-login|phpmyadmin|\.env|\.git|config\.php|\.aws|\.ssh|\/admin\b|\/backup|\/\.DS_Store|\/vendor\/|\/cgi-bin\/)/i;
app.use((req, res, next) => {
  if (SUSPICIOUS.test(req.path)) {
    trackAbuse(req.ip);
    return res.status(404).json({ error: 'Not found' });
  }
  next();
});

// ================================================================
// 3. ANTI-DEFACE — HTML cached in memory + SHA-256 integrity check
// ================================================================
const HTML_PATH = path.join(__dirname, 'public', 'index.html');
let CACHED_HTML   = null;
let ORIGINAL_HASH = null;

function loadHtml() {
  if (!CACHED_HTML) {
    CACHED_HTML = fs.readFileSync(HTML_PATH, 'utf8');
    ORIGINAL_HASH = crypto.createHash('sha256').update(CACHED_HTML).digest('hex');
    console.log('✅ HTML cached. Hash:', ORIGINAL_HASH.slice(0, 16) + '...');
  }
  return CACHED_HTML;
}

// Watch for deface every 30 seconds
setInterval(() => {
  try {
    if (!fs.existsSync(HTML_PATH)) {
      console.warn('⚠️ HTML file deleted! Serving cached version.');
      return;
    }
    const current = fs.readFileSync(HTML_PATH, 'utf8');
    const hash = crypto.createHash('sha256').update(current).digest('hex');
    if (hash !== ORIGINAL_HASH) {
      console.warn('🚨 DEFACE ATTEMPT DETECTED! Serving cached version.');
    }
  } catch (_) { /* ignore */ }
}, 30 * 1000);

// ================================================================
// 4. SESSION TOKEN (HMAC-signed, IP-bound, httpOnly cookie)
// ================================================================
const SECRET      = process.env.VIDEO_SECRET || crypto.randomBytes(32).toString('hex');
const SESSION_TTL = 30 * 60 * 1000; // 30 minutes

function generateSession(ip) {
  const expiry  = Date.now() + SESSION_TTL;
  const rand    = crypto.randomBytes(8).toString('hex');
  const payload = `${ip}|${expiry}|${rand}`;
  const sig     = crypto.createHmac('sha256', SECRET).update(payload).digest('hex');
  return Buffer.from(`${payload}|${sig}`).toString('base64url');
}

function verifySession(token, ip) {
  try {
    const decoded = Buffer.from(token, 'base64url').toString();
    const [ipPart, expiryPart, rand, sig] = decoded.split('|');
    if (!ipPart || !expiryPart || !rand || !sig) return false;
    if (ipPart !== ip) return false;
    if (Date.now() > parseInt(expiryPart, 10)) return false;

    const expected = crypto
      .createHmac('sha256', SECRET)
      .update(`${ipPart}|${expiryPart}|${rand}`)
      .digest('hex');

    return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
  } catch (_) {
    return false;
  }
}

app.get('/api/init', initLimiter, (req, res) => {
  const ip = req.ip || 'unknown';
  const token = generateSession(ip);

  res.cookie('pp_sid', token, {
    httpOnly: true,
    secure: req.secure || req.headers['x-forwarded-proto'] === 'https',
    sameSite: 'lax',
    maxAge: SESSION_TTL,
    path: '/'
  });

  res.json({ ok: true, ttl: SESSION_TTL });
});

// ================================================================
// 5. VIDEO RESOLVER (auto-detect any video in /video)
// ================================================================
function resolveVideoFile(requestedName) {
  const videoDir = path.join(__dirname, 'video');
  if (!fs.existsSync(videoDir)) return null;

  // Exact match first
  if (requestedName) {
    const safe  = path.basename(requestedName);
    const exact = path.join(videoDir, safe);
    if (fs.existsSync(exact) && fs.statSync(exact).isFile()) return exact;
  }

  // Fallback: first video file in folder
  const files = fs.readdirSync(videoDir)
    .filter(f => /\.(mp4|webm|mkv|m4v)$/i.test(f))
    .sort();

  if (files.length > 0) return path.join(videoDir, files[0]);
  return null;
}

// Validate video request (session + anti-hotlink + filename whitelist)
function validateVideoRequest(req, res) {
  const ip        = req.ip || 'unknown';
  const sid       = req.cookies.pp_sid;
  const referer   = req.headers.referer || '';
  const host      = req.headers.host || '';
  const fetchSite = (req.headers['sec-fetch-site'] || '').toLowerCase();

  // 5a. Anti-hotlink referer check
  if (referer && host && !referer.includes(host)) {
    res.status(403).json({ error: 'Hotlinking not allowed.' });
    return false;
  }

  // 5b. Cross-site block
  if (fetchSite === 'cross-site') {
    res.status(403).json({ error: 'Cross-site access not allowed.' });
    return false;
  }

  // 5c. Session check
  const allowNoSession = process.env.ALLOW_NO_SESSION === 'true';
  if (!allowNoSession) {
    if (!sid || !verifySession(sid, ip)) {
      res.status(403).json({ error: 'Invalid session. Refresh the page.' });
      return false;
    }
  } else if (sid && !verifySession(sid, ip)) {
    res.status(403).json({ error: 'Invalid session. Refresh the page.' });
    return false;
  }

  return true;
}

// ================================================================
// 6. ENHANCED STREAMING (HTTP 206 Range Requests)
// ================================================================
app.get('/video/:filename', videoLimiter, (req, res) => {
  if (!validateVideoRequest(req, res)) return;

  const filename = path.basename(req.params.filename);
  if (!/^[a-zA-Z0-9_\-\s\.]+\.(mp4|webm|mkv|m4v)$/i.test(filename)) {
    return res.status(400).json({ error: 'Invalid filename.' });
  }

  const videoPath = resolveVideoFile(filename);
  if (!videoPath) {
    return res.status(404).json({
      error: 'Video not found',
      hint: 'Place an .mp4 file inside the video/ folder'
    });
  }

  const stat     = fs.statSync(videoPath);
  const fileSize = stat.size;
  const range    = req.headers.range;

  const ext  = path.extname(videoPath).toLowerCase();
  const mime = ext === '.webm' ? 'video/webm' : 'video/mp4';

  const baseHeaders = {
    'Content-Type':           mime,
    'Accept-Ranges':          'bytes',
    'Cache-Control':          'private, max-age=3600',
    'Content-Disposition':    'inline',
    'X-Content-Type-Options': 'nosniff',
    'X-Accel-Buffering':      'no'
  };

  // Range request → 206 Partial Content (mabilis mag-stream at seek)
  if (range) {
    const m = /^bytes=(\d+)-(\d*)$/.exec(range);
    if (!m) {
      res.status(416).set('Content-Range', `bytes */${fileSize}`);
      return res.end();
    }

    const start = parseInt(m[1], 10);
    const end   = m[2] ? Math.min(parseInt(m[2], 10), fileSize - 1) : fileSize - 1;

    if (isNaN(start) || start > end || start >= fileSize) {
      res.status(416).set('Content-Range', `bytes */${fileSize}`);
      return res.end();
    }

    const chunkSize = end - start + 1;

    res.writeHead(206, {
      ...baseHeaders,
      'Content-Range':  `bytes ${start}-${end}/${fileSize}`,
      'Content-Length': chunkSize
    });

    const stream = fs.createReadStream(videoPath, {
      start,
      end,
      highWaterMark: 256 * 1024
    });
    stream.on('error', () => {
      if (!res.headersSent) res.status(500).end();
    });
    stream.pipe(res);
  } else {
    // Full file
    res.writeHead(200, {
      ...baseHeaders,
      'Content-Length': fileSize
    });
    fs.createReadStream(videoPath, { highWaterMark: 256 * 1024 }).pipe(res);
  }
});

// HEAD request (for browser pre-flight)
app.head('/video/:filename', videoLimiter, (req, res) => {
  if (!validateVideoRequest(req, res)) return;

  const filename  = path.basename(req.params.filename);
  const videoPath = resolveVideoFile(filename);
  if (!videoPath) return res.status(404).end();

  const stat = fs.statSync(videoPath);
  res.setHeader('Content-Type', 'video/mp4');
  res.setHeader('Accept-Ranges', 'bytes');
  res.setHeader('Content-Length', stat.size);
  res.status(200).end();
});

// ================================================================
// 7. SERVE HTML (from memory + CSP nonce injection)
// ================================================================
app.get('/', (req, res) => {
  const html = loadHtml().replace(/__NONCE__/g, res.locals.cspNonce);
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.send(html);
});

// Static fallback (if any assets)
app.use(express.static(path.join(__dirname, 'public'), { maxAge: '1h' }));

// 404
app.use((req, res) => res.status(404).json({ error: 'Not found' }));

// Error handler
app.use((err, req, res, next) => {
  console.error('❌ Error:', err.message);
  res.status(500).json({ error: 'Internal server error' });
});

// ================================================================
// BOOT
// ================================================================
app.listen(PORT, '0.0.0.0', () => {
  loadHtml();
  const vid = resolveVideoFile(null);
  console.log(`🎬 Paru Paru → port ${PORT}`);
  console.log(`📼 Video detected: ${vid ? path.basename(vid) : '❌ NONE — ilagay ang mp4 sa video/ folder'}`);
  console.log(`🛡️ Security: helmet + CSP nonce + rate-limit + auto-ban + session + referer + anti-deface`);
  console.log(`📼 Streaming: HTTP 206 range + 256KB chunks + resume + retry`);
});