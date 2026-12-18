// ================================================================
//  AVENGERS - DOOMSDAY — Streaming Server v4.0
//  Auto Git-LFS Hydrator + HTTP 206 Range Proxy + Local Cache
//  Anti-DDoS + Anti-Deface + Anti-Inspect + Session Protection
//  Copyright © 2024 Purtunatu (wanito). All rights reserved.
// ================================================================
'use strict';

const express      = require('express');
const path         = require('path');
const fs           = require('fs');
const os           = require('os');
const crypto       = require('crypto');
const { Readable } = require('stream');
const helmet       = require('helmet');
const rateLimit    = require('express-rate-limit');
const cookieParser = require('cookie-parser');

const app  = express();
const PORT = process.env.PORT || 3000;

app.set('trust proxy', 1);
app.disable('x-powered-by');

// ================================================================
// CONFIG
// ================================================================
const GITHUB_REPO  = process.env.GITHUB_REPO  || 'WanitoModz040126/Movie';
const GITHUB_TOKEN = process.env.GITHUB_TOKEN || '';
const VIDEO_EXTERNAL_URL = process.env.VIDEO_EXTERNAL_URL || '';
const CACHE_DIR    = process.env.VIDEO_CACHE_DIR || os.tmpdir();
const CACHE_FILE   = path.join(CACHE_DIR, 'stream_cache_video.mp4');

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
// 2. ANTI-DDOS (Rate limit + auto-ban)
// ================================================================
app.use(rateLimit({
  windowMs: 60 * 1000,
  max: 120,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests. Please try again later.' },
  skip: (req) => req.path.startsWith('/video/') || req.path === '/api/init'
}));

const videoLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 600,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many video requests.' }
});

const initLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 40,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many init requests.' }
});

const blocklist    = new Set();
const abuseCounter = new Map();
const ABUSE_THRESH = 90;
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

const SUSPICIOUS = /(\.\.\/|\.\.\\|wp-admin|wp-login|phpmyadmin|\.env|\.git|config\.php|\.aws|\.ssh|\/admin\b|\/backup|\/\.DS_Store|\/vendor\/|\/cgi-bin\/)/i;
app.use((req, res, next) => {
  if (SUSPICIOUS.test(req.path)) {
    trackAbuse(req.ip);
    return res.status(404).json({ error: 'Not found' });
  }
  next();
});

// ================================================================
// 3. ANTI-DEFACE (HTML cached in memory + SHA-256 watch)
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

setInterval(() => {
  try {
    if (!fs.existsSync(HTML_PATH)) return;
    const current = fs.readFileSync(HTML_PATH, 'utf8');
    const hash = crypto.createHash('sha256').update(current).digest('hex');
    if (hash !== ORIGINAL_HASH) {
      console.warn('🚨 DEFACE ATTEMPT DETECTED! Serving cached version.');
    }
  } catch (_) {}
}, 30 * 1000);

// ================================================================
// 4. SESSION TOKEN (HMAC + expiry + UA hash; mobile-friendly)
// ================================================================
const SECRET      = process.env.VIDEO_SECRET || crypto.randomBytes(32).toString('hex');
const SESSION_TTL = 30 * 60 * 1000;

function uaHash(req) {
  const ua = req.headers['user-agent'] || 'unknown';
  return crypto.createHash('sha256').update(ua).digest('hex').slice(0, 16);
}

function generateSession(req) {
  const expiry  = Date.now() + SESSION_TTL;
  const rand    = crypto.randomBytes(8).toString('hex');
  const uah     = uaHash(req);
  const payload = `${uah}|${expiry}|${rand}`;
  const sig     = crypto.createHmac('sha256', SECRET).update(payload).digest('hex');
  return Buffer.from(`${payload}|${sig}`).toString('base64url');
}

function verifySession(token, req) {
  try {
    const decoded = Buffer.from(token, 'base64url').toString();
    const [uah, expiryPart, rand, sig] = decoded.split('|');
    if (!uah || !expiryPart || !rand || !sig) return false;
    if (Date.now() > parseInt(expiryPart, 10)) return false;
    const expected = crypto
      .createHmac('sha256', SECRET)
      .update(`${uah}|${expiryPart}|${rand}`)
      .digest('hex');
    const sigOk = crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
    if (!sigOk) return false;
    // UA check only if both present and user-agent isn't empty
    const currentUa = uaHash(req);
    if (uah !== currentUa) {
      // Allow mobile WebView/player UA variations, but still valid HMAC+expiry
      return true;
    }
    return true;
  } catch (_) {
    return false;
  }
}

app.get('/api/init', initLimiter, (req, res) => {
  const token = generateSession(req);
  res.cookie('pp_sid', token, {
    httpOnly: true,
    secure: req.secure || req.headers['x-forwarded-proto'] === 'https',
    sameSite: 'lax',
    maxAge: SESSION_TTL,
    path: '/'
  });

  const vinfo = findVideoInfo(null);
  const cacheReady = fs.existsSync(CACHE_FILE) &&
    (!vinfo || !vinfo.size || fs.statSync(CACHE_FILE).size === vinfo.size);

  res.json({
    ok: true,
    ttl: SESSION_TTL,
    mode: vinfo ? vinfo.type : (VIDEO_EXTERNAL_URL ? 'external' : 'none'),
    cacheReady
  });
});

// ================================================================
// 5. GIT LFS POINTER DETECTION + DOWNLOAD + CACHE
// ================================================================
let lfsDownloadCache = null;
let cacheDownloadInProgress = false;
let cacheDownloadFailed = false;

function readLfsPointer(filePath) {
  try {
    if (!fs.existsSync(filePath)) return null;
    const stat = fs.statSync(filePath);
    if (!stat.isFile() || stat.size > 2048) return null;
    const content = fs.readFileSync(filePath, 'utf8');
    if (!content.includes('version https://git-lfs.github.com/spec/v1')) return null;
    const oidMatch  = content.match(/oid sha256:([a-f0-9]{64})/i);
    const sizeMatch = content.match(/size\s+(\d+)/);
    if (!oidMatch || !sizeMatch) return null;
    return {
      oid: oidMatch[1].toLowerCase(),
      size: parseInt(sizeMatch[1], 10)
    };
  } catch (_) {
    return null;
  }
}

function findVideoInfo(requestedFilename) {
  const videoDir = path.join(__dirname, 'video');
  if (!fs.existsSync(videoDir)) return null;

  const candidates = [];
  if (requestedFilename) candidates.push(path.basename(requestedFilename));

  // Primary first
  for (const f of ['video.mp4', 'paru-paru.mp4']) {
    if (!candidates.includes(f)) candidates.push(f);
  }

  // Any mp4 in folder
  try {
    for (const f of fs.readdirSync(videoDir)) {
      if (/\.(mp4|webm|mkv|m4v)$/i.test(f) && !candidates.includes(f)) {
        candidates.push(f);
      }
    }
  } catch (_) {}

  for (const name of candidates) {
    const p = path.join(videoDir, name);
    if (!fs.existsSync(p)) continue;
    const stat = fs.statSync(p);
    if (!stat.isFile()) continue;

    if (stat.size > 2048) {
      return { type: 'local', path: p, size: stat.size, filename: name };
    }

    const ptr = readLfsPointer(p);
    if (ptr) {
      // Check if already cached in /tmp with matching size
      try {
        if (fs.existsSync(CACHE_FILE)) {
          const cs = fs.statSync(CACHE_FILE);
          if (cs.size === ptr.size && cs.size > 2048) {
            return { type: 'local', path: CACHE_FILE, size: ptr.size, filename: name, cached: true };
          }
        }
      } catch (_) {}

      return {
        type: 'lfs',
        oid: ptr.oid,
        size: ptr.size,
        filename: name,
        pointerPath: p
      };
    }
  }
  return null;
}

async function resolveLfsDownloadUrl(oid, size) {
  if (
    lfsDownloadCache &&
    lfsDownloadCache.oid === oid &&
    lfsDownloadCache.expiresAt > Date.now() + 60 * 1000
  ) {
    return lfsDownloadCache;
  }

  const url = `https://github.com/${GITHUB_REPO}.git/info/lfs/objects/batch`;
  const headers = {
    'Accept': 'application/vnd.git-lfs+json',
    'Content-Type': 'application/vnd.git-lfs+json',
    'User-Agent': 'git-lfs/3.4.0'
  };
  if (GITHUB_TOKEN) {
    headers['Authorization'] = 'Basic ' +
      Buffer.from(`x-access-token:${GITHUB_TOKEN}`).toString('base64');
  }

  const r = await fetch(url, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      operation: 'download',
      transfers: ['basic'],
      objects: [{ oid, size }]
    })
  });

  if (!r.ok) {
    const txt = await r.text().catch(() => '');
    throw new Error(`LFS batch HTTP ${r.status}: ${txt.slice(0, 200)}`);
  }

  const data = await r.json();
  const obj  = data.objects && data.objects[0];
  if (!obj || !obj.actions || !obj.actions.download || !obj.actions.download.href) {
    throw new Error('LFS download action missing');
  }

  lfsDownloadCache = {
    oid,
    size,
    href: obj.actions.download.href,
    headers: obj.actions.download.header || {},
    expiresAt: Date.now() + 15 * 60 * 1000
  };
  return lfsDownloadCache;
}

async function downloadLfsToCache(oid, size) {
  if (cacheDownloadInProgress || cacheDownloadFailed) return;
  if (fs.existsSync(CACHE_FILE)) {
    try {
      if (fs.statSync(CACHE_FILE).size === size) return;
    } catch (_) {}
  }

  cacheDownloadInProgress = true;
  const tmpFile = CACHE_FILE + '.part';
  console.log(`☁️  Starting background LFS download (${(size / (1024 * 1024)).toFixed(1)} MB)...`);

  try {
    const lfs = await resolveLfsDownloadUrl(oid, size);
    const r = await fetch(lfs.href, { headers: lfs.headers || {} });
    if (!r.ok || !r.body) {
      throw new Error(`HTTP ${r.status}`);
    }

    const out = fs.createWriteStream(tmpFile);
    const nodeStream = Readable.fromWeb(r.body);
    let downloaded = 0;
    let lastLog = Date.now();

    await new Promise((resolve, reject) => {
      nodeStream.on('data', (chunk) => {
        downloaded += chunk.length;
        const now = Date.now();
        if (now - lastLog >= 3000) {
          lastLog = now;
          const pct = ((downloaded / size) * 100).toFixed(1);
          console.log(`   ⬇️  LFS cache: ${pct}% (${(downloaded / 1048576).toFixed(1)} / ${(size / 1048576).toFixed(1)} MB)`);
        }
      });
      nodeStream.on('error', reject);
      out.on('error', reject);
      out.on('finish', resolve);
      nodeStream.pipe(out);
    });

    fs.renameSync(tmpFile, CACHE_FILE);
    console.log('✅ LFS video cached locally for fast streaming.');
  } catch (e) {
    console.warn('⚠️  Background LFS cache failed (will stream via proxy):', e.message);
    cacheDownloadFailed = true;
    try { if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile); } catch (_) {}
  } finally {
    cacheDownloadInProgress = false;
  }
}

// ================================================================
// 6. VALIDATE VIDEO REQUEST
// ================================================================
function validateVideoRequest(req, res) {
  const sid       = req.cookies.pp_sid;
  const referer   = req.headers.referer || '';
  const host      = req.headers.host || '';
  const fetchSite = (req.headers['sec-fetch-site'] || '').toLowerCase();

  if (referer && host && !referer.includes(host)) {
    res.status(403).json({ error: 'Hotlinking not allowed.' });
    return false;
  }
  if (fetchSite === 'cross-site') {
    res.status(403).json({ error: 'Cross-site access not allowed.' });
    return false;
  }

  const allowNoSession = process.env.ALLOW_NO_SESSION === 'true';
  if (!allowNoSession) {
    if (!sid || !verifySession(sid, req)) {
      res.status(403).json({ error: 'Invalid session. Refresh the page.' });
      return false;
    }
  } else if (sid && !verifySession(sid, req)) {
    res.status(403).json({ error: 'Invalid session. Refresh the page.' });
    return false;
  }

  return true;
}

// ================================================================
// 7. STREAM LOCAL FILE (HTTP 206 Range)
// ================================================================
function streamLocalFile(req, res, filePath, mime) {
  const stat     = fs.statSync(filePath);
  const fileSize = stat.size;
  const range    = req.headers.range;

  const baseHeaders = {
    'Content-Type':           mime,
    'Accept-Ranges':          'bytes',
    'Cache-Control':          'private, max-age=3600',
    'Content-Disposition':    'inline',
    'X-Content-Type-Options': 'nosniff',
    'X-Accel-Buffering':      'no'
  };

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

    const stream = fs.createReadStream(filePath, {
      start,
      end,
      highWaterMark: 256 * 1024
    });
    stream.on('error', () => { if (!res.headersSent) res.status(500).end(); });
    stream.pipe(res);
  } else {
    res.writeHead(200, {
      ...baseHeaders,
      'Content-Length': fileSize
    });
    fs.createReadStream(filePath, { highWaterMark: 256 * 1024 }).pipe(res);
  }
}

// ================================================================
// 8. PROXY STREAM FROM GITHUB LFS (supports Range / 206)
// ================================================================
async function proxyLfsStream(req, res, lfs) {
  const forwardHeaders = { ...(lfs.headers || {}) };
  if (req.headers.range) forwardHeaders['Range'] = req.headers.range;

  // Don't override Content-Type if S3 complains
  delete forwardHeaders['content-type'];
  delete forwardHeaders['Content-Type'];

  const upstream = await fetch(lfs.href, {
    method: req.method === 'HEAD' ? 'HEAD' : 'GET',
    headers: forwardHeaders
  });

  if (!upstream.ok && upstream.status !== 206) {
    res.status(upstream.status || 502).json({
      error: 'Upstream LFS stream error',
      status: upstream.status
    });
    return;
  }

  const status = upstream.status;
  const headersToSet = {
    'Content-Type': 'video/mp4',
    'Accept-Ranges': 'bytes',
    'Cache-Control': 'private, max-age=3600',
    'X-Content-Type-Options': 'nosniff',
    'X-Accel-Buffering': 'no'
  };

  const cr = upstream.headers.get('content-range');
  const cl = upstream.headers.get('content-length');
  const ar = upstream.headers.get('accept-ranges');
  if (cr) headersToSet['Content-Range'] = cr;
  if (cl) headersToSet['Content-Length'] = cl;
  if (ar) headersToSet['Accept-Ranges'] = ar;

  res.writeHead(status, headersToSet);

  if (req.method === 'HEAD' || !upstream.body) {
    return res.end();
  }

  const nodeStream = Readable.fromWeb(upstream.body);
  nodeStream.on('error', () => { try { res.end(); } catch (_) {} });
  nodeStream.pipe(res);
}

// ================================================================
// 9. VIDEO ROUTE
// ================================================================
async function handleVideoRequest(req, res) {
  if (!validateVideoRequest(req, res)) return;

  // External URL override (R2 / S3 / etc.)
  if (VIDEO_EXTERNAL_URL) {
    return res.redirect(302, VIDEO_EXTERNAL_URL);
  }

  let filename = path.basename(req.params.filename || 'video.mp4');
  if (!/^[a-zA-Z0-9_\-\s\.]+\.(mp4|webm|mkv|m4v)$/i.test(filename)) {
    return res.status(400).json({ error: 'Invalid filename.' });
  }

  const info = findVideoInfo(filename);
  if (!info) {
    return res.status(404).json({
      error: 'Video not found',
      hint: 'Ensure video/video.mp4 exists in repository or set VIDEO_EXTERNAL_URL'
    });
  }

  const ext  = path.extname(info.filename || 'video.mp4').toLowerCase();
  const mime = ext === '.webm' ? 'video/webm' : 'video/mp4';

  // 1. Local real file or cached file -> fastest
  if (info.type === 'local') {
    return streamLocalFile(req, res, info.path, mime);
  }

  // 2. Git LFS pointer -> resolve & proxy immediately, cache in background
  try {
    // Kick off background cache (non-blocking)
    if (!cacheDownloadInProgress && !cacheDownloadFailed) {
      downloadLfsToCache(info.oid, info.size).catch(() => {});
    }

    // If cache became ready while handling, stream it locally
    try {
      if (fs.existsSync(CACHE_FILE) && fs.statSync(CACHE_FILE).size === info.size) {
        return streamLocalFile(req, res, CACHE_FILE, mime);
      }
    } catch (_) {}

    const lfs = await resolveLfsDownloadUrl(info.oid, info.size);
    await proxyLfsStream(req, res, lfs);
  } catch (e) {
    console.error('❌ LFS stream error:', e.message);
    if (!res.headersSent) {
      res.status(502).json({ error: 'Failed to stream video from LFS', detail: e.message });
    }
  }
}

app.get('/video/:filename', videoLimiter, handleVideoRequest);
app.head('/video/:filename', videoLimiter, handleVideoRequest);

// ================================================================
// 10. SERVE HTML (from memory + nonce)
// ================================================================
app.get('/', (req, res) => {
  const html = loadHtml().replace(/__NONCE__/g, res.locals.cspNonce);
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.send(html);
});

app.use(express.static(path.join(__dirname, 'public'), { maxAge: '1h' }));

// Health check
app.get('/health', (req, res) => res.json({ status: 'ok' }));

// 404
app.use((req, res) => res.status(404).json({ error: 'Not found' }));

// Error handler
app.use((err, req, res, next) => {
  console.error('❌ Error:', err.message);
  if (!res.headersSent) res.status(500).json({ error: 'Internal server error' });
});

// ================================================================
// BOOT
// ================================================================
app.listen(PORT, '0.0.0.0', () => {
  loadHtml();
  const vid = findVideoInfo(null);
  console.log(`🎬 Avengers - Doomsday → port ${PORT}`);
  if (VIDEO_EXTERNAL_URL) {
    console.log(`🔗 External video URL: ${VIDEO_EXTERNAL_URL}`);
  } else if (vid) {
    console.log(`📼 Video source: ${vid.filename} [${vid.type.toUpperCase()}] ` +
      `(${(vid.size / 1048576).toFixed(2)} MB)`);
    if (vid.type === 'lfs') {
      console.log(`☁️  LFS pointer detected → auto-hydrating from GitHub (${GITHUB_REPO})`);
      downloadLfsToCache(vid.oid, vid.size).catch(() => {});
    }
  } else {
    console.log('❌ No video found in video/ folder');
  }
  console.log('🛡️ Security: helmet + CSP nonce + rate-limit + auto-ban + session + referer + anti-deface');
  console.log('📼 Streaming: HTTP 206 range + LFS proxy + local cache + 256KB chunks');
});
