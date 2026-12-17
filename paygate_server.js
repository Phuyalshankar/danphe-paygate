'use strict';

/**
 * Danphe PayGate Standalone Microservice (`D:\danphe-paygate\paygate_server.js`)
 * ═════════════════════════════════════════════════════════════════════════════
 * Multi-tenant Payment, Signed Webhook & Receipt server shared across BOTH
 * `D:\danphe-school` (Node fallback) and `D:\dolphin-server` (Pure C++ .dolp).
 * Keeps C++ binary TLS/SDK-free while sharing the single MariaDB ACID ledger.
 */

const fs = require('fs');
const http = require('http');
const path = require('path');
const crypto = require('crypto');
const Module = require('module');

const {
  SUPPORTED_PROVIDERS,
  initiateCheckout,
  settleInvoicePayment,
  verifyAndSettle,
  handleSignedWebhook,
  buildReceiptHtml
} = require('./paygate_core');

function ensureDriverResolution() {
  const candidates = [
    path.join(__dirname, 'node_modules'),
    path.join(__dirname, '..', 'danphe-school', 'node_modules')
  ];
  const existing = candidates.filter((p) => fs.existsSync(path.join(p, 'mysql2')));
  if (existing.length) {
    const cur = process.env.NODE_PATH ? process.env.NODE_PATH.split(path.delimiter) : [];
    const next = [...new Set([...existing, ...cur])].join(path.delimiter);
    if (next !== process.env.NODE_PATH) {
      process.env.NODE_PATH = next;
      Module._initPaths();
    }
  }
}

function createTokenTools(explicitSecret = '') {
  const secret = String(explicitSecret || process.env.DANPHE_AUTH_SECRET || '');
  if (!secret) {
    const schoolGuardPath = path.join(__dirname, '..', 'danphe-school', 'host', 'guards', 'auth_rbac.js');
    if (fs.existsSync(schoolGuardPath)) {
      const guard = require(schoolGuardPath);
      return { verifyToken: guard.verifyToken, issueToken: guard.issueToken };
    }
  }
  if (!secret && String(process.env.DANPHE_ENV || '').toLowerCase() === 'production') {
    throw new Error('Missing required DANPHE_AUTH_SECRET in production');
  }
  const activeSecret = secret || 'danphe-paygate-dev-secret-change-in-production';
  return {
    issueToken(claims, ttlSec = 28800) {
      const now = Math.floor(Date.now() / 1000);
      const body = Buffer.from(JSON.stringify({ ...claims, iat: now, exp: now + ttlSec })).toString('base64url');
      const sig = crypto.createHmac('sha256', activeSecret).update(body).digest('base64url');
      return `${body}.${sig}`;
    },
    verifyToken(token) {
      if (!token || !String(token).includes('.')) return null;
      const [body, sig] = String(token).split('.');
      const expected = crypto.createHmac('sha256', activeSecret).update(body).digest('base64url');
      const a = Buffer.from(sig || '', 'utf8');
      const b = Buffer.from(expected, 'utf8');
      if (!a.length || a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
      try {
        const claims = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
        if (!claims.exp || Math.floor(Date.now() / 1000) > Number(claims.exp)) return null;
        return claims;
      } catch (_) {
        return null;
      }
    }
  };
}

function sendJson(res, status, obj) {
  const body = Buffer.from(JSON.stringify(obj), 'utf8');
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.length,
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Danphe-Signature, X-Paygate-Key',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS'
  });
  res.end(body);
}

function sendHtml(res, status, html) {
  const body = Buffer.from(String(html || ''), 'utf8');
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Length': body.length
  });
  res.end(body);
}

function readRawBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        req.destroy();
        reject(new Error('Payload exceeds limit'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function parseRoutePath(urlPathname) {
  const tenantMatch = urlPathname.match(/^\/t\/([a-zA-Z0-9_-]+)(\/.*)$/);
  if (tenantMatch) {
    return { slug: tenantMatch[1].toLowerCase(), subPath: tenantMatch[2] || '/' };
  }
  return { slug: 'sch001', subPath: urlPathname || '/' };
}

async function resolveSchool(db, slug, bodySchoolCode) {
  const code = String(bodySchoolCode || slug || 'sch001').trim().toLowerCase();
  const rows = await db.sql(
    'SELECT id, code, name, is_active FROM schools WHERE LOWER(code) = ? LIMIT 1',
    [code]
  );
  if (!rows.length) return null;
  return rows[0];
}

function extractBearerToken(req, sp) {
  const auth = String(req.headers.authorization || '');
  if (auth.toLowerCase().startsWith('bearer ')) return auth.slice(7).trim();
  return sp.get('token') || '';
}

function createPayGateHandler(deps) {
  const { db, verifyToken, authSecret, adminKey, onSettled } = deps;

  return async function handlePayGateRequest(req, res) {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Danphe-Signature, X-Paygate-Key',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS'
      });
      res.end();
      return;
    }

    const reqUrl = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = reqUrl.pathname;

    if (req.method === 'GET' && (pathname === '/health' || pathname === '/pay/health')) {
      return sendJson(res, 200, { ok: true, service: 'danphe-paygate', providers: SUPPORTED_PROVIDERS });
    }

    const { slug, subPath } = parseRoutePath(pathname);
    const rawBuf = (req.method === 'POST') ? await readRawBody(req) : Buffer.alloc(0);
    let body = {};
    if (rawBuf.length) {
      try { body = JSON.parse(rawBuf.toString('utf8')); } catch (_) { body = {}; }
    }

    const school = await resolveSchool(db, slug, body.schoolCode);
    if (!school || !school.is_active) {
      return sendJson(res, 404, { ok: false, error: `Tenant '${slug}' not found or inactive` });
    }

    const claims = verifyToken(extractBearerToken(req, reqUrl.searchParams));
    const requireAuth = () => {
      if (!claims || !claims.sid) {
        sendJson(res, 401, { ok: false, error: 'Unauthorized: valid Bearer token required' });
        return false;
      }
      if (Number(claims.sid) !== Number(school.id) && claims.role !== 'master') {
        sendJson(res, 403, { ok: false, error: 'Cross-tenant access denied' });
        return false;
      }
      return true;
    };

    // 1. POST (/t/:slug)?/pay/initiate
    if (req.method === 'POST' && subPath === '/pay/initiate') {
      if (!requireAuth()) return;
      const out = await initiateCheckout(db, school.id, claims, body, authSecret);
      return sendJson(res, out.status || (out.ok ? 200 : 400), out);
    }

    // 2. POST (/t/:slug)?/pay/verify
    if (req.method === 'POST' && subPath === '/pay/verify') {
      const out = await verifyAndSettle(
        db, null, school.id, claims?.uid || null, body, authSecret, { onSettled }
      );
      return sendJson(res, out.status || (out.ok ? 200 : 400), out);
    }

    // 3. POST (/t/:slug)?/pay/webhook/:provider
    const whMatch = subPath.match(/^\/pay\/webhook\/([a-zA-Z0-9_-]+)$/);
    if (req.method === 'POST' && whMatch) {
      const sig = String(req.headers['x-danphe-signature'] || body.signature || '');
      const out = await handleSignedWebhook(
        db, null, school.id, whMatch[1], rawBuf, sig, body, { onSettled }
      );
      return sendJson(res, out.status || (out.ok ? 200 : 400), out);
    }

    // 4. POST (/t/:slug)?/pay/cash (Cashier or TV-Box offline outbox idempotent replay)
    if (req.method === 'POST' && subPath === '/pay/cash') {
      const hdrKey = String(req.headers['x-paygate-key'] || '');
      const keyOk = Boolean(adminKey && hdrKey === adminKey);
      if (!keyOk) {
        if (!requireAuth()) return;
        if (['student', 'parent', 'librarian', 'teacher'].includes(claims.role)) {
          return sendJson(res, 403, { ok: false, error: 'Cash collection requires admin or accountant role' });
        }
      }
      const out = await settleInvoicePayment(db, school.id, claims?.uid || null, {
        ...body,
        method: 'cash'
      });
      if (out.ok && typeof onSettled === 'function') await onSettled(out);
      return sendJson(res, out.status || (out.ok ? 200 : 400), out);
    }

    // 5. GET (/t/:slug)?/pay/receipt/:invoiceId
    const rcptMatch = subPath.match(/^\/pay\/receipt\/(\d+)$/);
    if (req.method === 'GET' && rcptMatch) {
      if (!requireAuth()) return;
      const fmt = reqUrl.searchParams.get('format') || 'a4';
      const out = await buildReceiptHtml(db, school.id, Number(rcptMatch[1]), fmt, claims);
      if (!out.ok) return sendJson(res, out.status || 404, out);
      return sendHtml(res, 200, out.html);
    }

    return sendJson(res, 404, { ok: false, error: `Unknown PayGate route: ${req.method} ${subPath}` });
  };
}

async function startPayGateHost(options = {}) {
  ensureDriverResolution();
  const { createDatabase } = require(path.join(__dirname, '..', 'danphe-web', 'src', 'database', 'ExternalDB'));

  const dbUrl = options.dbUrl || process.env.DANPHE_DB_URL || 'mysql://root@127.0.0.1:3306/danphe_school';
  const ownDb = !options.db;
  const db = options.db || await createDatabase({ type: 'mysql', url: dbUrl });
  const authSecret = String(options.authSecret || process.env.DANPHE_AUTH_SECRET || '');
  const adminKey = String(options.adminKey || process.env.DANPHE_PAYGATE_KEY || '');
  const { verifyToken } = createTokenTools(authSecret);

  const handler = createPayGateHandler({
    db,
    verifyToken,
    authSecret,
    adminKey,
    onSettled: options.onSettled
  });

  const server = http.createServer((req, res) => {
    Promise.resolve(handler(req, res)).catch((err) => {
      if (!res.headersSent) sendJson(res, 500, { ok: false, error: err?.message || String(err) });
    });
  });

  const port = Number(options.port !== undefined ? options.port : (process.env.DANPHE_PAYGATE_PORT || 8096));
  const host = options.host || '127.0.0.1';
  await new Promise((resolve) => server.listen(port, host, resolve));
  const activePort = server.address().port;

  return {
    port: activePort,
    server,
    db,
    async close() {
      await new Promise((resolve) => server.close(resolve));
      if (ownDb && typeof db.close === 'function') await db.close();
    }
  };
}

if (require.main === module) {
  startPayGateHost().then(({ port }) => {
    console.log(`[PayGate] Danphe PayGate listening at http://127.0.0.1:${port} (providers: ${SUPPORTED_PROVIDERS.join(', ')})`);
  }).catch((err) => {
    console.error('[PayGate] Boot failed:', err?.message || err);
    process.exit(1);
  });
}

module.exports = { startPayGateHost, createPayGateHandler };
