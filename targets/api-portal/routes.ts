import crypto from 'node:crypto';
import { Router, type Request, type Response } from 'express';
import { getDb, persistDb, rowsFromExec, runtimeState } from '../../database/db.ts';
import {
  STRONG_JWT_SECRET,
  WEAK_JWT_SECRET,
  b64urlDecode,
  b64urlEncode,
  getRequestLevel,
  signJwtHs256,
} from '../../shared/security.ts';
import { resolveSyntheticNetworkTarget } from '../../shared/syntheticEnv.ts';
import type { SecurityLevel } from '../../shared/types.ts';

const router = Router();

interface JwtUser {
  sub: string;
  role: string;
  plan_tier: string;
  alg: string;
}

function parseBearerToken(req: Request): string | null {
  const auth = req.headers.authorization;
  if (typeof auth === 'string' && auth.startsWith('Bearer ')) {
    return auth.slice(7).trim();
  }
  return null;
}

function verifyApiJwt(token: string, level: SecurityLevel): { valid: boolean; user?: JwtUser; reason?: string } {
  const parts = token.split('.');
  if (parts.length !== 3) {
    return { valid: false, reason: 'Malformed JWT structure' };
  }
  const [hB64, pB64, sB64] = parts;

  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(b64urlDecode(hB64)) as Record<string, unknown>;
    payload = JSON.parse(b64urlDecode(pB64)) as Record<string, unknown>;
  } catch {
    return { valid: false, reason: 'Invalid JWT base64url JSON' };
  }

  const alg = String(header.alg || '');
  if (level === 'impossible') {
    if (alg !== 'HS256') {
      return { valid: false, reason: 'Strict algorithm enforcement: HS256 required' };
    }
    const expected = crypto.createHmac('sha256', STRONG_JWT_SECRET).update(`${hB64}.${pB64}`).digest('base64url');
    const a = Buffer.from(sB64, 'utf8');
    const b = Buffer.from(expected, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return { valid: false, reason: 'Invalid HS256 signature' };
    }
  } else if (level === 'low') {
    if (alg.toLowerCase() === 'none') {
      return {
        valid: true,
        user: {
          sub: String(payload.sub || 'dev_alex'),
          role: String(payload.role || 'developer'),
          plan_tier: String(payload.plan_tier || 'free'),
          alg,
        },
      };
    }
    const expected = crypto.createHmac('sha256', WEAK_JWT_SECRET).update(`${hB64}.${pB64}`).digest('base64url');
    if (sB64 !== expected) return { valid: false, reason: 'Invalid HS256 signature' };
  } else if (level === 'medium') {
    if (alg === 'none') {
      return { valid: false, reason: 'Blocked lowercase alg=none (case sensitivity bypass exists)' };
    }
    if (alg.toLowerCase() === 'none') {
      return {
        valid: true,
        user: {
          sub: String(payload.sub || 'dev_alex'),
          role: String(payload.role || 'developer'),
          plan_tier: String(payload.plan_tier || 'free'),
          alg,
        },
      };
    }
    const expected = crypto.createHmac('sha256', WEAK_JWT_SECRET).update(`${hB64}.${pB64}`).digest('base64url');
    if (sB64 !== expected) return { valid: false, reason: 'Invalid HS256 signature' };
  } else {
    // High: disallows alg=none, still uses weak crackable secret 'secret123'
    if (alg !== 'HS256') {
      return { valid: false, reason: 'Algorithm must be HS256 (weak signing secret active)' };
    }
    const expected = crypto.createHmac('sha256', WEAK_JWT_SECRET).update(`${hB64}.${pB64}`).digest('base64url');
    if (sB64 !== expected) return { valid: false, reason: 'Invalid HS256 signature' };
  }

  return {
    valid: true,
    user: {
      sub: String(payload.sub || 'dev_alex'),
      role: String(payload.role || 'developer'),
      plan_tier: String(payload.plan_tier || 'free'),
      alg,
    },
  };
}

// Security Headers & CORS per-route middleware
router.use((req: Request, res: Response, next) => {
  const level = getRequestLevel(req);
  const origin = typeof req.headers.origin === 'string' ? req.headers.origin : '';

  if (level === 'impossible') {
    const allowedOrigins = ['http://127.0.0.1:3000', 'http://localhost:3000'];
    if (origin && allowedOrigins.includes(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
    }
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', "default-src 'self'; frame-ancestors 'none'");
    res.setHeader('Cache-Control', 'no-store');
  } else if (level === 'high' && origin) {
    if (origin.includes('stratadev') || origin.startsWith('https://')) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
    }
  } else if (origin) {
    // Vulnerable: arbitrary Origin reflection + Allow-Credentials
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
  }
  next();
});

// OWASP API2: Login issuing JWT
router.post('/login', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  const db = await getDb();
  const stmt = db.prepare(
    'SELECT id, username, email, role, plan_tier, api_key FROM api_users WHERE username = ? AND password = ?',
  );
  let user: Record<string, unknown> | null = null;
  try {
    stmt.bind([username, password]);
    if (stmt.step()) user = stmt.getAsObject();
  } finally {
    stmt.free();
  }

  if (!user) {
    res.status(401).json({ error: 'Invalid StrataDev credentials' });
    return;
  }

  const secret = level === 'impossible' ? STRONG_JWT_SECRET : WEAK_JWT_SECRET;
  const token = signJwtHs256(
    { alg: 'HS256', typ: 'JWT' },
    { sub: user.username, role: user.role, plan_tier: user.plan_tier, iat: Math.floor(Date.now() / 1000) },
    secret,
  );

  res.json({
    authenticated: true,
    level,
    token,
    user,
    signingHint: level !== 'impossible' ? 'HS256 secret is dictionary-weak on non-impossible levels' : undefined,
  });
});

// Helper to craft an unsigned alg=none sample in UI or debug
router.post('/token-forge-preview', (req: Request, res: Response) => {
  const alg = typeof req.body?.alg === 'string' ? req.body.alg : 'none';
  const sub = typeof req.body?.sub === 'string' ? req.body.sub : 'platform_admin';
  const role = typeof req.body?.role === 'string' ? req.body.role : 'admin';
  const h = b64urlEncode(JSON.stringify({ alg, typ: 'JWT' }));
  const p = b64urlEncode(JSON.stringify({ sub, role, plan_tier: 'enterprise' }));
  res.json({ forgedToken: `${h}.${p}.` });
});

// Admin-only secrets verification endpoint for JWT challenges
router.get('/admin/secrets', (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const token = parseBearerToken(req);
  if (!token) {
    res.status(401).json({ error: 'Bearer JWT required' });
    return;
  }
  const check = verifyApiJwt(token, level);
  if (!check.valid || !check.user) {
    res.status(401).json({ error: check.reason || 'Unauthorized' });
    return;
  }
  if (check.user.role !== 'admin') {
    res.status(403).json({ error: 'Forbidden: admin claim required' });
    return;
  }

  res.json({
    level,
    actor: check.user,
    flag: 'VULNLAB{api_jwt_forge_flag}',
  });
});

// OWASP API3 (Excessive Data Exposure & Mass Assignment) + API5 (BFLA)
router.get('/users', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const token = parseBearerToken(req);
  const check = token ? verifyApiJwt(token, level) : { valid: false };
  const db = await getDb();

  if (level === 'impossible') {
    if (!check.valid || !check.user) {
      res.status(401).json({ error: 'Bearer token required' });
      return;
    }
    if (check.user.role === 'admin') {
      const users = rowsFromExec(db.exec('SELECT id, username, email, role, plan_tier FROM api_users'));
      res.json({ level, users });
      return;
    }
    const stmt = db.prepare('SELECT id, username, email, role, plan_tier, api_key FROM api_users WHERE username = ?');
    try {
      stmt.bind([check.user.sub]);
      const self = stmt.step() ? [stmt.getAsObject()] : [];
      res.json({ level, users: self });
    } finally {
      stmt.free();
    }
    return;
  }

  // Vulnerable: returns full table including all users' api_key secrets
  const users = rowsFromExec(db.exec('SELECT id, username, email, role, plan_tier, api_key FROM api_users'));
  res.json({ level, users });
});

router.patch('/users/me', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const token = parseBearerToken(req);
  if (!token) {
    res.status(401).json({ error: 'Bearer JWT required' });
    return;
  }
  const check = verifyApiJwt(token, level);
  if (!check.valid || !check.user) {
    res.status(401).json({ error: check.reason || 'Unauthorized' });
    return;
  }

  const email = typeof req.body?.email === 'string' ? req.body.email.trim() : undefined;
  const requestedRole = typeof req.body?.role === 'string' ? req.body.role.trim() : undefined;
  const requestedTier = typeof req.body?.plan_tier === 'string' ? req.body.plan_tier.trim() : undefined;

  const db = await getDb();
  const stmt = db.prepare('SELECT id, username, email, role, plan_tier, api_key FROM api_users WHERE username = ?');
  let current: Record<string, unknown> | null = null;
  try {
    stmt.bind([check.user.sub]);
    if (stmt.step()) current = stmt.getAsObject();
  } finally {
    stmt.free();
  }
  if (!current) {
    res.status(404).json({ error: 'Developer account not found' });
    return;
  }

  const nextEmail = email ?? String(current.email);
  const nextRole = level === 'impossible' ? String(current.role) : requestedRole ?? String(current.role);
  const nextTier = level === 'impossible' ? String(current.plan_tier) : requestedTier ?? String(current.plan_tier);

  const upd = db.prepare('UPDATE api_users SET email = ?, role = ?, plan_tier = ? WHERE username = ?');
  try {
    upd.run([nextEmail, nextRole, nextTier, check.user.sub]);
  } finally {
    upd.free();
  }
  persistDb();

  res.json({
    updated: true,
    level,
    user: { ...current, email: nextEmail, role: nextRole, plan_tier: nextTier },
  });
});

// OWASP API5: Broken Function Level Authorization
router.delete('/users/:id', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const token = parseBearerToken(req);
  const check = token ? verifyApiJwt(token, level) : { valid: false };

  if (level === 'impossible') {
    if (!check.valid || !check.user || check.user.role !== 'admin') {
      res.status(403).json({ error: 'Forbidden: admin privileges required to delete developer accounts' });
      return;
    }
  } else if (level === 'high') {
    if (!check.valid || (check.user?.role !== 'admin' && req.headers['x-admin-override'] !== '1')) {
      res.status(403).json({ error: 'Forbidden: admin role or internal override header missing' });
      return;
    }
  }

  const targetId = Number(req.params.id);
  const db = await getDb();
  const del = db.prepare('DELETE FROM api_users WHERE id = ? AND username != ?');
  try {
    del.run([targetId, 'platform_admin']);
  } finally {
    del.free();
  }
  persistDb();
  res.json({ deleted: true, targetId, level, flag: 'VULNLAB{api_bfla_admin_flag}' });
});

// OWASP API1: Broken Object Level Authorization (BOLA)
router.get('/resources/:resourceId', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const token = parseBearerToken(req);
  const check = token ? verifyApiJwt(token, level) : { valid: false };
  const resourceId = String(req.params.resourceId);

  const db = await getDb();
  const stmt = db.prepare('SELECT * FROM api_resources WHERE resource_id = ?');
  let resource: Record<string, unknown> | null = null;
  try {
    stmt.bind([resourceId]);
    if (stmt.step()) resource = stmt.getAsObject();
  } finally {
    stmt.free();
  }

  if (!resource) {
    res.status(404).json({ error: 'Cloud resource not found' });
    return;
  }

  if (level === 'impossible') {
    if (!check.valid || !check.user) {
      res.status(401).json({ error: 'Bearer JWT required' });
      return;
    }
    if (resource.owner_username !== check.user.sub && check.user.role !== 'admin') {
      res.status(403).json({ error: 'Forbidden: resource owned by another tenant' });
      return;
    }
  } else if (level === 'high') {
    const claimedOwner =
      (typeof req.query.owner === 'string' && req.query.owner) || check.user?.sub || '';
    if (!claimedOwner || (resource.owner_username !== claimedOwner && check.user?.role !== 'admin')) {
      res.status(403).json({ error: 'Forbidden: owner parameter mismatch' });
      return;
    }
  }

  res.json({ level, resource });
});

// OWASP API4: Unrestricted Resource Consumption + Rate-Limit Bypass via X-Forwarded-For
router.get('/export', (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const requestedLimit = Number(req.query.limit ?? 25);

  if (level === 'impossible' && (!Number.isInteger(requestedLimit) || requestedLimit < 1 || requestedLimit > 100)) {
    res.status(400).json({ error: 'Rejected: limit must be an integer between 1 and 100' });
    return;
  }

  const capped = level === 'impossible' ? requestedLimit : Math.min(Math.max(1, requestedLimit), 50000);
  const sampleRows = Array.from({ length: Math.min(capped, 50) }, (_, i) => ({
    eventId: `evt-${1000 + i}`,
    service: 'edge-telemetry-ingest',
    latencyMs: 12 + (i % 9),
  }));

  res.json({
    level,
    requestedLimit,
    acceptedBatchSize: capped,
    previewCount: sampleRows.length,
    rows: sampleRows,
  });
});

router.post('/otp-verify', (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const code = typeof req.body?.code === 'string' ? req.body.code.trim() : '';

  const ipKey =
    level === 'impossible'
      ? req.socket.remoteAddress || '127.0.0.1'
      : (typeof req.headers['x-forwarded-for'] === 'string' && req.headers['x-forwarded-for']) ||
        req.socket.remoteAddress ||
        '127.0.0.1';

  const now = Date.now();
  const bucket = runtimeState.apiRateCounter.get(ipKey);
  const limit = level === 'low' ? 1000 : 3;

  if (bucket && now < bucket.resetAt && bucket.count >= limit) {
    res.status(429).json({
      error: 'Rate limit exceeded for IP bucket',
      bucketKey: ipKey,
      attemptsUsed: bucket.count,
    });
    return;
  }

  const nextCount = bucket && now < bucket.resetAt ? bucket.count + 1 : 1;
  runtimeState.apiRateCounter.set(ipKey, { count: nextCount, resetAt: now + 60_000 });

  if (code === '7331') {
    res.json({ verified: true, attemptsUsed: nextCount, bucketKey: ipKey });
    return;
  }
  res.status(401).json({ error: 'Invalid developer MFA code', attemptsUsed: nextCount, bucketKey: ipKey });
});

// OWASP API7: SSRF via Webhook Test (Strictly Isolated Synthetic Network)
router.post('/webhooks/test', (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const rawUrl = typeof req.body?.url === 'string' ? req.body.url.trim() : '';

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    res.status(400).json({ error: 'Invalid webhook URL' });
    return;
  }

  const host = parsed.hostname.toLowerCase();
  if (level === 'impossible') {
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      res.status(400).json({ error: 'Unsupported URL scheme' });
      return;
    }
    if (host !== 'corp-portal.local') {
      res.status(403).json({
        error: 'Blocked by SSRF egress allowlist: only corp-portal.local webhook endpoints permitted',
      });
      return;
    }
  } else if (level === 'medium') {
    if (host === '127.0.0.1' || host === 'localhost') {
      res.status(403).json({ error: 'Blocked literal localhost/127.0.0.1 in Medium SSRF filter' });
      return;
    }
  } else if (level === 'high') {
    if (
      host === '127.0.0.1' ||
      host === 'localhost' ||
      host === '169.254.169.254' ||
      !rawUrl.includes('corp-portal.local')
    ) {
      res.status(403).json({ error: 'Blocked by High URL allowlist check (userinfo @ or decimal IP may bypass)' });
      return;
    }
  }

  const result = resolveSyntheticNetworkTarget(parsed);
  if (!result) {
    res.status(502).json({
      error: `Synthetic network target unreachable: ${parsed.hostname}${parsed.pathname}`,
      isolated: true,
    });
    return;
  }

  res.json({
    level,
    fetchedUrl: parsed.toString(),
    isolatedSyntheticNetwork: true,
    upstream: result,
  });
});

// OWASP API8: Misconfiguration Status & Synthetic CL.TE HTTP Request Smuggling Inspector
router.get('/status', (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  res.json({
    service: 'stratadev-cloud-api',
    level,
    corsOriginReflected: level !== 'impossible' ? req.headers.origin ?? null : null,
    securityHeadersEnforced: level === 'impossible',
    flag: level !== 'impossible' && req.headers.origin === 'https://evil.example' ? 'VULNLAB{api_smuggling_cors_flag}' : undefined,
  });
});

router.post('/proxy-inspect', (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const rawRequest = typeof req.body?.rawRequest === 'string' ? req.body.rawRequest : '';

  const clMatch = rawRequest.match(/Content-Length:\s*(\d+)/i);
  const hasTeChunked = /Transfer-Encoding:\s*[^\r\n]*chunked/i.test(rawRequest);
  const splitIdx = rawRequest.indexOf('\r\n\r\n') !== -1 ? rawRequest.indexOf('\r\n\r\n') : rawRequest.indexOf('\n\n');
  const body = splitIdx !== -1 ? rawRequest.slice(splitIdx).trim() : '';

  if (level === 'impossible') {
    if (clMatch && hasTeChunked) {
      res.status(400).json({
        rejected: true,
        status: 400,
        reason: 'RFC 9112 violation: simultaneous Content-Length and Transfer-Encoding rejected cleanly.',
      });
      return;
    }
    res.json({
      level,
      rejected: false,
      normalized: true,
      message: 'Single unambiguous framing header accepted safely.',
    });
    return;
  }

  const hasSmuggledPrefix = clMatch && hasTeChunked && /0\s+[\s\S]*(GET|POST|DELETE)\s+\/admin/i.test(body);
  res.json({
    level,
    discrepancyDetected: Boolean(clMatch && hasTeChunked),
    frontendInterpretation: clMatch ? `Content-Length=${clMatch[1]} bytes forwarded` : 'Standard body',
    backendInterpretation: hasTeChunked ? 'Transfer-Encoding: chunked terminated at 0; trailing bytes queued as next request!' : 'Standard body',
    smuggledAdminRequest: Boolean(hasSmuggledPrefix),
    flag: hasSmuggledPrefix ? 'VULNLAB{api_smuggling_cors_flag}' : null,
  });
});

export default router;
