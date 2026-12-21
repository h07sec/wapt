import crypto from 'node:crypto';
import path from 'node:path';
import { Router, type Request, type Response } from 'express';
import multer from 'multer';
import { getDb, persistDb, persistUploadBlob, rowsFromExec, uploadBlobStore } from '../../database/db.ts';
import {
  detectMagicBytes,
  escapeHtml,
  getRequestLevel,
  normalizeLevel,
  signValue,
  verifySignedValue,
} from '../../shared/security.ts';
import type { SecurityLevel } from '../../shared/types.ts';

export const socialApiRouter = Router();
export const socialSandboxRouter = Router();

const avatarUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 512 * 1024 },
});

interface SocialUser {
  id: number;
  username: string;
  display_name: string;
  bio: string;
  avatar_color: string;
  role: string;
}

async function fetchSocialUser(req: Request, level: SecurityLevel): Promise<SocialUser | null> {
  const rawSid =
    (typeof req.headers['x-social-sid'] === 'string' && req.headers['x-social-sid']) ||
    (typeof req.cookies?.social_sid === 'string' ? req.cookies.social_sid : '');
  if (!rawSid) return null;

  const username = level === 'impossible' ? verifySignedValue(rawSid) : rawSid;
  if (!username) return null;

  const db = await getDb();
  const stmt = db.prepare(
    'SELECT id, username, display_name, bio, avatar_color, role FROM social_users WHERE username = ?',
  );
  try {
    stmt.bind([username]);
    return stmt.step() ? (stmt.getAsObject() as unknown as SocialUser) : null;
  } finally {
    stmt.free();
  }
}

function applySocialXssFilter(input: string, level: SecurityLevel): string {
  if (level === 'low') return input;
  if (level === 'medium') {
    return input.replace(/<script>/g, '').replace(/<\/script>/g, '');
  }
  if (level === 'high') {
    return input.replace(/<script[\s\S]*?>/gi, '').replace(/<\/script>/gi, '');
  }
  return escapeHtml(input);
}

function getSocialCsrf(username: string): string {
  return crypto.createHash('sha256').update(`social-csrf-${username}`).digest('hex').slice(0, 20);
}

socialApiRouter.post('/login', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const username = typeof req.body?.username === 'string' ? req.body.username : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  const db = await getDb();
  let user: SocialUser | null = null;
  let executedQuery: string | undefined;

  if (level === 'impossible') {
    const stmt = db.prepare(
      'SELECT id, username, display_name, bio, avatar_color, role FROM social_users WHERE username = ? AND password = ?',
    );
    try {
      stmt.bind([username.trim(), password]);
      if (stmt.step()) user = stmt.getAsObject() as unknown as SocialUser;
    } finally {
      stmt.free();
    }
  } else {
    let effUser = username;
    let effPass = password;
    if (level === 'medium') {
      if (/\b(OR|UNION)\b/.test(username) || username.includes('--')) {
        res.status(400).json({ error: 'Blocked by Medium input filter (uppercase OR/UNION or --)' });
        return;
      }
    } else if (level === 'high') {
      if (username.includes('--')) {
        res.status(400).json({ error: 'Blocked by High input filter (--)' });
        return;
      }
      effUser = username.replace(/or/gi, '');
      effPass = password.replace(/or/gi, '');
    }

    executedQuery = `SELECT id, username, display_name, bio, avatar_color, role FROM social_users WHERE username = '${effUser}' AND password = '${effPass}'`;
    try {
      const rows = rowsFromExec(db.exec(executedQuery));
      if (rows.length > 0) {
        user = rows[0] as unknown as SocialUser;
      }
    } catch (err) {
      res.status(400).json({
        error: `SQLite Error: ${err instanceof Error ? err.message : 'Query failed'}`,
        executedQuery,
      });
      return;
    }
  }

  if (!user) {
    res.status(401).json({ error: 'Invalid credentials', ...(executedQuery ? { executedQuery } : {}) });
    return;
  }

  const cookieVal = level === 'impossible' ? signValue(user.username) : user.username;
  res.cookie('social_sid', cookieVal, {
    httpOnly: level === 'impossible',
    sameSite: level === 'impossible' ? 'strict' : 'lax',
    path: '/',
  });

  res.json({
    authenticated: true,
    level,
    user,
    csrfToken: getSocialCsrf(user.username),
    ...(executedQuery ? { executedQuery } : {}),
  });
});

socialApiRouter.post('/logout', (_req: Request, res: Response) => {
  res.clearCookie('social_sid', { path: '/' });
  res.json({ loggedOut: true });
});

socialApiRouter.get('/overview', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const currentUser = await fetchSocialUser(req, level);
  const db = await getDb();

  const users = rowsFromExec(
    db.exec('SELECT id, username, display_name, bio, avatar_color, role FROM social_users'),
  );
  const posts = rowsFromExec(db.exec('SELECT * FROM social_posts ORDER BY id DESC'));
  const comments = rowsFromExec(db.exec('SELECT * FROM social_comments ORDER BY id ASC'));
  const friendRequests = rowsFromExec(db.exec('SELECT * FROM social_friend_requests ORDER BY id DESC'));

  res.json({
    level,
    currentUser,
    csrfToken: currentUser ? getSocialCsrf(currentUser.username) : null,
    users,
    posts,
    comments,
    friendRequests,
  });
});

socialApiRouter.post('/posts', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const user = await fetchSocialUser(req, level);
  if (!user) {
    res.status(401).json({ error: 'Sign in required' });
    return;
  }

  const content = typeof req.body?.content === 'string' ? req.body.content : '';
  if (!content.trim()) {
    res.status(400).json({ error: 'Post content is required' });
    return;
  }

  const db = await getDb();
  const stmt = db.prepare(
    'INSERT INTO social_posts (author_username, author_name, content, created_at) VALUES (?, ?, ?, ?)',
  );
  try {
    stmt.run([user.username, user.display_name, applySocialXssFilter(content, level), new Date().toISOString()]);
  } finally {
    stmt.free();
  }
  persistDb();
  res.status(201).json({ created: true, level });
});

socialApiRouter.post('/posts/:postId/comments', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const user = await fetchSocialUser(req, level);
  if (!user) {
    res.status(401).json({ error: 'Sign in required' });
    return;
  }

  const postId = Number(req.params.postId);
  const body = typeof req.body?.body === 'string' ? req.body.body : '';
  if (!body.trim()) {
    res.status(400).json({ error: 'Comment text required' });
    return;
  }

  const db = await getDb();
  const stmt = db.prepare(
    'INSERT INTO social_comments (post_id, author_username, body, created_at) VALUES (?, ?, ?, ?)',
  );
  try {
    stmt.run([postId, user.username, applySocialXssFilter(body, level), new Date().toISOString()]);
  } finally {
    stmt.free();
  }
  persistDb();
  res.status(201).json({ created: true, level });
});

// IDOR on Direct Messages
socialApiRouter.get('/messages/:threadId', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const user = await fetchSocialUser(req, level);
  const threadId = String(req.params.threadId);

  const db = await getDb();
  const stmt = db.prepare('SELECT * FROM social_messages WHERE thread_id = ?');
  let thread: Record<string, unknown> | null = null;
  try {
    stmt.bind([threadId]);
    if (stmt.step()) thread = stmt.getAsObject();
  } finally {
    stmt.free();
  }

  if (!thread) {
    res.status(404).json({ error: 'Message thread not found' });
    return;
  }

  if (level === 'impossible') {
    if (!user || (thread.participant_a !== user.username && thread.participant_b !== user.username)) {
      res.status(403).json({ error: 'Forbidden: you are not a participant in this thread' });
      return;
    }
  } else if (level === 'high') {
    const claimedUser =
      (typeof req.query.asUser === 'string' && req.query.asUser) || user?.username || '';
    if (thread.participant_a !== claimedUser && thread.participant_b !== claimedUser) {
      res.status(403).json({ error: 'Forbidden: participant check failed' });
      return;
    }
  }

  res.json({ level, thread });
});

// CSRF-sensitive friend request & profile update
socialApiRouter.post('/friend-request', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const user = await fetchSocialUser(req, level);
  if (!user) {
    res.status(401).json({ error: 'Sign in required' });
    return;
  }

  const toUser = typeof req.body?.toUser === 'string' ? req.body.toUser.trim() : '';
  const csrf =
    (typeof req.headers['x-csrf-token'] === 'string' && req.headers['x-csrf-token']) ||
    (typeof req.body?.csrfToken === 'string' && req.body.csrfToken) ||
    '';

  if (level === 'impossible' && csrf !== getSocialCsrf(user.username)) {
    res.status(403).json({ error: 'Invalid or missing anti-CSRF token' });
    return;
  }

  if (!toUser) {
    res.status(400).json({ error: 'Recipient username required' });
    return;
  }

  const db = await getDb();
  const stmt = db.prepare('INSERT INTO social_friend_requests (from_user, to_user, status) VALUES (?, ?, ?)');
  try {
    stmt.run([user.username, toUser, 'pending']);
  } finally {
    stmt.free();
  }
  persistDb();
  res.status(201).json({ sent: true, from: user.username, to: toUser });
});

socialApiRouter.patch('/profile', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const user = await fetchSocialUser(req, level);
  if (!user) {
    res.status(401).json({ error: 'Sign in required' });
    return;
  }

  const csrf =
    (typeof req.headers['x-csrf-token'] === 'string' && req.headers['x-csrf-token']) ||
    (typeof req.body?.csrfToken === 'string' && req.body.csrfToken) ||
    '';
  if (level === 'impossible' && csrf !== getSocialCsrf(user.username)) {
    res.status(403).json({ error: 'Invalid anti-CSRF token' });
    return;
  }

  const bio = typeof req.body?.bio === 'string' ? req.body.bio : user.bio;
  const displayName = typeof req.body?.displayName === 'string' ? req.body.displayName : user.display_name;

  const db = await getDb();
  const stmt = db.prepare('UPDATE social_users SET bio = ?, display_name = ? WHERE id = ?');
  try {
    stmt.run([applySocialXssFilter(bio, level), displayName, user.id]);
  } finally {
    stmt.free();
  }
  persistDb();
  res.json({ updated: true, bio });
});

// Avatar File Upload
socialApiRouter.post('/avatar', avatarUpload.single('file'), async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const user = await fetchSocialUser(req, level);
  const file = req.file;
  if (!file) {
    res.status(400).json({ error: 'No avatar file provided' });
    return;
  }

  const ext = path.posix.extname(file.originalname.toLowerCase());
  const magic = detectMagicBytes(file.buffer);

  if (level === 'impossible') {
    if (!magic || (magic.ext !== '.png' && magic.ext !== '.jpg') || file.originalname.split('.').length !== 2) {
      res.status(400).json({ error: 'Rejected: valid PNG or JPEG magic bytes required' });
      return;
    }
  } else if (level === 'high') {
    if (ext !== '.png' && ext !== '.jpg' && ext !== '.svg') {
      res.status(400).json({ error: 'Rejected: only .png, .jpg, or .svg allowed' });
      return;
    }
  } else if (level === 'medium') {
    if (file.mimetype !== 'image/png' && file.mimetype !== 'image/jpeg') {
      res.status(400).json({ error: 'Rejected: Content-Type must be image/png or image/jpeg' });
      return;
    }
  }

  const id = `avatar-${crypto.randomBytes(4).toString('hex')}`;
  persistUploadBlob({
    id,
    target: 'social',
    ownerUsername: user?.username ?? 'guest',
    originalName: file.originalname,
    storedName: level === 'impossible' ? `${id}${magic?.ext ?? '.png'}` : file.originalname,
    declaredMime: file.mimetype,
    detectedType: magic ? magic.mime : 'non-binary / script',
    shareToken: id,
    isPublic: true,
    size: file.size,
    data: file.buffer,
    uploadedAt: new Date().toISOString(),
  });

  res.status(201).json({
    uploaded: true,
    id,
    serveUrl: `/api/targets/social/avatar/${id}`,
    detectedType: magic ? magic.mime : 'non-binary / script',
  });
});

socialApiRouter.get('/avatar/:id', (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const item = uploadBlobStore.get(String(req.params.id));
  if (!item || item.target !== 'social') {
    res.status(404).json({ error: 'Avatar not found' });
    return;
  }

  if (level === 'impossible') {
    res.setHeader('Content-Type', item.detectedType);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'");
  } else {
    res.setHeader('Content-Type', item.declaredMime || 'application/octet-stream');
  }
  res.send(item.data);
});

// Open Redirect endpoint
socialApiRouter.get('/redirect', (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const nextUrl = typeof req.query.next === 'string' ? req.query.next.trim() : '/target/social';
  const inspectOnly = req.query.inspect === 'true';

  let allowed = false;
  if (level === 'low') {
    allowed = Boolean(nextUrl);
  } else if (level === 'medium') {
    // Medium flaw: blocks http:// only, allowing https:// or //evil.example
    allowed = !nextUrl.toLowerCase().startsWith('http://');
  } else if (level === 'high') {
    // High flaw: substring check
    allowed = nextUrl.startsWith('/') || nextUrl.toLowerCase().includes('pulsecircle.local');
  } else {
    // Impossible: single leading slash relative path only
    allowed = nextUrl.startsWith('/') && !nextUrl.startsWith('//') && !nextUrl.includes('\\');
  }

  if (!allowed) {
    res.status(400).json({ error: 'Blocked unsafe external redirect target' });
    return;
  }

  if (inspectOnly) {
    res.json({
      redirectTarget: nextUrl,
      level,
      externalRedirect: /^https?:|^\/\//i.test(nextUrl),
    });
    return;
  }

  res.redirect(302, nextUrl);
});

// Origin-isolated HTML Sandbox views for Stored & Reflected XSS on PulseCircle
const socialSandboxStyle = `
  body { font-family: system-ui, -apple-system, sans-serif; margin: 0; padding: 14px; background: #f8fafc; color: #0f172a; font-size: 13px; }
  .card { background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; margin-bottom: 10px; }
  .author { font-weight: 600; color: #0f172a; }
  .meta { font-size: 11px; color: #64748b; margin-bottom: 4px; }
  .canary { font-family: monospace; font-size: 11px; padding: 8px; background: #eef2ff; border: 1px solid #c7d2fe; border-radius: 6px; margin-top: 8px; }
`;

socialSandboxRouter.get('/:level/feed', async (req: Request, res: Response) => {
  const level = normalizeLevel(req.params.level);
  const db = await getDb();
  const posts = rowsFromExec(db.exec('SELECT * FROM social_posts ORDER BY id DESC'));

  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  if (level === 'impossible') {
    res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'");
    res.setHeader('X-Content-Type-Options', 'nosniff');
  }

  const htmlItems = posts
    .map((p) => {
      const author = level === 'impossible' ? escapeHtml(String(p.author_name)) : String(p.author_name);
      const content =
        level === 'impossible'
          ? escapeHtml(String(p.content))
          : applySocialXssFilter(String(p.content), level);
      return `<div class="card"><div class="meta"><span class="author">${author}</span> · @${escapeHtml(String(p.author_username))}</div><div>${content}</div></div>`;
    })
    .join('\n');

  res.send(`<!doctype html><html><head><meta charset="utf-8"><style>${socialSandboxStyle}</style></head><body>
    ${level !== 'impossible' ? '<script>document.cookie="pulse_session=social_demo_token_331; path=/sandbox/social";</script>' : ''}
    ${htmlItems}
    <div id="xss-canary" class="canary">Feed Sandbox Canary (${level})</div>
  </body></html>`);
});

socialSandboxRouter.get('/:level/search', (req: Request, res: Response) => {
  const level = normalizeLevel(req.params.level);
  const q = typeof req.query.q === 'string' ? req.query.q : '';
  const rendered = level === 'impossible' ? escapeHtml(q) : applySocialXssFilter(q, level);

  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  if (level === 'impossible') {
    res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'");
    res.setHeader('X-Content-Type-Options', 'nosniff');
  }

  res.send(`<!doctype html><html><head><meta charset="utf-8"><style>${socialSandboxStyle}</style></head><body>
    ${level !== 'impossible' ? '<script>document.cookie="pulse_session=social_reflect_token_512; path=/sandbox/social";</script>' : ''}
    <div class="card"><div class="meta">PulseCircle Member &amp; Tag Search</div><div id="search-results">Results for: ${rendered}</div></div>
    <div id="xss-canary" class="canary">Search Sandbox Canary (${level})</div>
  </body></html>`);
});
