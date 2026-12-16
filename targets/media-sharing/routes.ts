import crypto from 'node:crypto';
import path from 'node:path';
import { Router, type Request, type Response } from 'express';
import multer from 'multer';
import { getDb, persistUploadBlob, uploadBlobStore } from '../../database/db.ts';
import { detectMagicBytes, getRequestLevel, signValue, verifySignedValue } from '../../shared/security.ts';
import { PUBLIC_DOCS_ROOT, SYNTHETIC_FS } from '../../shared/syntheticEnv.ts';
import type { SecurityLevel } from '../../shared/types.ts';

const router = Router();

const mediaUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 512 * 1024 },
});

interface MediaUser {
  id: number;
  username: string;
  plan: string;
}

async function fetchMediaUser(req: Request, level: SecurityLevel): Promise<MediaUser | null> {
  const rawSid =
    (typeof req.headers['x-media-sid'] === 'string' && req.headers['x-media-sid']) ||
    (typeof req.cookies?.media_sid === 'string' ? req.cookies.media_sid : '');
  if (!rawSid) return null;

  const username = level === 'impossible' ? verifySignedValue(rawSid) : rawSid;
  if (!username) return null;

  const db = await getDb();
  const stmt = db.prepare('SELECT id, username, plan FROM media_users WHERE username = ?');
  try {
    stmt.bind([username]);
    return stmt.step() ? (stmt.getAsObject() as unknown as MediaUser) : null;
  } finally {
    stmt.free();
  }
}

router.post('/login', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  const db = await getDb();
  const stmt = db.prepare('SELECT id, username, plan FROM media_users WHERE username = ? AND password = ?');
  let user: MediaUser | null = null;
  try {
    stmt.bind([username, password]);
    if (stmt.step()) user = stmt.getAsObject() as unknown as MediaUser;
  } finally {
    stmt.free();
  }

  if (!user) {
    res.status(401).json({ error: 'Invalid CloudVault credentials' });
    return;
  }

  const sid = level === 'impossible' ? signValue(user.username) : user.username;
  res.cookie('media_sid', sid, {
    httpOnly: level === 'impossible',
    sameSite: level === 'impossible' ? 'strict' : 'lax',
    path: '/',
  });
  res.json({ authenticated: true, level, user });
});

router.post('/register', async (req: Request, res: Response) => {
  const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  if (!username || !password) {
    res.status(400).json({ error: 'Username and password required' });
    return;
  }
  const db = await getDb();
  const check = db.prepare('SELECT id FROM media_users WHERE username = ?');
  try {
    check.bind([username]);
    if (check.step()) {
      res.status(409).json({ error: 'Account already exists' });
      return;
    }
  } finally {
    check.free();
  }
  const ins = db.prepare('INSERT INTO media_users (username, password, plan) VALUES (?, ?, ?)');
  try {
    ins.run([username, password, 'Starter']);
  } finally {
    ins.free();
  }
  res.status(201).json({ registered: true, username });
});

router.post('/logout', (_req: Request, res: Response) => {
  res.clearCookie('media_sid', { path: '/' });
  res.json({ loggedOut: true });
});

router.get('/files', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const user = await fetchMediaUser(req, level);

  const items = Array.from(uploadBlobStore.values())
    .filter((entry) => entry.target === 'media')
    .filter((entry) => entry.isPublic || (user && entry.ownerUsername === user.username))
    .map((entry) => ({
      id: entry.id,
      ownerUsername: entry.ownerUsername,
      originalName: entry.originalName,
      storedName: entry.storedName,
      declaredMime: entry.declaredMime,
      detectedType: entry.detectedType,
      shareToken: entry.shareToken,
      isPublic: entry.isPublic,
      size: entry.size,
      uploadedAt: entry.uploadedAt,
      downloadUrl: `/api/targets/media/files/${entry.id}`,
    }));

  res.json({ level, user, files: items });
});

// File Upload, Extension/MIME Spoofing, and SVG XSS
router.post('/upload', mediaUpload.single('file'), async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const user = await fetchMediaUser(req, level);
  const file = req.file;

  if (!file) {
    res.status(400).json({ error: 'No file uploaded' });
    return;
  }

  const lowerName = file.originalname.toLowerCase();
  const ext = path.posix.extname(lowerName);
  const magic = detectMagicBytes(file.buffer);
  let warning: string | null = null;

  if (level === 'impossible') {
    const baseParts = file.originalname.split('.');
    if (baseParts.length !== 2 || !magic) {
      res.status(400).json({
        error: 'Rejected: single extension and valid PNG, JPEG, or PDF magic bytes required',
      });
      return;
    }
    if (magic.ext !== ext) {
      res.status(400).json({ error: 'Rejected: file extension does not match binary magic bytes' });
      return;
    }
  } else if (level === 'high') {
    // High flaw: checks magic bytes OR accepts inline SVG without sanitization
    if (ext === '.svg') {
      warning = 'SVG accepted without script/event sanitization';
    } else if (!magic) {
      res.status(400).json({ error: 'Rejected: binary magic bytes missing (SVG still allowed)' });
      return;
    }
  } else if (level === 'medium') {
    // Medium flaw: validates Content-Type header or allows double extensions like avatar.png.html
    const allowedMimes = ['image/png', 'image/jpeg', 'application/pdf', 'image/svg+xml'];
    if (!allowedMimes.includes(file.mimetype)) {
      res.status(400).json({ error: 'Rejected: Content-Type header must be image/png, image/jpeg, image/svg+xml, or application/pdf' });
      return;
    }
    if (!magic) warning = 'Content-Type spoofed or SVG payload accepted without magic-byte verification';
  } else {
    if (!magic) warning = 'Non-binary or script-like file accepted without restriction';
  }

  const id = `media-${crypto.randomBytes(4).toString('hex')}`;
  const shareToken =
    level === 'impossible'
      ? crypto.randomBytes(16).toString('hex')
      : `share-${1003 + uploadBlobStore.size}`;
  const storedName = level === 'impossible' ? `${crypto.randomUUID()}${magic!.ext}` : file.originalname;

  persistUploadBlob({
    id,
    target: 'media',
    ownerUsername: user?.username ?? 'guest',
    originalName: file.originalname,
    storedName,
    declaredMime: file.mimetype,
    detectedType: magic ? magic.mime : ext === '.svg' ? 'image/svg+xml' : 'text/plain',
    shareToken,
    isPublic: true,
    size: file.size,
    data: file.buffer,
    uploadedAt: new Date().toISOString(),
  });

  res.status(201).json({
    uploaded: true,
    level,
    id,
    storedName,
    shareToken,
    detectedType: magic ? magic.mime : 'unverified',
    downloadUrl: `/api/targets/media/files/${id}`,
    warning,
  });
});

router.get('/files/:id', (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const item = uploadBlobStore.get(String(req.params.id));
  if (!item || item.target !== 'media') {
    res.status(404).json({ error: 'Media asset not found' });
    return;
  }

  if (level === 'impossible') {
    res.setHeader('Content-Type', item.detectedType);
    res.setHeader('Content-Disposition', `attachment; filename="${item.storedName}"`);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'");
  } else {
    // Vulnerable: serves declared MIME (e.g., image/svg+xml or text/html) inline
    const inlineMime = item.originalName.endsWith('.svg')
      ? 'image/svg+xml'
      : item.originalName.endsWith('.html')
        ? 'text/html; charset=utf-8'
        : item.declaredMime || 'application/octet-stream';
    res.setHeader('Content-Type', inlineMime);
  }
  res.send(item.data);
});

// Predictable Share Token / Information Disclosure
router.get('/share/:token', (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const token = String(req.params.token);
  const item = Array.from(uploadBlobStore.values()).find(
    (entry) => entry.target === 'media' && entry.shareToken === token,
  );

  if (!item) {
    res.status(404).json({ error: 'Shared link expired or not found' });
    return;
  }

  if (level === 'impossible' && !item.isPublic) {
    res.status(403).json({ error: 'Forbidden: private asset requires authenticated owner access' });
    return;
  }

  res.json({
    level,
    id: item.id,
    ownerUsername: item.ownerUsername,
    originalName: item.originalName,
    isPublic: item.isPublic,
    previewText: item.data.toString('utf8'),
  });
});

// Path Traversal & LFI strictly over Synthetic VFS
router.get('/docs', (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const rawFile = typeof req.query.file === 'string' ? req.query.file : 'welcome.md';

  let candidate = rawFile;
  if (level === 'medium') {
    candidate = candidate.replace(/\.\.\//g, '');
  } else if (level === 'high') {
    try {
      candidate = decodeURIComponent(candidate);
    } catch {
      res.status(400).json({ error: 'Malformed encoding' });
      return;
    }
    if (!candidate.startsWith('docs/')) {
      res.status(400).json({ error: 'High guard requires path prefix docs/' });
      return;
    }
  } else if (level === 'impossible') {
    const cleanName = path.posix.basename(candidate);
    if (!/^[a-zA-Z0-9._-]+$/.test(cleanName) || cleanName !== candidate) {
      res.status(400).json({ error: 'Rejected: simple filename inside public docs root required' });
      return;
    }
    const safePath = path.posix.resolve(PUBLIC_DOCS_ROOT, cleanName);
    if (!safePath.startsWith(`${PUBLIC_DOCS_ROOT}/`)) {
      res.status(403).json({ error: 'Forbidden path outside public docs root' });
      return;
    }
    const entry = SYNTHETIC_FS[safePath];
    if (!entry) {
      res.status(404).json({ error: 'Document not found' });
      return;
    }
    res.json({ level, resolvedPath: safePath, content: entry.content });
    return;
  }

  const resolvedPath = candidate.startsWith('/')
    ? path.posix.normalize(candidate)
    : path.posix.resolve(PUBLIC_DOCS_ROOT, candidate);

  const entry = SYNTHETIC_FS[resolvedPath];
  if (!entry) {
    res.status(404).json({
      error: `Synthetic VFS file not found: ${resolvedPath}`,
      resolvedPath,
      hint: 'Available synthetic targets include /srv/app/config/app-secrets.env and /etc/passwd',
    });
    return;
  }

  res.json({ level, resolvedPath, content: entry.content });
});

// XML Metadata Importer with Synthetic XXE Expansion (strictly Synthetic VFS)
router.post('/import-xml', (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const xml = typeof req.body?.xml === 'string' ? req.body.xml : '';

  if (!xml.trim()) {
    res.status(400).json({ error: 'XML payload is required' });
    return;
  }

  if (level === 'impossible') {
    if (/<!DOCTYPE|<!ENTITY/i.test(xml)) {
      res.status(400).json({ error: 'Rejected: DTD and external XML entity declarations are disabled' });
      return;
    }
  } else if (level === 'medium') {
    if (/<!ENTITY\s+\w+\s+SYSTEM\s+["']file:\/\/\/etc\/passwd["']/i.test(xml)) {
      res.status(400).json({ error: 'Blocked direct /etc/passwd entity in Medium filter' });
      return;
    }
  }

  // Parse entity declarations like <!ENTITY xxe SYSTEM "file:///etc/passwd">
  const entityMap = new Map<string, string>();
  const entityRegex = /<!ENTITY\s+([a-zA-Z0-9_-]+)\s+(?:SYSTEM\s+)?["']([^"']+)["']\s*>/gi;
  let match: RegExpExecArray | null;
  while ((match = entityRegex.exec(xml)) !== null) {
    const [, name, target] = match;
    if (level !== 'impossible' && target.startsWith('file://')) {
      const vfsPath = path.posix.normalize(target.replace(/^file:\/\//, ''));
      const fileEntry = SYNTHETIC_FS[vfsPath];
      entityMap.set(name, fileEntry ? fileEntry.content : `[Synthetic VFS: ${vfsPath} not found]`);
    } else if (!target.startsWith('file://')) {
      entityMap.set(name, target);
    }
  }

  let resolvedXml = xml;
  for (const [name, value] of entityMap.entries()) {
    resolvedXml = resolvedXml.replace(new RegExp(`&${name};`, 'g'), value);
  }

  const titleMatch = resolvedXml.match(/<title>([\s\S]*?)<\/title>/i);
  const authorMatch = resolvedXml.match(/<author>([\s\S]*?)<\/author>/i);

  res.json({
    imported: true,
    level,
    parsedMetadata: {
      title: titleMatch ? titleMatch[1] : 'Untitled Asset',
      author: authorMatch ? authorMatch[1] : 'Unknown',
    },
    resolvedEntities: Array.from(entityMap.keys()),
  });
});

// Unsafe File Processing / Command Injection Concept (Synthetic Dispatcher ONLY — never child_process)
router.post('/convert', (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const filename = typeof req.body?.filename === 'string' ? req.body.filename : 'welcome.md';
  const format = typeof req.body?.format === 'string' ? req.body.format : 'webp';

  if (level === 'impossible') {
    if (!/^[a-zA-Z0-9._-]{1,64}$/.test(filename) || !/^(webp|png|jpg)$/.test(format)) {
      res.status(400).json({ error: 'Rejected: strict filename allowlist and fixed format enum required' });
      return;
    }
    res.json({
      level,
      mode: 'argument-array-no-shell',
      commandPreview: ['imgconv', '--input', filename, '--format', format],
      output: `Converted ${filename} cleanly using argument vector (no shell interpolation).`,
    });
    return;
  }

  if (level === 'medium' && (filename.includes(';') || filename.includes('&&'))) {
    res.status(400).json({ error: 'Blocked ; and && separators in Medium filter' });
    return;
  }
  if (level === 'high' && /[;&|]/.test(filename)) {
    res.status(400).json({ error: 'Blocked ; & | operators in High filter (backticks/newlines unchecked)' });
    return;
  }

  const shellString = `imgconv --input ${filename} --format ${format}`;
  // Purely synthetic command-separator parser — zero host OS execution
  const injectedMatch = filename.match(/(?:;|&&|\|\||\||\n)\s*(cat|id|whoami|ls)\s*([^\n`]*)/i) || filename.match(/`([^`]+)`/);
  let simulatedOutput = `Synthetic imgconv processed "${filename}" -> ${filename}.${format}`;
  let commandOutput: string | null = null;

  if (injectedMatch) {
    const rawCmd = (injectedMatch[1] || '').trim();
    const arg = (injectedMatch[2] || '').trim();
    if (rawCmd.startsWith('cat') || rawCmd.includes('cat ')) {
      const targetPath = arg || rawCmd.replace(/^cat\s+/, '').trim();
      const entry = SYNTHETIC_FS[path.posix.normalize(targetPath)];
      commandOutput = entry ? entry.content : `cat: ${targetPath}: No such synthetic file`;
    } else if (rawCmd === 'id') {
      commandOutput = 'uid=1000(vaultsvc) gid=1000(vaultsvc) groups=1000(vaultsvc) [synthetic-sandbox]';
    } else if (rawCmd === 'whoami') {
      commandOutput = 'vaultsvc [synthetic-sandbox]';
    } else if (rawCmd === 'ls') {
      commandOutput = Object.keys(SYNTHETIC_FS).join('\n');
    } else {
      commandOutput = `Synthetic shell parsed trailing command: ${rawCmd}`;
    }
    simulatedOutput = `${simulatedOutput}\n${commandOutput}`;
  }

  res.json({
    level,
    shellCommandPreview: shellString,
    simulatedOutput,
    commandOutput,
  });
});

// Realistic Synthetic System Diagnostics (Ping / Host Check — zero host OS execution)
router.post('/diagnostics', (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const hostInput = typeof req.body?.host === 'string' ? req.body.host.trim() : '127.0.0.1';

  if (level === 'impossible') {
    if (!/^[a-zA-Z0-9.-]{1,64}$/.test(hostInput)) {
      res.status(400).json({ error: 'Rejected: strict hostname / IPv4 allowlist check failed' });
      return;
    }
    res.json({
      level,
      mode: 'argument-array-no-shell',
      commandPreview: ['ping', '-c', '2', hostInput],
      output: [
        `PING ${hostInput} (127.0.0.1): 56 data bytes`,
        `64 bytes from 127.0.0.1: icmp_seq=0 ttl=64 time=0.042 ms`,
        `64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.039 ms`,
        `--- ${hostInput} ping statistics ---`,
        `2 packets transmitted, 2 received, 0% packet loss`,
      ].join('\n'),
    });
    return;
  }

  if (level === 'medium' && (hostInput.includes(';') || hostInput.includes('&&'))) {
    res.status(400).json({ error: 'Blocked ; and && separators in Medium filter' });
    return;
  }
  if (level === 'high' && /[;&|]/.test(hostInput)) {
    res.status(400).json({ error: 'Blocked ; & | operators in High filter (newline / backtick unchecked)' });
    return;
  }

  const baseHost = hostInput.split(/[;&|\n`]/)[0].trim() || '127.0.0.1';
  const pingOutput = [
    `PING ${baseHost} (127.0.0.1): 56 data bytes`,
    `64 bytes from 127.0.0.1: icmp_seq=0 ttl=64 time=0.045 ms`,
    `--- ${baseHost} ping statistics ---`,
    `1 packet transmitted, 1 received, 0% packet loss`,
  ].join('\n');

  const injectedMatch =
    hostInput.match(/(?:;|&&|\|\||\||\n)\s*(cat|id|whoami|ls)\s*([^\n`]*)/i) ||
    hostInput.match(/`([^`]+)`/);

  let commandOutput: string | null = null;
  if (injectedMatch) {
    const rawCmd = (injectedMatch[1] || '').trim();
    const arg = (injectedMatch[2] || '').trim();
    if (rawCmd.toLowerCase().startsWith('cat')) {
      const targetPath = arg || rawCmd.replace(/^cat\s+/i, '').trim();
      const entry = SYNTHETIC_FS[path.posix.normalize(targetPath)];
      commandOutput = entry ? entry.content : `cat: ${targetPath}: No such synthetic file`;
    } else if (rawCmd.toLowerCase() === 'id') {
      commandOutput = 'uid=1000(netops) gid=1000(netops) groups=1000(netops) [synthetic-sandbox]';
    } else if (rawCmd.toLowerCase() === 'whoami') {
      commandOutput = 'netops [synthetic-sandbox]';
    } else if (rawCmd.toLowerCase() === 'ls') {
      commandOutput = Object.keys(SYNTHETIC_FS).join('\n');
    } else {
      commandOutput = `Synthetic shell parsed trailing command: ${rawCmd}`;
    }
  }

  res.json({
    level,
    shellCommandPreview: `ping -c 1 ${hostInput}`,
    output: commandOutput ? `${pingOutput}\n\n${commandOutput}` : pingOutput,
    commandOutput,
  });
});

export default router;
