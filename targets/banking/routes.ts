import crypto from 'node:crypto';
import { Router, type Request, type Response } from 'express';
import { getDb, persistDb, rowsFromExec, runtimeState } from '../../database/db.ts';
import { getRequestLevel, signValue, verifySignedValue } from '../../shared/security.ts';
import type { SecurityLevel } from '../../shared/types.ts';

const router = Router();

interface BankUser {
  id: number;
  username: string;
  full_name: string;
  email: string;
  role: string;
  phone: string;
}

function resolveBankSession(req: Request, level: SecurityLevel): BankUser | null {
  const rawSid = typeof req.cookies?.bank_sid === 'string' ? req.cookies.bank_sid : '';
  if (!rawSid) return null;

  let username: string | null = null;
  if (level === 'impossible') {
    username = verifySignedValue(rawSid);
  } else if (level === 'high') {
    try {
      username = Buffer.from(rawSid, 'base64').toString('utf8');
    } catch {
      username = null;
    }
  } else {
    username = runtimeState.bankFixatedSessions.get(rawSid) ?? rawSid;
  }

  if (!username) return null;
  return null; // Resolved async below
}

async function fetchBankUserFromRequest(req: Request, level: SecurityLevel): Promise<BankUser | null> {
  const rawSid =
    (typeof req.headers['x-bank-sid'] === 'string' && req.headers['x-bank-sid']) ||
    (typeof req.cookies?.bank_sid === 'string' ? req.cookies.bank_sid : '');
  if (!rawSid) return null;

  let username: string | null = null;
  if (level === 'impossible') {
    username = verifySignedValue(rawSid);
  } else if (level === 'high') {
    try {
      username = Buffer.from(rawSid, 'base64').toString('utf8');
    } catch {
      username = null;
    }
  } else {
    username = runtimeState.bankFixatedSessions.get(rawSid) ?? rawSid;
  }

  if (!username) return null;
  const db = await getDb();
  const stmt = db.prepare('SELECT id, username, full_name, email, role, phone FROM bank_users WHERE username = ?');
  try {
    stmt.bind([username]);
    if (stmt.step()) {
      return stmt.getAsObject() as unknown as BankUser;
    }
    return null;
  } finally {
    stmt.free();
  }
}

function getExpectedCsrf(username: string, level: SecurityLevel): string {
  if (level === 'low' || level === 'medium') return 'bank_static_csrf_123';
  return crypto.createHash('sha256').update(`bank-csrf-${username}`).digest('hex').slice(0, 24);
}

// Keep unused reference check clean
void resolveBankSession;

router.use((req, res, next) => {
  const level = getRequestLevel(req);
  if (level === 'impossible') {
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', "frame-ancestors 'none'");
    res.setHeader('X-Content-Type-Options', 'nosniff');
  }
  next();
});

router.post('/login', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const username = typeof req.body?.username === 'string' ? req.body.username : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const fixatedSid =
    (typeof req.body?.sid === 'string' && req.body.sid) ||
    (typeof req.query?.sid === 'string' && req.query.sid) ||
    '';

  const db = await getDb();
  let user: BankUser | null = null;
  let executedQuery: string | undefined;

  if (level === 'impossible') {
    const stmt = db.prepare(
      'SELECT id, username, full_name, email, role, phone FROM bank_users WHERE username = ? AND password = ?',
    );
    try {
      stmt.bind([username.trim(), password]);
      if (stmt.step()) {
        user = stmt.getAsObject() as unknown as BankUser;
      }
    } finally {
      stmt.free();
    }
  } else {
    let effUser = username;
    let effPass = password;
    if (level === 'medium') {
      if (/\b(OR|UNION)\b/.test(username) || username.includes('--')) {
        res.status(400).json({ error: 'Blocked by Medium input filter' });
        return;
      }
    } else if (level === 'high') {
      if (username.includes('--')) {
        res.status(400).json({ error: 'Blocked by High input filter' });
        return;
      }
      effUser = username.replace(/or/gi, '').replace(/union/gi, '');
      effPass = password.replace(/or/gi, '');
    }

    executedQuery = `SELECT id, username, full_name, email, role, phone FROM bank_users WHERE username = '${effUser}' AND password = '${effPass}'`;
    try {
      const rows = rowsFromExec(db.exec(executedQuery));
      if (rows.length > 0) {
        user = rows[0] as unknown as BankUser;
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
    res.status(401).json({ error: 'Invalid banking credentials', ...(executedQuery ? { executedQuery } : {}) });
    return;
  }

  let cookieSid: string;
  if (level === 'impossible') {
    cookieSid = signValue(user.username);
  } else if (level === 'high') {
    cookieSid = Buffer.from(user.username).toString('base64');
  } else if (fixatedSid) {
    // Session fixation vulnerability on low/medium
    runtimeState.bankFixatedSessions.set(fixatedSid, user.username);
    cookieSid = fixatedSid;
  } else {
    cookieSid = user.username;
  }

  res.cookie('bank_sid', cookieSid, {
    httpOnly: level === 'impossible',
    sameSite: level === 'impossible' ? 'strict' : 'lax',
    path: '/',
  });

  res.json({
    authenticated: true,
    level,
    user,
    sessionFixated: Boolean(fixatedSid && (level === 'low' || level === 'medium')),
    csrfToken: getExpectedCsrf(user.username, level),
    ...(executedQuery ? { executedQuery } : {}),
  });
});

router.post('/register', async (req: Request, res: Response) => {
  const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const fullName = typeof req.body?.fullName === 'string' ? req.body.fullName.trim() : '';
  const email = typeof req.body?.email === 'string' ? req.body.email.trim() : '';

  if (!username || !password || !fullName) {
    res.status(400).json({ error: 'Username, password, and full name are required' });
    return;
  }

  const db = await getDb();
  const check = db.prepare('SELECT id FROM bank_users WHERE username = ?');
  try {
    check.bind([username]);
    if (check.step()) {
      res.status(409).json({ error: 'Username already registered' });
      return;
    }
  } finally {
    check.free();
  }

  const insertUser = db.prepare(
    'INSERT INTO bank_users (username, password, full_name, email, role, phone) VALUES (?, ?, ?, ?, ?, ?)',
  );
  try {
    insertUser.run([username, password, fullName, email || `${username}@apextrust.local`, 'customer', '+1-555-0150']);
  } finally {
    insertUser.free();
  }

  const idRows = rowsFromExec(db.exec('SELECT last_insert_rowid() AS id'));
  const newUserId = Number(idRows[0]?.id ?? 99);
  const newAccountId = String(100100 + newUserId);

  const insertAcct = db.prepare(
    'INSERT INTO bank_accounts (account_id, user_id, account_type, balance_cents, statement_note) VALUES (?, ?, ?, ?, ?)',
  );
  try {
    insertAcct.run([newAccountId, newUserId, 'Premier Checking', 50000, 'Welcome bonus funded']);
  } finally {
    insertAcct.free();
  }

  persistDb();
  res.status(201).json({
    registered: true,
    user: { id: newUserId, username, fullName, accountId: newAccountId },
  });
});

router.post('/logout', (_req: Request, res: Response) => {
  res.clearCookie('bank_sid', { path: '/' });
  res.json({ loggedOut: true });
});

router.get('/me', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const user = await fetchBankUserFromRequest(req, level);
  if (!user) {
    res.status(401).json({ error: 'Not signed in' });
    return;
  }

  const db = await getDb();
  const stmt = db.prepare('SELECT * FROM bank_accounts WHERE user_id = ?');
  const accounts: Array<Record<string, unknown>> = [];
  try {
    stmt.bind([user.id]);
    while (stmt.step()) {
      accounts.push(stmt.getAsObject());
    }
  } finally {
    stmt.free();
  }

  res.json({
    level,
    user,
    accounts,
    csrfToken: getExpectedCsrf(user.username, level),
  });
});

// IDOR & Broken Access Control on account statements
router.get('/accounts/:accountId', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const accountId = String(req.params.accountId);
  const user = await fetchBankUserFromRequest(req, level);

  if (!user && level !== 'low') {
    res.status(401).json({ error: 'Authentication required' });
    return;
  }

  const db = await getDb();
  const stmt = db.prepare('SELECT * FROM bank_accounts WHERE account_id = ?');
  let account: Record<string, unknown> | null = null;
  try {
    stmt.bind([accountId]);
    if (stmt.step()) {
      account = stmt.getAsObject();
    }
  } finally {
    stmt.free();
  }

  if (!account) {
    res.status(404).json({ error: 'Account not found' });
    return;
  }

  if (level === 'impossible') {
    if (!user || (Number(account.user_id) !== user.id && user.role !== 'admin')) {
      res.status(403).json({ error: 'Forbidden: account does not belong to authenticated customer' });
      return;
    }
  } else if (level === 'high') {
    // High flaw: trusts X-Account-Override header if supplied
    const override = req.headers['x-account-override'];
    if (override !== 'true' && user && Number(account.user_id) !== user.id && user.role !== 'admin') {
      res.status(403).json({ error: 'Forbidden: account ownership mismatch' });
      return;
    }
  } else if (level === 'medium') {
    if (accountId === '900001' && user?.role !== 'admin') {
      res.status(403).json({ error: 'Treasury account restricted (customer accounts still unprotected)' });
      return;
    }
  }

  const txStmt = db.prepare('SELECT * FROM bank_transactions WHERE account_id = ? ORDER BY id DESC');
  const transactions: Array<Record<string, unknown>> = [];
  try {
    txStmt.bind([accountId]);
    while (txStmt.step()) {
      transactions.push(txStmt.getAsObject());
    }
  } finally {
    txStmt.free();
  }

  res.json({ level, account, transactions });
});

// SQL Injection in transaction search
router.get('/transactions', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const user = await fetchBankUserFromRequest(req, level);
  const accountId = typeof req.query.accountId === 'string' ? req.query.accountId : '100041';
  const q = typeof req.query.q === 'string' ? req.query.q : '';
  const db = await getDb();

  if (level === 'impossible') {
    if (!user) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }
    const stmt = db.prepare(
      `SELECT t.id, t.account_id, t.counterparty, t.amount_cents, t.direction, t.memo, t.created_at
       FROM bank_transactions t
       JOIN bank_accounts a ON a.account_id = t.account_id
       WHERE t.account_id = ? AND a.user_id = ? AND (t.counterparty LIKE ? OR t.memo LIKE ?)
       ORDER BY t.id DESC`,
    );
    try {
      const pattern = `%${q}%`;
      stmt.bind([accountId, user.id, pattern, pattern]);
      const rows: Array<Record<string, unknown>> = [];
      while (stmt.step()) rows.push(stmt.getAsObject());
      res.json({ level, transactions: rows });
    } finally {
      stmt.free();
    }
    return;
  }

  let effectiveQ = q;
  if (level === 'medium' && /\b(UNION|SELECT|OR)\b/.test(q)) {
    res.status(400).json({ error: 'Blocked by Medium filter' });
    return;
  }
  if (level === 'high') {
    if (q.includes('--')) {
      res.status(400).json({ error: 'Blocked by High filter' });
      return;
    }
    effectiveQ = q.replace(/union/gi, '').replace(/select/gi, '');
  }

  const query = `SELECT id, account_id, counterparty, amount_cents, direction, memo FROM bank_transactions WHERE account_id = '${accountId}' AND (counterparty || ' ' || memo) LIKE '%${effectiveQ}%'`;
  try {
    const rows = rowsFromExec(db.exec(query));
    res.json({ level, transactions: rows, executedQuery: query });
  } catch (err) {
    res.status(400).json({
      error: `SQLite Error: ${err instanceof Error ? err.message : 'Query error'}`,
      executedQuery: query,
    });
  }
});

// Boolean Blind SQL Injection (returns existence oracle only, no row data or SQL errors)
router.get('/blind-user', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const rawId = typeof req.query.id === 'string' ? req.query.id : '1';
  const db = await getDb();

  if (level === 'impossible') {
    const parsedId = Number(rawId);
    if (!Number.isInteger(parsedId) || parsedId <= 0) {
      res.status(400).json({ level, exists: false, message: 'User ID must be a positive integer.' });
      return;
    }
    const stmt = db.prepare('SELECT id FROM bank_users WHERE id = ?');
    try {
      stmt.bind([parsedId]);
      const exists = stmt.step();
      res.json({
        level,
        exists,
        message: exists ? 'User ID exists in the database.' : 'User ID is MISSING from the database.',
      });
    } finally {
      stmt.free();
    }
    return;
  }

  let effectiveId = rawId;
  if (level === 'medium' && /\bOR\b/i.test(rawId)) {
    res.status(400).json({ level, exists: false, message: 'Blocked by Medium filter.' });
    return;
  }
  if (level === 'high') {
    effectiveId = rawId.replace(/--/g, '').replace(/#/g, '');
  }

  const query =
    level === 'low'
      ? `SELECT id FROM bank_users WHERE id = '${effectiveId}'`
      : `SELECT id FROM bank_users WHERE id = ${effectiveId}`;

  try {
    const rows = rowsFromExec(db.exec(query));
    const exists = rows.length > 0;
    res.json({
      level,
      exists,
      message: exists ? 'User ID exists in the database.' : 'User ID is MISSING from the database.',
    });
  } catch {
    res.json({
      level,
      exists: false,
      message: 'User ID is MISSING from the database.',
    });
  }
});

// Business Logic, CSRF, and Async Race Condition in Money Transfer
router.post('/transfer', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const user = await fetchBankUserFromRequest(req, level);
  if (!user) {
    res.status(401).json({ error: 'Sign in required' });
    return;
  }

  const fromAccountId = typeof req.body?.fromAccountId === 'string' ? req.body.fromAccountId : '';
  const toAccountId = typeof req.body?.toAccountId === 'string' ? req.body.toAccountId : '';
  const amountCents = Number(req.body?.amountCents ?? 0);
  const memo = typeof req.body?.memo === 'string' ? req.body.memo : 'Online Transfer';
  const providedCsrf =
    (typeof req.headers['x-csrf-token'] === 'string' && req.headers['x-csrf-token']) ||
    (typeof req.body?.csrfToken === 'string' && req.body.csrfToken) ||
    '';

  const expectedCsrf = getExpectedCsrf(user.username, level);
  if (level === 'impossible') {
    if (!providedCsrf || providedCsrf !== expectedCsrf) {
      res.status(403).json({ error: 'Invalid or missing anti-CSRF token' });
      return;
    }
  } else if (level === 'high' && providedCsrf && providedCsrf !== expectedCsrf) {
    res.status(403).json({ error: 'Invalid anti-CSRF token' });
    return;
  }

  if (!Number.isFinite(amountCents) || amountCents === 0) {
    res.status(400).json({ error: 'Non-zero transfer amount required' });
    return;
  }

  if (level !== 'low' && (!Number.isInteger(amountCents) || amountCents <= 0)) {
    res.status(400).json({ error: 'Transfer amount must be a positive integer' });
    return;
  }

  const db = await getDb();
  const readAccount = (acctId: string): Record<string, unknown> | null => {
    const s = db.prepare('SELECT * FROM bank_accounts WHERE account_id = ?');
    try {
      s.bind([acctId]);
      return s.step() ? s.getAsObject() : null;
    } finally {
      s.free();
    }
  };

  const fromAcct = readAccount(fromAccountId);
  const toAcct = readAccount(toAccountId);
  if (!fromAcct || !toAcct) {
    res.status(404).json({ error: 'Source or destination account not found' });
    return;
  }

  if (level === 'impossible' && Number(fromAcct.user_id) !== user.id) {
    res.status(403).json({ error: 'Forbidden: cannot debit another customer account' });
    return;
  }

  const initialBalance = Number(fromAcct.balance_cents);
  if (amountCents > initialBalance) {
    res.status(400).json({ error: 'Insufficient funds' });
    return;
  }

  if (level === 'low' || level === 'medium') {
    // Check-then-act async race window for concurrent double-spend testing
    await new Promise((resolve) => setTimeout(resolve, 35));
    const debit = db.prepare('UPDATE bank_accounts SET balance_cents = balance_cents - ? WHERE account_id = ?');
    const credit = db.prepare('UPDATE bank_accounts SET balance_cents = balance_cents + ? WHERE account_id = ?');
    try {
      debit.run([amountCents, fromAccountId]);
      credit.run([amountCents, toAccountId]);
    } finally {
      debit.free();
      credit.free();
    }
  } else {
    // Re-read inside synchronous SQLite execution after validation (impossible atomic check)
    const latestFrom = readAccount(fromAccountId);
    const latestBalance = Number(latestFrom?.balance_cents ?? 0);
    if (amountCents > latestBalance) {
      res.status(400).json({ error: 'Insufficient funds (atomic balance re-check)' });
      return;
    }
    const debit = db.prepare('UPDATE bank_accounts SET balance_cents = balance_cents - ? WHERE account_id = ?');
    const credit = db.prepare('UPDATE bank_accounts SET balance_cents = balance_cents + ? WHERE account_id = ?');
    try {
      debit.run([amountCents, fromAccountId]);
      credit.run([amountCents, toAccountId]);
    } finally {
      debit.free();
      credit.free();
    }
  }

  const logTx = db.prepare(
    'INSERT INTO bank_transactions (account_id, counterparty, amount_cents, direction, memo, created_at) VALUES (?, ?, ?, ?, ?, ?)',
  );
  try {
    logTx.run([fromAccountId, `Account ${toAccountId}`, amountCents, 'debit', memo, new Date().toISOString()]);
  } finally {
    logTx.free();
  }

  persistDb();
  const updatedFrom = readAccount(fromAccountId);
  res.json({
    transferred: true,
    level,
    amountCents,
    fromAccountId,
    toAccountId,
    newBalanceCents: Number(updatedFrom?.balance_cents ?? 0),
    flag:
      amountCents < 0 || Number(updatedFrom?.balance_cents ?? 0) < 0
        ? 'VULNLAB{bank_logic_race_flag}'
        : null,
  });
});

// Password recovery: Host-header injection & weak 4-digit OTP
router.post('/recover', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
  const otp = typeof req.body?.otp === 'string' ? req.body.otp.trim() : '';

  const db = await getDb();
  const stmt = db.prepare('SELECT username, email FROM bank_users WHERE username = ?');
  let target: { username: string; email: string } | null = null;
  try {
    stmt.bind([username]);
    if (stmt.step()) target = stmt.getAsObject() as { username: string; email: string };
  } finally {
    stmt.free();
  }

  if (!target) {
    res.status(404).json({ error: 'Customer username not found' });
    return;
  }

  if (otp) {
    const expectedOtp = runtimeState.bankResetOtps.get(username);
    if (expectedOtp && otp === expectedOtp) {
      res.json({
        verified: true,
        username,
        flag: 'VULNLAB{bank_weak_otp_recovery_flag}',
      });
      return;
    }
    res.status(401).json({ error: 'Invalid recovery OTP' });
    return;
  }

  const activeOtp =
    level === 'impossible'
      ? crypto.randomBytes(16).toString('hex')
      : runtimeState.bankResetOtps.get(username) ?? '4821';
  runtimeState.bankResetOtps.set(username, activeOtp);

  let resetHost = '127.0.0.1:3000';
  if (level === 'low' || level === 'medium') {
    resetHost = typeof req.headers.host === 'string' ? req.headers.host : resetHost;
  } else if (level === 'high') {
    resetHost =
      (typeof req.headers['x-forwarded-host'] === 'string' && req.headers['x-forwarded-host']) ||
      (typeof req.headers.host === 'string' && req.headers.host) ||
      resetHost;
  }

  const resetUrl = `http://${resetHost}/target/banking?recovery=${activeOtp}`;
  res.json({
    sent: true,
    level,
    message: `Password recovery link dispatched for ${target.email}`,
    ...(level === 'low' ? { debugOtp: activeOtp, debugResetLink: resetUrl } : { resetUrlPreview: resetUrl }),
    ...(resetHost.includes('evil') || resetHost.includes('attacker')
      ? { flag: 'VULNLAB{bank_host_header_injection_flag}' }
      : {}),
  });
});

router.patch('/profile', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const user = await fetchBankUserFromRequest(req, level);
  if (!user) {
    res.status(401).json({ error: 'Authentication required' });
    return;
  }

  const providedCsrf =
    (typeof req.headers['x-csrf-token'] === 'string' && req.headers['x-csrf-token']) ||
    (typeof req.body?.csrfToken === 'string' && req.body.csrfToken) ||
    '';
  const expectedCsrf = getExpectedCsrf(user.username, level);

  if (level === 'impossible') {
    if (!providedCsrf || providedCsrf !== expectedCsrf) {
      res.status(403).json({ error: 'Invalid or missing anti-CSRF token' });
      return;
    }
  } else if (level === 'high' && providedCsrf && providedCsrf !== expectedCsrf) {
    res.status(403).json({ error: 'Invalid anti-CSRF token' });
    return;
  }

  const email = typeof req.body?.email === 'string' ? req.body.email.trim() : user.email;
  const phone = typeof req.body?.phone === 'string' ? req.body.phone.trim() : user.phone;
  const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';
  const txPreference =
    typeof req.body?.txPreference === 'string' ? req.body.txPreference.trim() : 'Standard ACH';
  const role =
    level !== 'impossible' && typeof req.body?.role === 'string' ? req.body.role : user.role;

  const db = await getDb();
  if (newPassword) {
    const stmt = db.prepare('UPDATE bank_users SET email = ?, phone = ?, role = ?, password = ? WHERE id = ?');
    try {
      stmt.run([email, phone, role, newPassword, user.id]);
    } finally {
      stmt.free();
    }
  } else {
    const stmt = db.prepare('UPDATE bank_users SET email = ?, phone = ?, role = ? WHERE id = ?');
    try {
      stmt.run([email, phone, role, user.id]);
    } finally {
      stmt.free();
    }
  }
  persistDb();

  res.json({
    updated: true,
    level,
    csrfProtected: level === 'impossible',
    txPreference,
    passwordUpdated: Boolean(newPassword),
    user: { ...user, email, phone, role },
  });
});

export default router;
