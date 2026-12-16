import { Router, type Request, type Response } from 'express';
import { getDb, persistDb, rowsFromExec } from '../../database/db.ts';
import { escapeLdapFilter, getRequestLevel, signValue, verifySignedValue } from '../../shared/security.ts';
import { SYNTHETIC_LDAP_DIRECTORY } from '../../shared/syntheticEnv.ts';
import type { SecurityLevel } from '../../shared/types.ts';

const router = Router();

interface HrEmployee {
  id: number;
  username: string;
  full_name: string;
  department: string;
  role: string;
  salary: number;
  tax_note: string;
}

async function fetchHrEmployee(req: Request, level: SecurityLevel): Promise<HrEmployee | null> {
  const rawSid =
    (typeof req.headers['x-hr-sid'] === 'string' && req.headers['x-hr-sid']) ||
    (typeof req.cookies?.hr_sid === 'string' ? req.cookies.hr_sid : '');
  if (!rawSid) return null;

  const username = level === 'impossible' ? verifySignedValue(rawSid) : rawSid;
  if (!username) return null;

  const db = await getDb();
  const stmt = db.prepare(
    'SELECT id, username, full_name, department, role, salary, tax_note FROM hr_employees WHERE username = ?',
  );
  try {
    stmt.bind([username]);
    return stmt.step() ? (stmt.getAsObject() as unknown as HrEmployee) : null;
  } finally {
    stmt.free();
  }
}

// Sandboxed {{...}} SSTI evaluator exposing ONLY synthetic hrContext (never Node globals/eval)
function evaluateSyntheticTemplate(template: string, context: Record<string, unknown>, level: SecurityLevel): string {
  const safeKeys = new Set(['employeeName', 'department', 'company', 'quarter']);

  return template.replace(/\{\{\s*([^}]+)\s*\}\}/g, (_full, exprRaw: string) => {
    const expr = exprRaw.trim();
    if (level === 'impossible') {
      if (!safeKeys.has(expr)) {
        return '[disallowed expression]';
      }
      return String(context[expr] ?? '');
    }

    // Simple arithmetic expression e.g. 7*7
    const mathMatch = expr.match(/^(\d+)\s*([*+\-])\s*(\d+)$/);
    if (mathMatch) {
      const a = Number(mathMatch[1]);
      const op = mathMatch[2];
      const b = Number(mathMatch[3]);
      if (op === '*') return String(a * b);
      if (op === '+') return String(a + b);
      if (op === '-') return String(a - b);
    }

    if (level === 'medium' && expr.includes('config')) {
      return '[Blocked "config" token in Medium template filter]';
    }

    // Dotted path lookup inside synthetic hrContext (e.g., config.secretFlag or env.hrSigningHint)
    const parts = expr.split('.');
    let cursor: unknown = context;
    for (const part of parts) {
      if (cursor && typeof cursor === 'object' && part in (cursor as Record<string, unknown>)) {
        cursor = (cursor as Record<string, unknown>)[part];
      } else {
        cursor = undefined;
        break;
      }
    }
    return cursor !== undefined ? String(cursor) : `[undefined:${expr}]`;
  });
}

router.post('/login', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  const db = await getDb();
  const stmt = db.prepare(
    'SELECT id, username, full_name, department, role, salary, tax_note FROM hr_employees WHERE username = ? AND password = ?',
  );
  let employee: HrEmployee | null = null;
  try {
    stmt.bind([username, password]);
    if (stmt.step()) employee = stmt.getAsObject() as unknown as HrEmployee;
  } finally {
    stmt.free();
  }

  if (!employee) {
    res.status(401).json({ error: 'Invalid Meridian People credentials' });
    return;
  }

  const sid = level === 'impossible' ? signValue(employee.username) : employee.username;
  res.cookie('hr_sid', sid, {
    httpOnly: level === 'impossible',
    sameSite: level === 'impossible' ? 'strict' : 'lax',
    path: '/',
  });
  res.json({ authenticated: true, level, employee });
});

router.post('/logout', (_req: Request, res: Response) => {
  res.clearCookie('hr_sid', { path: '/' });
  res.json({ loggedOut: true });
});

router.get('/me', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const employee = await fetchHrEmployee(req, level);
  const db = await getDb();
  const leaveRequests = rowsFromExec(db.exec('SELECT * FROM hr_leave_requests ORDER BY id DESC'));
  res.json({ level, employee, leaveRequests });
});

// LDAP Injection over Synthetic Directory
router.get('/directory', (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const rawQuery = typeof req.query.q === 'string' ? req.query.q : '';

  if (level === 'impossible') {
    const escaped = escapeLdapFilter(rawQuery);
    const ldapFilter = `(&(department=Engineering)(cn=*${escaped}*))`;
    const entries = SYNTHETIC_LDAP_DIRECTORY.filter(
      (e) => e.department === 'Engineering' && e.cn.toLowerCase().includes(rawQuery.toLowerCase()),
    ).map(({ secretNote: _hidden, ...pub }) => pub);
    res.json({ level, ldapFilter, entries });
    return;
  }

  let effectiveQ = rawQuery;
  if (level === 'medium') {
    effectiveQ = rawQuery.replace(/\*/g, '');
  } else if (level === 'high') {
    if (rawQuery.includes('objectClass')) {
      res.status(400).json({ error: 'Blocked objectClass probe in High LDAP guard' });
      return;
    }
  }

  const ldapFilter = `(&(department=Engineering)(cn=${effectiveQ}))`;
  const isInjected =
    /\)\s*\(/i.test(effectiveQ) ||
    effectiveQ.includes('*') ||
    /uid=|objectClass=|department=/i.test(effectiveQ);

  const entries = isInjected
    ? SYNTHETIC_LDAP_DIRECTORY
    : SYNTHETIC_LDAP_DIRECTORY.filter(
        (e) =>
          e.department === 'Engineering' &&
          (effectiveQ === '' || e.cn.toLowerCase().includes(effectiveQ.toLowerCase())),
      ).map(({ secretNote: _hidden, ...pub }) => pub);

  res.json({ level, ldapFilter, entries });
});

// Payroll IDOR
router.get('/payroll/:employeeId', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const viewer = await fetchHrEmployee(req, level);
  const targetId = Number(req.params.employeeId);

  const db = await getDb();
  const stmt = db.prepare(
    'SELECT id, username, full_name, department, role, salary, tax_note FROM hr_employees WHERE id = ?',
  );
  let target: HrEmployee | null = null;
  try {
    stmt.bind([targetId]);
    if (stmt.step()) target = stmt.getAsObject() as unknown as HrEmployee;
  } finally {
    stmt.free();
  }

  if (!target) {
    res.status(404).json({ error: 'Employee record not found' });
    return;
  }

  if (level === 'impossible') {
    if (!viewer || (viewer.id !== target.id && viewer.role !== 'admin')) {
      res.status(403).json({ error: 'Forbidden: payroll statements are restricted to the employee or HR admin' });
      return;
    }
  } else if (level === 'high') {
    if (!viewer) {
      res.status(401).json({ error: 'Sign in required' });
      return;
    }
    const bypassHeader = req.headers['x-hr-delegate'];
    if (bypassHeader !== 'true' && viewer.id !== target.id && viewer.role !== 'admin') {
      res.status(403).json({ error: 'Forbidden: missing HR delegation override' });
      return;
    }
  }

  res.json({ level, payroll: target });
});

// Leave Requests & Mass Assignment / Privilege Escalation
router.post('/leave', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const viewer = await fetchHrEmployee(req, level);
  if (!viewer) {
    res.status(401).json({ error: 'Sign in required' });
    return;
  }

  const dates = typeof req.body?.dates === 'string' ? req.body.dates.trim() : '';
  const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim() : '';
  const requestedStatus = typeof req.body?.status === 'string' ? req.body.status.trim() : 'pending';

  if (!dates || !reason) {
    res.status(400).json({ error: 'Dates and reason required' });
    return;
  }

  const finalStatus = level === 'impossible' ? 'pending' : requestedStatus;
  const db = await getDb();
  const stmt = db.prepare(
    'INSERT INTO hr_leave_requests (employee_username, dates, reason, status) VALUES (?, ?, ?, ?)',
  );
  try {
    stmt.run([viewer.username, dates, reason, finalStatus]);
  } finally {
    stmt.free();
  }
  persistDb();
  res.status(201).json({ submitted: true, status: finalStatus });
});

router.patch('/leave/:id', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const viewer = await fetchHrEmployee(req, level);
  const id = Number(req.params.id);
  const nextStatus = typeof req.body?.status === 'string' ? req.body.status.trim() : 'approved';

  if (level === 'impossible') {
    if (!viewer || (viewer.role !== 'hr_manager' && viewer.role !== 'admin')) {
      res.status(403).json({ error: 'Forbidden: HR manager or admin role required to approve leave' });
      return;
    }
  }

  const db = await getDb();
  const stmt = db.prepare('UPDATE hr_leave_requests SET status = ? WHERE id = ?');
  try {
    stmt.run([nextStatus, id]);
  } finally {
    stmt.free();
  }
  persistDb();
  res.json({ updated: true, id, status: nextStatus });
});

router.patch('/profile', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const viewer = await fetchHrEmployee(req, level);
  if (!viewer) {
    res.status(401).json({ error: 'Authentication required' });
    return;
  }

  const allowedRole =
    level === 'impossible'
      ? viewer.role
      : typeof req.body?.role === 'string'
        ? req.body.role
        : viewer.role;
  const allowedSalary =
    level === 'impossible'
      ? viewer.salary
      : typeof req.body?.salary === 'number'
        ? req.body.salary
        : viewer.salary;
  const fullName = typeof req.body?.fullName === 'string' ? req.body.fullName.trim() : viewer.full_name;

  const db = await getDb();
  const stmt = db.prepare('UPDATE hr_employees SET full_name = ?, role = ?, salary = ? WHERE id = ?');
  try {
    stmt.run([fullName, allowedRole, allowedSalary, viewer.id]);
  } finally {
    stmt.free();
  }
  persistDb();

  res.json({
    updated: true,
    level,
    employee: { ...viewer, full_name: fullName, role: allowedRole, salary: allowedSalary },
    flag: allowedRole === 'admin' ? 'VULNLAB{hr_bfla_audit_flag}' : null,
  });
});

// Sandboxed SSTI Announcement Template Preview (never eval / Function)
router.post('/template-preview', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const viewer = await fetchHrEmployee(req, level);
  const template =
    typeof req.body?.template === 'string'
      ? req.body.template
      : 'Welcome to {{company}}, {{employeeName}} ({{department}}) — {{quarter}}!';

  const hrContext: Record<string, unknown> = {
    employeeName: viewer?.full_name ?? 'Hannah Brooks',
    department: viewer?.department ?? 'Engineering',
    company: 'Meridian People',
    quarter: 'Q4 2026',
    config: {
      secretFlag: 'VULNLAB{hr_ssti_template_flag}',
      payrollBucket: 'meridian-synthetic-hr',
    },
    env: {
      hrSigningHint: 'VULNLAB{hr_ssti_template_flag}',
    },
  };

  const rendered = evaluateSyntheticTemplate(template, hrContext, level);
  res.json({ level, template, rendered });
});

// Broken Function-Level Access Control + Info Disclosure
router.get('/admin/audit', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const viewer = await fetchHrEmployee(req, level);

  if (level === 'impossible') {
    if (!viewer || viewer.role !== 'admin') {
      res.status(403).json({ error: 'Forbidden: Executive admin role required' });
      return;
    }
  } else if (level === 'high') {
    if (!viewer || (viewer.role !== 'admin' && req.headers['x-role'] !== 'admin')) {
      res.status(403).json({ error: 'Forbidden: admin session or X-Role header required' });
      return;
    }
  }

  const db = await getDb();
  const employees = rowsFromExec(db.exec('SELECT id, username, department, role, salary FROM hr_employees'));
  res.json({
    level,
    auditLog: [
      '2026-12-15T10:00Z Payroll batch verified by cfo.sterling',
      '2026-12-15T14:22Z Restricted audit marker: VULNLAB{hr_bfla_audit_flag}',
    ],
    employees,
  });
});

router.get('/hr-debug.json', (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  if (level === 'impossible') {
    res.status(404).json({ error: 'Not found' });
    return;
  }
  res.json({
    service: 'meridian-hr-portal',
    build: '2026.12-internal',
    auditEndpoint: '/api/targets/hr/admin/audit',
    templateHint: 'Context keys include config.secretFlag and env.hrSigningHint',
    debugFlag: 'VULNLAB{hr_bfla_audit_flag}',
  });
});

export default router;
