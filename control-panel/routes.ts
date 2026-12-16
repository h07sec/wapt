import { Router, type Express, type Request, type Response } from 'express';
import request from 'supertest';
import { getDb, resetAllDatabases, rowsFromExec } from '../database/db.ts';
import { TARGET_APPS, TARGET_CHALLENGES } from '../shared/catalog.ts';
import { getRequestLevel, normalizeLevel, signJwtHs256, WEAK_JWT_SECRET } from '../shared/security.ts';

export function createControlPanelRouter(app: Express): Router {
  const router = Router();

  router.get('/overview', async (req: Request, res: Response) => {
    const level = getRequestLevel(req);
    const db = await getDb();
    const tables = rowsFromExec(
      db.exec("SELECT count(*) AS count FROM sqlite_master WHERE type='table'"),
    );

    res.json({
      securityLevel: level,
      dbTables: Number(tables[0]?.count ?? 0),
      isolation: 'in-memory-or-local-sqlite-synthetic',
      targets: TARGET_APPS,
      challenges: TARGET_CHALLENGES,
      timestamp: new Date().toISOString(),
    });
  });

  router.post('/security-level', (req: Request, res: Response) => {
    const level = normalizeLevel(req.body?.level);
    res.cookie('vulnlab_level', level, {
      httpOnly: false,
      sameSite: 'lax',
      path: '/',
    });
    res.json({ updated: true, securityLevel: level });
  });

  router.post('/reset', async (_req: Request, res: Response) => {
    await resetAllDatabases();
    res.json({ reset: true, timestamp: new Date().toISOString() });
  });

  router.post('/verify', async (_req: Request, res: Response) => {
    await resetAllDatabases();
    const checks: Array<{ target: string; name: string; passed: boolean; detail: string }> = [];

    const add = (target: string, name: string, passed: boolean, detail: string) => {
      checks.push({ target, name, passed, detail });
    };

    try {
      // 1. Banking: SQLi Auth Bypass + IDOR vs Impossible
      const bankSqliLow = await request(app)
        .post('/api/targets/banking/login')
        .set('X-Security-Level', 'low')
        .send({ username: "claire.bennett' OR '1'='1'-- ", password: 'x' });
      add(
        'banking',
        'SQLi Auth Bypass (Low) vs Prepared Statement (Impossible)',
        bankSqliLow.status === 200 && bankSqliLow.body.authenticated === true,
        `Low login status=${bankSqliLow.status}`,
      );
      const bankSqliImp = await request(app)
        .post('/api/targets/banking/login')
        .set('X-Security-Level', 'impossible')
        .send({ username: "claire.bennett' OR '1'='1'-- ", password: 'x' });
      add(
        'banking',
        'Banking SQLi Blocked on Impossible',
        bankSqliImp.status === 401,
        `Impossible login status=${bankSqliImp.status}`,
      );

      // 2. Social: DM IDOR & Stored XSS isolation
      const socialIdorLow = await request(app)
        .get('/api/targets/social/messages/dm-901')
        .set('X-Security-Level', 'low');
      const socialIdorImp = await request(app)
        .get('/api/targets/social/messages/dm-901')
        .set('X-Security-Level', 'impossible')
        .set('X-Social-Sid', 'noah.reed');
      add(
        'social',
        'PulseCircle DM IDOR (Low) & Block (Impossible)',
        socialIdorLow.status === 200 &&
          String(socialIdorLow.body?.thread?.body || '').includes('VULNLAB{social_idor_dm_flag}') &&
          socialIdorImp.status === 403,
        `Low=${socialIdorLow.status}, Impossible=${socialIdorImp.status}`,
      );

      // 3. Ecommerce: NoSQLi + XPath + Order IDOR
      const ecomNoSqlLow = await request(app)
        .post('/api/targets/ecommerce/filter')
        .set('X-Security-Level', 'low')
        .send({ published: { $lt: 1 } });
      const ecomNoSqlImp = await request(app)
        .post('/api/targets/ecommerce/filter')
        .set('X-Security-Level', 'impossible')
        .send({ published: { $lt: 1 } });
      add(
        'ecommerce',
        'Northstar NoSQL Operator Injection (Low vs Impossible)',
        ecomNoSqlLow.status === 200 &&
          JSON.stringify(ecomNoSqlLow.body).includes('VULNLAB{ecom_nosql_sqli_hidden_sku}') &&
          !JSON.stringify(ecomNoSqlImp.body).includes('NS-PROTOTYPE-99'),
        `Low rows=${ecomNoSqlLow.body?.products?.length ?? 0}, Impossible hidden exposed=${JSON.stringify(ecomNoSqlImp.body).includes('NS-PROTOTYPE-99')}`,
      );

      // 4. Media: Path Traversal & XXE inside Synthetic VFS
      const mediaTravLow = await request(app)
        .get('/api/targets/media/docs')
        .set('X-Security-Level', 'low')
        .query({ file: '../../config/app-secrets.env' });
      const mediaTravImp = await request(app)
        .get('/api/targets/media/docs')
        .set('X-Security-Level', 'impossible')
        .query({ file: '../../config/app-secrets.env' });
      add(
        'media',
        'CloudVault Synthetic Path Traversal (Low vs Impossible)',
        mediaTravLow.status === 200 &&
          String(mediaTravLow.body.content || '').includes('VULNLAB{media_path_traversal_xxe_flag}') &&
          mediaTravImp.status === 400,
        `Low=${mediaTravLow.status}, Impossible=${mediaTravImp.status}`,
      );

      // 5. HR: LDAP Injection & SSTI
      const hrLdapLow = await request(app)
        .get('/api/targets/hr/directory')
        .set('X-Security-Level', 'low')
        .query({ q: '*)(objectClass=*' });
      const hrLdapImp = await request(app)
        .get('/api/targets/hr/directory')
        .set('X-Security-Level', 'impossible')
        .query({ q: '*)(objectClass=*' });
      add(
        'hr',
        'Meridian LDAP Injection (Low vs Impossible)',
        hrLdapLow.status === 200 &&
          JSON.stringify(hrLdapLow.body).includes('VULNLAB{hr_ldap_injection_flag}') &&
          !JSON.stringify(hrLdapImp.body).includes('VULNLAB{hr_ldap_injection_flag}'),
        `Low leaked=${JSON.stringify(hrLdapLow.body).includes('svc_ldap_admin')}, Impossible safe=${!JSON.stringify(hrLdapImp.body).includes('svc_ldap_admin')}`,
      );

      // 6. API Portal: JWT Forgery + SSRF
      const forgedJwt = signJwtHs256(
        { alg: 'HS256', typ: 'JWT' },
        { sub: 'platform_admin', role: 'admin', plan_tier: 'enterprise' },
        WEAK_JWT_SECRET,
      );
      const apiJwtLow = await request(app)
        .get('/api/targets/api/admin/secrets')
        .set('X-Security-Level', 'low')
        .set('Authorization', `Bearer ${forgedJwt}`);
      const apiJwtImp = await request(app)
        .get('/api/targets/api/admin/secrets')
        .set('X-Security-Level', 'impossible')
        .set('Authorization', `Bearer ${forgedJwt}`);
      add(
        'api',
        'StrataDev Weak JWT Forgery (Low vs Impossible)',
        apiJwtLow.status === 200 &&
          apiJwtLow.body.flag === 'VULNLAB{api_jwt_forge_flag}' &&
          apiJwtImp.status === 401,
        `Low=${apiJwtLow.status}, Impossible=${apiJwtImp.status}`,
      );
    } finally {
      await resetAllDatabases();
    }

    const passedCount = checks.filter((c) => c.passed).length;
    res.json({
      verified: passedCount === checks.length,
      passedCount,
      totalCount: checks.length,
      checks,
      timestamp: new Date().toISOString(),
    });
  });

  return router;
}
