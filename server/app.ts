import cookieParser from 'cookie-parser';
import express, { type Express } from 'express';
import { createControlPanelRouter } from '../control-panel/routes.ts';
import { getDb, rowsFromExec } from '../database/db.ts';
import apiPortalRouter from '../targets/api-portal/routes.ts';
import bankingRouter from '../targets/banking/routes.ts';
import ecommerceRouter from '../targets/ecommerce/routes.ts';
import employeePortalRouter from '../targets/employee-portal/routes.ts';
import mediaSharingRouter from '../targets/media-sharing/routes.ts';
import { socialApiRouter, socialSandboxRouter } from '../targets/social-network/routes.ts';

export function createApp(): Express {
  const app = express();

  // Minimal global middleware: no global sanitizer/helmet/CSP so vulnerable targets remain authentic
  app.use(express.json({ limit: '1mb' }));
  app.use(express.urlencoded({ extended: true, limit: '1mb' }));
  app.use(cookieParser());

  app.get('/api/health', async (_req, res) => {
    const db = await getDb();
    const tables = rowsFromExec(
      db.exec("SELECT count(*) AS count FROM sqlite_master WHERE type='table'"),
    );
    res.json({
      status: 'ok',
      app: 'VulnLab',
      architecture: 'control-panel-plus-6-targets',
      dbTables: Number(tables[0]?.count ?? 0),
      uptimeSeconds: Math.round(process.uptime()),
      isolation: 'synthetic-vfs-and-isolated-sqlite',
    });
  });

  // Layer A: VulnLab Control Panel Management APIs
  app.use('/api/control-panel', createControlPanelRouter(app));

  // Layer B: Six Independent Target Application Backends
  app.use('/api/targets/banking', bankingRouter);
  app.use('/api/targets/social', socialApiRouter);
  app.use('/api/targets/ecommerce', ecommerceRouter);
  app.use('/api/targets/media', mediaSharingRouter);
  app.use('/api/targets/hr', employeePortalRouter);
  app.use('/api/targets/api', apiPortalRouter);

  // Origin-isolated XSS Sandbox HTML rendering for PulseCircle
  app.use('/sandbox/social', socialSandboxRouter);

  return app;
}
