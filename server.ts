import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import express from 'express';
import { getDb } from './database/db.ts';
import { createApp } from './server/app.ts';

dotenv.config();

async function startServer() {
  await getDb();

  const app = createApp();
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const isProduction = process.env.NODE_ENV === 'production';

  if (isProduction) {
    const distDir = path.resolve(currentDir, 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  const port = Number(process.env.PORT || 3000);
  const host = process.env.HOST || '127.0.0.1';

  app.listen(port, host, () => {
    console.log(
      `VulnLab multi-target environment listening on http://${host}:${port} (${isProduction ? 'production' : 'development'})`,
    );
  });
}

startServer().catch((err) => {
  console.error('Failed to start VulnLab server:', err);
  process.exit(1);
});
