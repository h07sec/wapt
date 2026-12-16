import dotenv from 'dotenv';
import { resetAllDatabases } from './db.ts';

dotenv.config();

resetAllDatabases()
  .then(() => {
    console.log('VulnLab databases reset to clean training baseline.');
    process.exit(0);
  })
  .catch((err) => {
    console.error('Failed to reset VulnLab databases:', err);
    process.exit(1);
  });
