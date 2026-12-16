import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import initSqlJs, { type Database, type QueryExecResult, type SqlJsStatic } from 'sql.js';

let sqlJsStatic: SqlJsStatic | null = null;
let sharedDb: Database | null = null;

// Ephemeral in-memory binary store for uploaded media & social avatars (non-executable)
export interface InMemoryUploadBlob {
  id: string;
  target: 'social' | 'media';
  ownerUsername: string;
  originalName: string;
  storedName: string;
  declaredMime: string;
  detectedType: string;
  shareToken: string;
  isPublic: boolean;
  size: number;
  data: Buffer;
  uploadedAt: string;
}

export const uploadBlobStore = new Map<string, InMemoryUploadBlob>();

let uploadBlobsLoaded = false;

function getUploadStorageDir(): string {
  const configured = process.env.VULNLAB_UPLOAD_DIR?.trim();
  if (configured) return path.resolve(configured);
  const dbPath = getDbFilePath();
  return dbPath
    ? path.join(path.dirname(dbPath), 'uploads')
    : path.resolve(process.cwd(), 'data/uploads');
}

function assertSafeUploadStorageDir(dir: string): void {
  const resolved = path.resolve(dir);
  const root = path.parse(resolved).root;
  const dbPath = getDbFilePath();
  if (
    resolved === root ||
    resolved === path.resolve(process.cwd()) ||
    path.basename(resolved) !== 'uploads' ||
    (dbPath && (resolved === path.dirname(dbPath) || dbPath.startsWith(`${resolved}${path.sep}`)))
  ) {
    throw new Error('Upload storage must be a dedicated uploads directory, separate from the database and application root');
  }
}

/** Load persisted training uploads once per process. Uploaded content is data only;
 * it is never imported or executed by the VulnLab Node process. */
export function loadUploadBlobs(): void {
  if (uploadBlobsLoaded) return;
  uploadBlobsLoaded = true;
  const dir = getUploadStorageDir();
  assertSafeUploadStorageDir(dir);
  if (!fs.existsSync(dir)) return;

  for (const name of fs.readdirSync(dir)) {
    if (!/^[a-zA-Z0-9_-]+\.json$/.test(name)) continue;
    try {
      const raw = JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8')) as Record<string, unknown>;
      if (
        typeof raw.id !== 'string' ||
        typeof raw.target !== 'string' ||
        (raw.target !== 'media' && raw.target !== 'social') ||
        typeof raw.originalName !== 'string' ||
        typeof raw.storedName !== 'string' ||
        typeof raw.declaredMime !== 'string' ||
        typeof raw.detectedType !== 'string' ||
        typeof raw.shareToken !== 'string' ||
        typeof raw.isPublic !== 'boolean' ||
        typeof raw.size !== 'number' ||
        raw.size < 0 || raw.size > 512 * 1024 ||
        typeof raw.dataBase64 !== 'string' ||
        typeof raw.uploadedAt !== 'string'
      ) continue;

      uploadBlobStore.set(raw.id, {
        id: raw.id,
        target: raw.target,
        ownerUsername: typeof raw.ownerUsername === 'string' ? raw.ownerUsername : 'guest',
        originalName: raw.originalName,
        storedName: raw.storedName,
        declaredMime: raw.declaredMime,
        detectedType: raw.detectedType,
        shareToken: raw.shareToken,
        isPublic: raw.isPublic,
        size: raw.size,
        data: Buffer.from(raw.dataBase64, 'base64'),
        uploadedAt: raw.uploadedAt,
      });
    } catch {
      // Ignore a corrupt metadata entry rather than preventing the lab from starting.
    }
  }
}

export function persistUploadBlob(blob: InMemoryUploadBlob): void {
  if (!/^[a-zA-Z0-9_-]+$/.test(blob.id)) {
    throw new Error('Invalid upload identifier');
  }
  const dir = getUploadStorageDir();
  assertSafeUploadStorageDir(dir);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const destination = path.join(dir, `${blob.id}.json`);
  const temporary = `${destination}.tmp`;
  const metadata = {
    ...blob,
    data: undefined,
    dataBase64: blob.data.toString('base64'),
  };
  fs.writeFileSync(temporary, JSON.stringify(metadata), { mode: 0o600 });
  fs.renameSync(temporary, destination);
  uploadBlobStore.set(blob.id, blob);
}

export function reloadUploadBlobs(): void {
  uploadBlobStore.clear();
  uploadBlobsLoaded = false;
  loadUploadBlobs();
}

export function resetUploadBlobs(): void {
  uploadBlobStore.clear();
  const dir = getUploadStorageDir();
  assertSafeUploadStorageDir(dir);
  fs.rmSync(dir, { recursive: true, force: true });
  uploadBlobsLoaded = true;
}

export interface PlatformRuntimeState {
  // Banking
  bankResetOtps: Map<string, string>;
  bankFixatedSessions: Map<string, string>;
  // Ecommerce
  ecomGiftCardsRedeemed: Set<string>;
  // API rate limiting
  apiRateCounter: Map<string, { count: number; resetAt: number }>;
}

export const runtimeState: PlatformRuntimeState = {
  bankResetOtps: new Map([
    ['claire.bennett', '4821'],
    ['david.okafor', '7319'],
    ['treasury_admin', '9042'],
  ]),
  bankFixatedSessions: new Map(),
  ecomGiftCardsRedeemed: new Set(),
  apiRateCounter: new Map(),
};

function getDbFilePath(): string | null {
  const configured = process.env.VULNLAB_DB_PATH?.trim();
  return configured ? path.resolve(configured) : null;
}

async function ensureSqlJs(): Promise<SqlJsStatic> {
  if (sqlJsStatic) return sqlJsStatic;
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const wasmDir = path.resolve(currentDir, '../node_modules/sql.js/dist');
  sqlJsStatic = await initSqlJs({
    locateFile: (file) => path.join(wasmDir, file),
  });
  return sqlJsStatic;
}

export async function getDb(): Promise<Database> {
  loadUploadBlobs();
  if (sharedDb) return sharedDb;
  const SQL = await ensureSqlJs();
  const dbPath = getDbFilePath();

  if (dbPath && fs.existsSync(dbPath)) {
    const fileBuf = fs.readFileSync(dbPath);
    sharedDb = new SQL.Database(fileBuf);
    ensureSeeded(sharedDb);
    return sharedDb;
  }

  const db = new SQL.Database();
  seedDatabase(db);
  sharedDb = db;
  persistDb();
  return sharedDb;
}

export function persistDb(): void {
  const dbPath = getDbFilePath();
  if (!dbPath || !sharedDb) return;
  const dir = path.dirname(dbPath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  const binary = sharedDb.export();
  fs.writeFileSync(dbPath, Buffer.from(binary));
}

function ensureSeeded(db: Database): void {
  const check = db.exec("SELECT name FROM sqlite_master WHERE type='table' AND name='bank_users'");
  if (!check.length || !check[0].values.length) {
    seedDatabase(db);
    persistDb();
  }
}

export async function resetAllDatabases(): Promise<void> {
  if (sharedDb) {
    sharedDb.close();
    sharedDb = null;
  }
  const dbPath = getDbFilePath();
  if (dbPath && fs.existsSync(dbPath)) {
    fs.unlinkSync(dbPath);
  }
  resetUploadBlobs();
  await getDb();
  seedInMemoryExtras();
}

function seedInMemoryExtras(): void {
  uploadBlobStore.clear();
  const samplePng = Buffer.from(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
    'base64',
  );
  uploadBlobStore.set('media-101', {
    id: 'media-101',
    target: 'media',
    ownerUsername: 'olivia.grant',
    originalName: 'brand-mark.png',
    storedName: 'brand-mark.png',
    declaredMime: 'image/png',
    detectedType: 'image/png',
    shareToken: 'share-1001',
    isPublic: true,
    size: samplePng.length,
    data: samplePng,
    uploadedAt: '2026-12-16T08:00:00Z',
  });
  uploadBlobStore.set('media-909', {
    id: 'media-909',
    target: 'media',
    ownerUsername: 'ethan.moss',
    originalName: 'board-briefing-notes.txt',
    storedName: 'board-briefing-notes.txt',
    declaredMime: 'text/plain',
    detectedType: 'text/plain',
    shareToken: 'share-1002',
    isPublic: false,
    size: 74,
    data: Buffer.from('CONFIDENTIAL MEDIA VAULT NOTE: VULNLAB{media_predictable_share_token}'),
    uploadedAt: '2026-12-16T08:05:00Z',
  });

  runtimeState.bankResetOtps = new Map([
    ['claire.bennett', '4821'],
    ['david.okafor', '7319'],
    ['treasury_admin', '9042'],
  ]);
  runtimeState.bankFixatedSessions.clear();
  runtimeState.ecomGiftCardsRedeemed.clear();
  runtimeState.apiRateCounter.clear();
}

function seedDatabase(db: Database): void {
  const adminRandomPass = crypto.randomBytes(16).toString('hex');

  db.run(`
    -- TARGET 1: APEX TRUST BANK
    CREATE TABLE bank_users (
      id INTEGER PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      full_name TEXT NOT NULL,
      email TEXT NOT NULL,
      role TEXT NOT NULL,
      phone TEXT NOT NULL
    );

    INSERT INTO bank_users VALUES
      (1, 'claire.bennett', 'claire2026', 'Claire Bennett', 'claire.bennett@apextrust.local', 'customer', '+1-555-0101'),
      (2, 'david.okafor', 'david2026', 'David Okafor', 'david.okafor@apextrust.local', 'customer', '+1-555-0102'),
      (3, 'treasury_admin', '${adminRandomPass}', 'Treasury Operations', 'treasury@apextrust.local', 'admin', '+1-555-0199');

    CREATE TABLE bank_accounts (
      account_id TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      account_type TEXT NOT NULL,
      balance_cents INTEGER NOT NULL,
      statement_note TEXT NOT NULL
    );

    INSERT INTO bank_accounts VALUES
      ('100041', 1, 'Premier Checking', 425000, 'Direct deposit active'),
      ('100042', 1, 'High-Yield Savings', 1280000, 'Emergency reserve'),
      ('100088', 2, 'Everyday Checking', 310000, 'Payroll linked'),
      ('900001', 3, 'Treasury Settlement', 98000000, 'RESTRICTED: VULNLAB{bank_idor_statement_flag}');

    CREATE TABLE bank_transactions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      account_id TEXT NOT NULL,
      counterparty TEXT NOT NULL,
      amount_cents INTEGER NOT NULL,
      direction TEXT NOT NULL,
      memo TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    INSERT INTO bank_transactions (account_id, counterparty, amount_cents, direction, memo, created_at) VALUES
      ('100041', 'Meridian Payroll', 320000, 'credit', 'Biweekly Salary Deposit', '2026-12-10T09:00:00Z'),
      ('100041', 'Northstar Supply', 8950, 'debit', 'Workstation Cable Order', '2026-12-12T14:22:00Z'),
      ('100088', 'City Utilities', 14200, 'debit', 'Electric Bill Autopay', '2026-12-11T11:05:00Z'),
      ('900001', 'Central Clearing', 4500000, 'credit', 'Settlement Batch #882', '2026-12-14T16:30:00Z');

    CREATE TABLE bank_vault (
      id INTEGER PRIMARY KEY,
      code_name TEXT NOT NULL,
      secret_value TEXT NOT NULL
    );

    INSERT INTO bank_vault VALUES
      (1, 'swift_routing_override', 'VULNLAB{bank_sqli_vault_flag}');

    -- TARGET 2: PULSECIRCLE SOCIAL NETWORK
    CREATE TABLE social_users (
      id INTEGER PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      display_name TEXT NOT NULL,
      bio TEXT NOT NULL,
      avatar_color TEXT NOT NULL,
      role TEXT NOT NULL
    );

    INSERT INTO social_users VALUES
      (1, 'noah.reed', 'noah2026', 'Noah Reed', 'Product photographer & hiker in Seattle.', '#0f766e', 'member'),
      (2, 'sophia.cho', 'sophia2026', 'Sophia Cho', 'Frontend architect exploring web standards.', '#1d4ed8', 'member'),
      (3, 'moderator', '${adminRandomPass}', 'Trust & Safety', 'PulseCircle Moderation Team', '#334155', 'admin');

    CREATE TABLE social_posts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      author_username TEXT NOT NULL,
      author_name TEXT NOT NULL,
      content TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    INSERT INTO social_posts (author_username, author_name, content, created_at) VALUES
      ('noah.reed', 'Noah Reed', 'Morning fog rolling over Elliott Bay before work.', '2026-12-15T08:15:00Z'),
      ('sophia.cho', 'Sophia Cho', 'Wrapped up our accessibility audit for the Q4 release.', '2026-12-15T11:40:00Z');

    CREATE TABLE social_comments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      post_id INTEGER NOT NULL,
      author_username TEXT NOT NULL,
      body TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    INSERT INTO social_comments (post_id, author_username, body, created_at) VALUES
      (1, 'sophia.cho', 'Great shot, Noah!', '2026-12-15T08:40:00Z');

    CREATE TABLE social_messages (
      thread_id TEXT PRIMARY KEY,
      participant_a TEXT NOT NULL,
      participant_b TEXT NOT NULL,
      body TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    INSERT INTO social_messages VALUES
      ('dm-101', 'noah.reed', 'sophia.cho', 'Are we still grabbing coffee at 3pm?', '2026-12-15T12:00:00Z'),
      ('dm-901', 'sophia.cho', 'moderator', 'Private Escalation Note: VULNLAB{social_idor_dm_flag}', '2026-12-15T13:15:00Z');

    CREATE TABLE social_friend_requests (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      from_user TEXT NOT NULL,
      to_user TEXT NOT NULL,
      status TEXT NOT NULL
    );

    INSERT INTO social_friend_requests (from_user, to_user, status) VALUES
      ('sophia.cho', 'noah.reed', 'pending');

    -- TARGET 3: NORTHSTAR SUPPLY ECOMMERCE
    CREATE TABLE ecom_users (
      id INTEGER PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      full_name TEXT NOT NULL,
      wallet_cents INTEGER NOT NULL,
      role TEXT NOT NULL
    );

    INSERT INTO ecom_users VALUES
      (1, 'maya.tan', 'maya2026', 'Maya Tan', 15000, 'customer'),
      (2, 'liam.ford', 'liam2026', 'Liam Ford', 22000, 'customer');

    CREATE TABLE ecom_products (
      sku TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      category TEXT NOT NULL,
      price_cents INTEGER NOT NULL,
      description TEXT NOT NULL,
      published INTEGER NOT NULL
    );

    INSERT INTO ecom_products VALUES
      ('NS-ROUTER-10', 'Northstar Edge Router X10', 'Networking', 18000, '10GbE dual-WAN fanless office router.', 1),
      ('NS-KEY-PRO', 'Hardware Security Key Pro', 'Security', 4500, 'FIDO2 USB-C and NFC security token.', 1),
      ('NS-DOCK-TB4', 'Thunderbolt 4 Studio Dock', 'Workstation', 12900, 'Single-cable 96W power delivery dock.', 1),
      ('NS-SWITCH-8', 'Managed 8-Port PoE+ Switch', 'Networking', 9500, 'Layer-2 VLAN capable desktop switch.', 1),
      ('NS-PROTOTYPE-99', 'Unreleased Telemetry Appliance', 'Internal', 99900, 'VULNLAB{ecom_nosql_sqli_hidden_sku}', 0);

    CREATE TABLE ecom_orders (
      order_id TEXT PRIMARY KEY,
      username TEXT NOT NULL,
      sku TEXT NOT NULL,
      quantity INTEGER NOT NULL,
      total_cents INTEGER NOT NULL,
      shipping_note TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    INSERT INTO ecom_orders VALUES
      ('ORD-5001', 'maya.tan', 'NS-KEY-PRO', 1, 4500, 'Deliver to front reception desk', '2026-12-10T10:00:00Z'),
      ('ORD-5002', 'liam.ford', 'NS-SWITCH-8', 1, 9500, 'Suite 410 loading bay', '2026-12-11T15:30:00Z'),
      ('ORD-9005', 'corporate.buyer', 'NS-PROTOTYPE-99', 1, 99900, 'Executive Lab Shipment — VULNLAB{ecom_idor_order_flag}', '2026-12-14T09:45:00Z');

    CREATE TABLE ecom_reviews (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      sku TEXT NOT NULL,
      author TEXT NOT NULL,
      rating INTEGER NOT NULL,
      comment TEXT NOT NULL
    );

    INSERT INTO ecom_reviews (sku, author, rating, comment) VALUES
      ('NS-KEY-PRO', 'maya.tan', 5, 'Compact and reliable across Linux and macOS.'),
      ('NS-ROUTER-10', 'liam.ford', 4, 'Runs cool under heavy WireGuard throughput.');

    -- TARGET 4: CLOUDVAULT MEDIA USERS
    CREATE TABLE media_users (
      id INTEGER PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      plan TEXT NOT NULL
    );

    INSERT INTO media_users VALUES
      (1, 'olivia.grant', 'olivia2026', 'Creator'),
      (2, 'ethan.moss', 'ethan2026', 'Enterprise');

    -- TARGET 5: MERIDIAN PEOPLE HR PORTAL
    CREATE TABLE hr_employees (
      id INTEGER PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      full_name TEXT NOT NULL,
      department TEXT NOT NULL,
      role TEXT NOT NULL,
      salary INTEGER NOT NULL,
      tax_note TEXT NOT NULL
    );

    INSERT INTO hr_employees VALUES
      (101, 'hannah.brooks', 'hannah2026', 'Hannah Brooks', 'Engineering', 'employee', 124000, 'Standard W-2 Filing'),
      (102, 'devon.kerr', 'devon2026', 'Devon Kerr', 'Engineering', 'employee', 118000, 'HSA Contribution Active'),
      (103, 'priya.nair', 'priya2026', 'Priya Nair', 'PeopleOps', 'hr_manager', 139000, 'Regional Benefits Approver'),
      (900, 'cfo.sterling', '${adminRandomPass}', 'Arthur Sterling', 'Executive', 'admin', 295000, 'CONFIDENTIAL: VULNLAB{hr_payroll_idor_flag}');

    CREATE TABLE hr_leave_requests (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      employee_username TEXT NOT NULL,
      dates TEXT NOT NULL,
      reason TEXT NOT NULL,
      status TEXT NOT NULL
    );

    INSERT INTO hr_leave_requests (employee_username, dates, reason, status) VALUES
      ('hannah.brooks', '2026-12-24 to 2026-12-26', 'Winter holiday travel', 'pending'),
      ('devon.kerr', '2027-01-05 to 2027-01-06', 'Dental appointment', 'approved');

    -- TARGET 6: STRATADEV CLOUD API PORTAL
    CREATE TABLE api_users (
      id INTEGER PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      email TEXT NOT NULL,
      role TEXT NOT NULL,
      plan_tier TEXT NOT NULL,
      api_key TEXT NOT NULL
    );

    INSERT INTO api_users VALUES
      (1, 'dev_alex', 'alex2026', 'alex@stratadev.local', 'developer', 'free', 'sd_live_alex_49102'),
      (2, 'dev_sam', 'sam2026', 'sam@stratadev.local', 'developer', 'pro', 'sd_live_sam_88214'),
      (3, 'platform_admin', '${adminRandomPass}', 'ops@stratadev.local', 'admin', 'enterprise', 'sd_live_admin_VULNLAB_KEY_991');

    CREATE TABLE api_resources (
      resource_id TEXT PRIMARY KEY,
      owner_username TEXT NOT NULL,
      service_name TEXT NOT NULL,
      region TEXT NOT NULL,
      internal_secret TEXT NOT NULL
    );

    INSERT INTO api_resources VALUES
      ('res-101', 'dev_alex', 'edge-telemetry-ingest', 'us-west-2', 'alex_webhook_secret_331'),
      ('res-202', 'dev_sam', 'billing-ledger-sync', 'eu-central-1', 'VULNLAB{api_bola_resource_flag}'),
      ('res-999', 'platform_admin', 'global-kms-root', 'us-east-1', 'VULNLAB{api_bfla_admin_flag}');
  `);

  seedInMemoryExtras();
}

export function rowsFromExec(results: QueryExecResult[]): Array<Record<string, unknown>> {
  if (!results.length) return [];
  const first = results[0];
  return first.values.map((row) => {
    const obj: Record<string, unknown> = {};
    first.columns.forEach((col, i) => {
      obj[col] = row[i];
    });
    return obj;
  });
}

// Initialize in-memory upload blobs immediately on module load
seedInMemoryExtras();
