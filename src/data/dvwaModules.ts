export type DvwaModuleId =
  | 'sqli'
  | 'blind_sqli'
  | 'nosqli'
  | 'xpath'
  | 'ldapi'
  | 'ssti'
  | 'cmdi'
  | 'xss_reflected'
  | 'xss_stored'
  | 'xss_dom'
  | 'csrf'
  | 'file_upload'
  | 'file_inclusion'
  | 'path_traversal'
  | 'xxe'
  | 'ssrf'
  | 'idor'
  | 'bac'
  | 'auth'
  | 'session'
  | 'jwt'
  | 'api_security'
  | 'business_logic'
  | 'deserialization'
  | 'misconfig';

export interface DvwaModuleMeta {
  id: DvwaModuleId;
  title: string;
  appBrand: string;
  appContext: string;
  group: string;
  standardRef: string;
  description: string;
  challenges: {
    beginner: string;
    intermediate: string;
    advanced: string;
  };
  rootCause: string;
  impact: string;
  hints: string[];
  vulnerableSource: string;
  impossibleSource: string;
  solution: string;
}

export const DVWA_SIDEBAR_GROUPS: Array<{ label: string; items: DvwaModuleId[] }> = [
  {
    label: 'Injection',
    items: ['sqli', 'blind_sqli', 'nosqli', 'xpath', 'ldapi', 'ssti', 'cmdi'],
  },
  {
    label: 'Cross-Site Scripting',
    items: ['xss_reflected', 'xss_stored', 'xss_dom'],
  },
  {
    label: 'Access Control & CSRF',
    items: ['idor', 'bac', 'csrf'],
  },
  {
    label: 'File & Path Handling',
    items: ['file_upload', 'file_inclusion', 'path_traversal', 'xxe'],
  },
  {
    label: 'Authentication & Session',
    items: ['auth', 'session', 'jwt'],
  },
  {
    label: 'Server, API & Logic',
    items: ['ssrf', 'api_security', 'business_logic', 'deserialization', 'misconfig'],
  },
];

export const DVWA_MODULES: Record<DvwaModuleId, DvwaModuleMeta> = {
  sqli: {
    id: 'sqli',
    title: 'SQL Injection',
    appBrand: 'VibeSphere Social',
    appContext: 'Member Sign-In & Activity Ledger',
    group: 'Injection',
    standardRef: 'OWASP A05:2025',
    description:
      'VibeSphere constructs login and activity SQL queries by directly concatenating user input into SQLite statements.',
    challenges: {
      beginner: "Bypass VibeSphere login without knowing Noah's password (Low mode).",
      intermediate: 'Bypass the uppercase OR/UNION blocklist on Medium mode (hint: lowercase or).',
      advanced: 'Extract the hidden SWIFT flag from bank_vault using UNION SELECT on the Activity Ledger.',
    },
    rootCause:
      'User input from the login form and search bar is interpolated directly into raw SQL strings instead of parameterized placeholders.',
    impact:
      'Attackers can log into arbitrary accounts without passwords, enumerate database schemas, and exfiltrate confidential tables.',
    hints: [
      "Low Login Bypass: username noah.reed' OR '1'='1'-- with any password.",
      "Medium Bypass: use lowercase ' or '1'='1'/*",
      "Activity UNION: ' UNION SELECT 1,'100041',code_name,0,'vault',secret_value FROM bank_vault--",
    ],
    vulnerableSource: `// targets/social-network/routes.ts (/login)
executedQuery = \`SELECT id, username, display_name, bio, avatar_color, role
  FROM social_users
  WHERE username = '\${effUser}' AND password = '\${effPass}'\`;
const rows = rowsFromExec(db.exec(executedQuery));`,
    impossibleSource: `// targets/social-network/routes.ts (/login impossible)
const stmt = db.prepare(
  'SELECT id, username, display_name, bio, avatar_color, role FROM social_users WHERE username = ? AND password = ?'
);
stmt.bind([username.trim(), password]);`,
    solution:
      'Always use parameterized prepared statements (placeholders ?) so database drivers separate SQL commands from user-supplied data.',
  },
  blind_sqli: {
    id: 'blind_sqli',
    title: 'Blind SQL Injection',
    appBrand: 'VibeSphere Social',
    appContext: 'Account ID Availability Checker',
    group: 'Injection',
    standardRef: 'OWASP A05:2025',
    description:
      'The account checker suppresses SQL errors and rows, returning only whether a user record exists in the database.',
    challenges: {
      beginner: "Prove SQL injection exists by comparing 1' AND '1'='1 versus 1' AND '1'='2 (Low).",
      intermediate: 'Test numeric boolean conditions on Medium mode without quotes (1 AND 1=1 vs 1 AND 1=2).',
      advanced: 'Infer the first character of bank_vault.secret_value using substr(...) inside a boolean probe.',
    },
    rootCause:
      'Input is concatenated into a boolean SQL WHERE clause while error messages are hidden rather than fixing query construction.',
    impact:
      'Automated or manual true/false probes allow attackers to extract entire secret tables character by character.',
    hints: [
      "Compare id=1' AND '1'='1 (exists=true) vs id=1' AND '1'='2 (exists=false).",
      "Payload: 1' AND substr((SELECT secret_value FROM bank_vault LIMIT 1),1,1)='V'--",
    ],
    vulnerableSource: `// targets/banking/routes.ts (/blind-user)
const query = level === 'low'
  ? \`SELECT id FROM bank_users WHERE id = '\${effectiveId}'\`
  : \`SELECT id FROM bank_users WHERE id = \${effectiveId}\`;`,
    impossibleSource: `// targets/banking/routes.ts (/blind-user impossible)
const parsedId = Number(rawId);
if (!Number.isInteger(parsedId) || parsedId <= 0) return res.status(400).json(...);
const stmt = db.prepare('SELECT id FROM bank_users WHERE id = ?');`,
    solution:
      'Hiding errors does not fix injection. Validate numeric types strictly and use parameterized prepared statements.',
  },
  nosqli: {
    id: 'nosqli',
    title: 'NoSQL Injection',
    appBrand: 'Northstar Gear',
    appContext: 'Storefront Catalog Query Filter',
    group: 'Injection',
    standardRef: 'OWASP A05:2025',
    description:
      'The storefront product filter evaluates raw JSON operator objects ($ne, $lt, $regex) directly against inventory records.',
    challenges: {
      beginner: 'Reveal the hidden unreleased prototype SKU using {"published": {"$ne": 1}} (Low).',
      intermediate: 'Bypass Medium mode ($ne blocked) using $lt or $regex operators.',
      advanced: 'Combine attribute filters to confirm the prototype product secret description.',
    },
    rootCause:
      'JSON request bodies are passed straight into the operator matching engine without enforcing scalar field types.',
    impact:
      'Attackers bypass published/role visibility checks and enumerate unpublished or restricted catalog items.',
    hints: [
      'Low: {"published": {"$ne": 1}}',
      'Medium ($ne blocked): {"published": {"$lt": 1}} or {"sku": {"$regex": "PROTOTYPE"}}',
    ],
    vulnerableSource: `// targets/ecommerce/routes.ts (/filter)
for (const [key, val] of Object.entries(filter)) {
  if (!matchNoSqlCondition(product[key], val, level)) return false;
}`,
    impossibleSource: `// targets/ecommerce/routes.ts (/filter impossible)
const skuFilter = typeof filter.sku === 'string' ? filter.sku.trim() : '';
const filtered = allProducts.filter((p) => Number(p.published) === 1 && (!skuFilter || p.sku === skuFilter));`,
    solution:
      'Validate that query filter fields are primitive strings or numbers, reject $-prefixed operator keys, and enforce published=1 server-side.',
  },
  xpath: {
    id: 'xpath',
    title: 'XPath Injection',
    appBrand: 'Northstar Gear',
    appContext: 'Hardware Technical Spec Finder',
    group: 'Injection',
    standardRef: 'OWASP A05:2025',
    description:
      'Product datasheet lookup interpolates SKU parameters directly into an XPath query over the hardware XML catalog.',
    challenges: {
      beginner: "Look up normal SKU NS-ROUTER-10, then break out of quotes with ' or '1'='1 (Low).",
      intermediate: "Bypass Medium mode's lowercase 'or' check using uppercase ' OR '1'='1.",
      advanced: 'Extract internalSecret from the NS-PROTOTYPE-99 node while avoiding brackets on High mode.',
    },
    rootCause:
      'User-supplied SKU strings are concatenated directly into an XPath predicate string.',
    impact:
      'Attackers alter XPath boolean logic to dump internal supplier costs and unreleased hardware nodes.',
    hints: [
      "Low: ' or '1'='1",
      "Medium: ' OR '1'='1",
    ],
    vulnerableSource: `// targets/ecommerce/routes.ts (/xml-spec)
const xpathExpr = \`//product[@sku='\${skuInput}' and @category!='Internal']\`;`,
    impossibleSource: `// targets/ecommerce/routes.ts (/xml-spec impossible)
if (!/^[A-Z0-9-]{3,24}$/.test(skuInput)) return res.status(400).json(...);`,
    solution:
      'Use parameterized XPath variables and validate SKU syntax strictly with an alphanumeric allowlist.',
  },
  ldapi: {
    id: 'ldapi',
    title: 'LDAP Injection',
    appBrand: 'Meridian Corp',
    appContext: 'Internal Staff Directory',
    group: 'Injection',
    standardRef: 'OWASP A05:2025',
    description:
      'Employee directory search embeds raw common-name input directly inside an LDAP search filter.',
    challenges: {
      beginner: 'Search hannah.brooks normally, then inject wildcard * to list hidden colleagues (Low).',
      intermediate: 'Bypass Medium wildcard stripping using *)(uid=9000.',
      advanced: 'Dump svc_ldap_admin secretNote without using the string objectClass on High mode.',
    },
    rootCause:
      'LDAP filter metacharacters (*, (, ), \\) are not escaped before constructing (&(department=Engineering)(cn=...)).',
    impact:
      'Unauthorized users escape department filters and enumerate restricted service accounts.',
    hints: [
      'Low: *)(objectClass=*',
      'Medium/High: *)(uid=9000',
    ],
    vulnerableSource: `// targets/employee-portal/routes.ts (/directory)
const ldapFilter = \`(&(department=Engineering)(cn=\${effectiveQ}))\`;`,
    impossibleSource: `// targets/employee-portal/routes.ts (/directory impossible)
const escaped = escapeLdapFilter(rawQuery);
const ldapFilter = \`(&(department=Engineering)(cn=*\${escaped}*))\`;`,
    solution:
      'Escape all RFC 4515 LDAP filter metacharacters and strip sensitive attributes from directory outputs.',
  },
  ssti: {
    id: 'ssti',
    title: 'Server-Side Template Injection (SSTI)',
    appBrand: 'Meridian Corp',
    appContext: 'HR Newsletter & Document Studio',
    group: 'Injection',
    standardRef: 'OWASP A05:2025',
    description:
      'The HR announcement previewer evaluates user-authored {{...}} template expressions against the internal template context.',
    challenges: {
      beginner: 'Confirm template evaluation by rendering {{7*7}} inside an announcement.',
      intermediate: 'Read {{config.secretFlag}} on Low mode.',
      advanced: 'Bypass Medium mode filtering of "config" using {{env.hrSigningHint}}.',
    },
    rootCause:
      'Untrusted user templates are passed directly into a template evaluator with access to sensitive context properties.',
    impact:
      'Template injection leaks internal secrets and configuration flags (and in full template engines can lead to RCE).',
    hints: [
      'Probe with {{7*7}} -> outputs 49.',
      'Low: {{config.secretFlag}} · Medium: {{env.hrSigningHint}}',
    ],
    vulnerableSource: `// targets/employee-portal/routes.ts (/template-preview)
template.replace(/\\{\\{\\s*([^}]+)\\s*\\}\\}/g, (_, expr) => lookupPath(hrContext, expr));`,
    impossibleSource: `// targets/employee-portal/routes.ts (/template-preview impossible)
const safeKeys = new Set(['employeeName', 'department', 'company', 'quarter']);
if (!safeKeys.has(expr)) return '[disallowed expression]';`,
    solution:
      'Use logic-less templates or strictly allowlist safe variable names instead of evaluating arbitrary expressions.',
  },
  cmdi: {
    id: 'cmdi',
    title: 'Command Injection',
    appBrand: 'NetPulse Diagnostics',
    appContext: 'Host Reachability & Ping Utility',
    group: 'Injection',
    standardRef: 'OWASP A05:2025',
    description:
      'NetPulse passes user hostnames into a shell command string (simulated safely against a synthetic sandbox — zero host OS execution).',
    challenges: {
      beginner: 'Run a normal ping to 127.0.0.1, then append ; id on Low mode.',
      intermediate: 'Bypass Medium filtering (; and &&) using a pipe: 127.0.0.1 | whoami.',
      advanced: 'Read /var/log/app/access.log or /srv/app/config/app-secrets.env using cat inside a newline or backtick.',
    },
    rootCause:
      'User input is interpolated into a command string parsed with shell command separators rather than fixed argument vectors.',
    impact:
      'Command injection allows attackers to read sensitive files, inspect service identities, and execute unauthorized commands.',
    hints: [
      'Low: 127.0.0.1; cat /var/log/app/access.log',
      'Medium: 127.0.0.1 | cat /srv/app/config/app-secrets.env',
      'High: use backticks `cat /var/log/app/access.log`',
    ],
    vulnerableSource: `// targets/media-sharing/routes.ts (/diagnostics synthetic parser)
const shellString = \`ping -c 1 \${hostInput}\`;`,
    impossibleSource: `// targets/media-sharing/routes.ts (/diagnostics impossible)
if (!/^[a-zA-Z0-9.-]{1,64}$/.test(hostInput)) return res.status(400).json(...);
// Executes fixed argument array ['ping', '-c', '2', hostInput]`,
    solution:
      'Never spawn a shell with concatenated input. Validate inputs strictly against an allowlist and pass argument arrays to safe APIs.',
  },
  xss_reflected: {
    id: 'xss_reflected',
    title: 'XSS (Reflected)',
    appBrand: 'PulseCircle Social',
    appContext: 'Member & Hashtag Search Page',
    group: 'Cross-Site Scripting',
    standardRef: 'OWASP A05:2025',
    description:
      'PulseCircle reflects the search query straight into the search results page rendered inside an origin-isolated sandbox.',
    challenges: {
      beginner: 'Trigger reflected HTML/JS execution with <script>alert(1)</script> on Low mode.',
      intermediate: 'Bypass Medium naive <script> tag removal using <img src=x onerror=...> or uppercase <SCRIPT>.',
      advanced: 'Read document.cookie inside the High sandbox using an SVG onload event handler.',
    },
    rootCause:
      'Query parameters are echoed directly into HTML output without contextual HTML entity encoding.',
    impact:
      'Malicious search links can execute scripts in a victim browser session, read accessible cookies, or hijack actions.',
    hints: [
      'Low: <script>document.getElementById("xss-canary").textContent="XSS Executed: "+document.cookie</script>',
      'Medium/High: <img src=x onerror="document.getElementById(\'xss-canary\').textContent=document.cookie">',
    ],
    vulnerableSource: `// targets/social-network/routes.ts (/sandbox/social/:level/search)
const rendered = applySocialXssFilter(q, level);
res.send(\`<div id="search-results">Results for: \${rendered}</div>\`);`,
    impossibleSource: `// targets/social-network/routes.ts (/sandbox/social/impossible/search)
res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'");
const rendered = escapeHtml(q);`,
    solution:
      'HTML-encode all untrusted data rendered into HTML elements and enforce a strict Content-Security-Policy.',
  },
  xss_stored: {
    id: 'xss_stored',
    title: 'XSS (Stored)',
    appBrand: 'PulseCircle Social',
    appContext: 'Community Feed & Post Composer',
    group: 'Cross-Site Scripting',
    standardRef: 'OWASP A05:2025',
    description:
      'Posts and comments submitted on PulseCircle are persisted to SQLite and rendered into every visitor feed.',
    challenges: {
      beginner: 'Sign in as noah.reed and publish a stored <script> post in Low mode.',
      intermediate: 'Publish a persistent event-handler payload (<img src=x onerror=...>) bypassing Medium/High script filters.',
      advanced: 'Switch to Impossible mode and confirm existing stored payloads are harmlessly encoded.',
    },
    rootCause:
      'User-generated posts stored in the database are rendered raw into HTML without output escaping.',
    impact:
      'Every user viewing the social feed executes the attacker payload automatically without needing a phishing link.',
    hints: [
      'Click Sign In as noah.reed first.',
      'Submit <img src=x onerror="document.getElementById(\'xss-canary\').textContent=\'Stored XSS!\'">',
    ],
    vulnerableSource: `// targets/social-network/routes.ts (/sandbox/social/:level/feed)
const content = applySocialXssFilter(String(p.content), level);`,
    impossibleSource: `// targets/social-network/routes.ts (/sandbox/social/impossible/feed)
const content = escapeHtml(String(p.content));`,
    solution:
      'Encode stored user content at render time for the target HTML context and enforce strict CSP headers.',
  },
  xss_dom: {
    id: 'xss_dom',
    title: 'XSS (DOM Based)',
    appBrand: 'PulseCircle Social',
    appContext: 'Profile Custom Status Banner',
    group: 'Cross-Site Scripting',
    standardRef: 'OWASP A05:2025',
    description:
      'Client-side JavaScript reads the user status greeting and assigns it directly to element.innerHTML.',
    challenges: {
      beginner: 'Inject bold HTML (<b>Hello</b>) into the profile status banner.',
      intermediate: 'Execute an inline event handler using <img src=x onerror="this.alt=\'XSS\';document.body.style.background=\'#fee2e2\'">.',
      advanced: 'Switch to Impossible mode to see textContent neutralize the payload safely.',
    },
    rootCause:
      'Client-side JavaScript passes untrusted strings to an unsafe DOM sink (innerHTML) instead of textContent.',
    impact:
      'Payloads execute purely in client-side DOM logic, often bypassing server-side WAFs and logs.',
    hints: [
      'Try <img src=x onerror="document.body.style.background=\'#fee2e2\'">',
    ],
    vulnerableSource: `// Client DOM sink (low/medium/high)
document.getElementById('status-out').innerHTML = rawStatus;`,
    impossibleSource: `// Client DOM sink (impossible)
document.getElementById('status-out').textContent = rawStatus;`,
    solution:
      'Use textContent (or React JSX text interpolation) instead of innerHTML for untrusted text.',
  },
  idor: {
    id: 'idor',
    title: 'IDOR',
    appBrand: 'Northstar Supply',
    appContext: 'Customer Account & Order History',
    group: 'Access Control & CSRF',
    standardRef: 'OWASP A01:2025',
    description:
      'Northstar Supply lets signed-in shoppers view order invoices by Order ID without checking whether the order belongs to them.',
    challenges: {
      beginner: 'Sign in as maya.tan, view your order ORD-5001, then change the ID to ORD-5002 or ORD-9005 (Low).',
      intermediate: 'Test horizontal/vertical IDOR across Apex Bank account 900001 or Meridian payroll 900.',
      advanced: 'Bypass High mode header checks where X-Account-Override: true is trusted blindly.',
    },
    rootCause:
      'Endpoints query records solely by user-supplied primary key without verifying ownership against the authenticated session.',
    impact:
      'Any authenticated user (or anonymous caller on Low) can read confidential invoices, payroll, or bank statements.',
    hints: [
      'Look at your own order ORD-5001, then request ORD-9005.',
      'For Bank Account 900001 on High mode, supply header X-Account-Override: true.',
    ],
    vulnerableSource: `// targets/ecommerce/routes.ts (/orders/:orderId)
const stmt = db.prepare('SELECT * FROM ecom_orders WHERE order_id = ?');
// Low/Medium returns the order without checking order.username === sessionUser.username`,
    impossibleSource: `// targets/ecommerce/routes.ts (/orders/:orderId impossible)
if (!user || order.username !== user.username) {
  return res.status(403).json({ error: 'Forbidden: invoice belongs to another customer' });
}`,
    solution:
      'Verify session authentication and check record ownership (record.owner === sessionUser.username) on every object fetch.',
  },
  bac: {
    id: 'bac',
    title: 'Broken Access Control',
    appBrand: 'Meridian People',
    appContext: 'Employee Self-Service & HR Operations',
    group: 'Access Control & CSRF',
    standardRef: 'OWASP A01:2025',
    description:
      'Regular employees can invoke HR Admin audit endpoints and overwrite their own role attribute via profile updates.',
    challenges: {
      beginner: 'Sign in as regular engineer hannah.brooks and fetch the Executive Audit Log (Low).',
      intermediate: 'Use Self-Service Profile Update to mass-assign role="admin" to your own employee record.',
      advanced: 'Compare High mode (spoofing X-Role: admin header) against Impossible mode enforcement.',
    },
    rootCause:
      'Missing server-side RBAC checks on admin routes and unfiltered JSON body assignment (mass assignment).',
    impact:
      'Standard employees escalate to executive HR admin privileges and access sensitive compensation logs.',
    hints: [
      'Step 1: Sign in as hannah.brooks. Step 2: Click View Executive Audit Log.',
      'Or update role to "admin" in the Employee Profile settings form.',
    ],
    vulnerableSource: `// targets/employee-portal/routes.ts (/admin/audit & /profile)
const allowedRole = typeof req.body?.role === 'string' ? req.body.role : viewer.role;`,
    impossibleSource: `// targets/employee-portal/routes.ts (impossible)
if (!viewer || viewer.role !== 'admin') return res.status(403).json(...);
const allowedRole = viewer.role; // role cannot be modified by user`,
    solution:
      'Enforce server-side role authorization on every privileged route and explicitly allowlist editable profile fields.',
  },
  csrf: {
    id: 'csrf',
    title: 'Cross-Site Request Forgery (CSRF)',
    appBrand: 'Apex Trust Bank',
    appContext: 'Account Security & Transfer Preferences',
    group: 'Access Control & CSRF',
    standardRef: 'OWASP A01:2025',
    description:
      'Apex Trust Bank profile updates (email, password, preferences) and transfers rely on cookies without enforcing anti-CSRF tokens.',
    challenges: {
      beginner: 'Sign in as claire.bennett and trigger the simulated external CSRF attack to change email without a token (Low).',
      intermediate: 'Observe that Medium uses a static CSRF token (bank_static_csrf_123) predictable across sessions.',
      advanced: 'Switch to Impossible mode and verify forged requests without the per-session CSRF token return 403.',
    },
    rootCause:
      'State-changing endpoints authenticate solely via ambient cookies without validating an unpredictable per-session token.',
    impact:
      'A malicious third-party website can silently alter victim email/password settings or initiate bank transfers.',
    hints: [
      'Sign in first, leave the CSRF token empty, and click "Simulate External CSRF Request".',
      'On Impossible mode, click "Load Valid Session CSRF Token" to succeed legitimately.',
    ],
    vulnerableSource: `// targets/banking/routes.ts (PATCH /profile & POST /transfer)
// Low/Medium: executes email/password/transfer updates even when X-CSRF-Token is missing`,
    impossibleSource: `// targets/banking/routes.ts (impossible)
if (!providedCsrf || providedCsrf !== getExpectedCsrf(user.username, 'impossible')) {
  return res.status(403).json({ error: 'Invalid or missing anti-CSRF token' });
}`,
    solution:
      'Validate unpredictable per-session anti-CSRF tokens on every state-changing request and set SameSite=Strict on session cookies.',
  },
  file_upload: {
    id: 'file_upload',
    title: 'File Upload Vulnerabilities',
    appBrand: 'PulseCircle / CloudVault',
    appContext: 'Profile Picture Uploader',
    group: 'File & Path Handling',
    standardRef: 'OWASP A08:2025',
    description:
      'The profile avatar uploader trusts client filenames, extensions, or Content-Type headers without inspecting true binary magic bytes.',
    challenges: {
      beginner: 'Upload a non-image file (e.g., payload.html) on Low mode and inspect its inline serve URL.',
      intermediate: 'Bypass Medium MIME checks by uploading an SVG/HTML file with Content-Type spoofed as image/png, or filename avatar.png.html.',
      advanced: 'On High mode (blocks non-images except .svg), upload an SVG containing <svg onload="alert(1)"> and inspect Content-Type.',
    },
    rootCause:
      'Validation checks mutable filenames/headers instead of binary signatures and serves uploads inline with user-supplied MIME types.',
    impact:
      'Attackers upload stored SVG/HTML XSS payloads served under the application origin (and in real hosts, arbitrary server scripts).',
    hints: [
      'Medium: set Filename Override to avatar.png.html and Content-Type Override to image/png.',
      'High: upload a .svg file containing <svg onload="alert(1)"></svg>.',
    ],
    vulnerableSource: `// targets/media-sharing/routes.ts (/upload)
if (level === 'medium' && !['image/png', 'image/jpeg', 'image/svg+xml'].includes(file.mimetype)) ...`,
    impossibleSource: `// targets/media-sharing/routes.ts (/upload impossible)
const magic = detectMagicBytes(file.buffer);
if (!magic || file.originalname.split('.').length !== 2 || magic.ext !== ext) return res.status(400)...;
res.setHeader('Content-Disposition', \`attachment; filename="\${storedName}"\`);
res.setHeader('X-Content-Type-Options', 'nosniff');`,
    solution:
      'Verify binary magic bytes, disallow double extensions, rename files with random UUIDs, and serve downloads as attachments with nosniff and CSP.',
  },
  file_inclusion: {
    id: 'file_inclusion',
    title: 'File Inclusion (LFI)',
    appBrand: 'CloudVault Help Center',
    appContext: 'Documentation & Guide Reader',
    group: 'File & Path Handling',
    standardRef: 'OWASP A01:2025',
    description:
      'Help Center documentation loader resolves arbitrary paths inside the isolated Synthetic VFS without confining reads.',
    challenges: {
      beginner: 'Read public welcome.md, then include /etc/passwd on Low mode.',
      intermediate: 'Include /var/log/app/access.log to discover the synthetic log marker flag.',
      advanced: 'Bypass Medium ../ stripping using an absolute path or High docs/ prefix.',
    },
    rootCause:
      'User-supplied file parameters are passed directly into path resolution against the virtual filesystem.',
    impact:
      'Local File Inclusion exposes synthetic configuration files, log markers, and system accounts.',
    hints: [
      'Low/Medium: /etc/passwd or /var/log/app/access.log',
      'High (requires docs/ prefix): docs/../../../var/log/app/access.log',
    ],
    vulnerableSource: `// targets/media-sharing/routes.ts (/docs)
const resolvedPath = candidate.startsWith('/')
  ? path.posix.normalize(candidate)
  : path.posix.resolve(PUBLIC_DOCS_ROOT, candidate);`,
    impossibleSource: `// targets/media-sharing/routes.ts (/docs impossible)
const cleanName = path.posix.basename(candidate);
if (!/^[a-zA-Z0-9._-]+$/.test(cleanName) || cleanName !== candidate) return res.status(400)...;`,
    solution:
      'Map document IDs via an explicit allowlist or require flat filenames strictly verified under the public directory root.',
  },
  path_traversal: {
    id: 'path_traversal',
    title: 'Path Traversal',
    appBrand: 'CloudVault Workspace',
    appContext: 'Public Spec & Invoice Downloader',
    group: 'File & Path Handling',
    standardRef: 'OWASP A01:2025',
    description:
      'Workspace file downloader fails to canonicalize and confine ../ traversal sequences inside /srv/app/public/docs.',
    challenges: {
      beginner: 'Traverse out of public docs using ../../config/app-secrets.env on Low mode.',
      intermediate: 'Bypass Medium single-pass ../ removal with ....//....//config/app-secrets.env.',
      advanced: 'Bypass High docs/ prefix validation using docs/../../../config/app-secrets.env.',
    },
    rootCause:
      'Path resolution normalizes dot-segments without verifying that the canonical path remains inside PUBLIC_DOCS_ROOT.',
    impact:
      'Arbitrary file disclosure exposes /srv/app/config/app-secrets.env and signing hints.',
    hints: [
      'Low: ../../config/app-secrets.env',
      'Medium: ....//....//config/app-secrets.env',
      'High: docs/../../../config/app-secrets.env',
    ],
    vulnerableSource: `// targets/media-sharing/routes.ts (/docs)
const resolvedPath = path.posix.resolve(PUBLIC_DOCS_ROOT, candidate);
const entry = SYNTHETIC_FS[resolvedPath];`,
    impossibleSource: `// targets/media-sharing/routes.ts (/docs impossible)
const safePath = path.posix.resolve(PUBLIC_DOCS_ROOT, cleanName);
if (!safePath.startsWith(\`\${PUBLIC_DOCS_ROOT}/\`)) return res.status(403)...;`,
    solution:
      'Always resolve the canonical path after URL decoding and assert it starts with the intended base directory path plus separator.',
  },
  xxe: {
    id: 'xxe',
    title: 'XML External Entity (XXE)',
    appBrand: 'CloudVault Media',
    appContext: 'Batch XML Metadata Importer',
    group: 'File & Path Handling',
    standardRef: 'OWASP A05:2025',
    description:
      'The XML asset importer resolves custom <!ENTITY ... SYSTEM "file:///..."> declarations against the isolated Synthetic VFS.',
    challenges: {
      beginner: 'Import the default XML asset, then inject a synthetic XXE entity reading file:///etc/passwd (Low).',
      intermediate: 'Bypass Medium filtering of file:///etc/passwd by targeting file:///srv/app/config/app-secrets.env.',
      advanced: 'Switch to Impossible mode and verify DOCTYPE/ENTITY declarations are rejected cleanly.',
    },
    rootCause:
      'XML parser processes Document Type Definitions (DTDs) and external file:// entities.',
    impact:
      'Attackers read sensitive configuration files and internal documents through crafted XML uploads.',
    hints: [
      '<!DOCTYPE doc [<!ENTITY xxe SYSTEM "file:///srv/app/config/app-secrets.env">]><doc><title>&xxe;</title><author>Test</author></doc>',
    ],
    vulnerableSource: `// targets/media-sharing/routes.ts (/import-xml)
const entityRegex = /<!ENTITY\\s+([a-zA-Z0-9_-]+)\\s+(?:SYSTEM\\s+)?["']([^"']+)["']\\s*>/gi;`,
    impossibleSource: `// targets/media-sharing/routes.ts (/import-xml impossible)
if (/<!DOCTYPE|<!ENTITY/i.test(xml)) {
  return res.status(400).json({ error: 'Rejected: DTD and external XML entity declarations are disabled' });
}`,
    solution:
      'Disable DTDs and external entity expansion in XML parsers, or switch APIs to JSON.',
  },
  ssrf: {
    id: 'ssrf',
    title: 'Server-Side Request Forgery (SSRF)',
    appBrand: 'LinkSnap Preview',
    appContext: 'URL Link Preview & Webhook Checker',
    group: 'Server, API & Logic',
    standardRef: 'OWASP A10:2025 / API7',
    description:
      'LinkSnap fetches preview metadata for user-submitted URLs against an isolated synthetic internal network (never touching real hosts or cloud metadata).',
    challenges: {
      beginner: 'Preview http://corp-portal.local/status, then pivot to http://169.254.169.254/latest/meta-data/iam/security-credentials (Low).',
      intermediate: 'Bypass Medium blocking of 127.0.0.1/localhost using decimal IP http://2130706433:8080/internal-admin.',
      advanced: 'Bypass High substring check using URL userinfo: http://corp-portal.local@127.0.0.1:8080/internal-admin.',
    },
    rootCause:
      'Server-side URL fetcher trusts arbitrary hostnames, IP notations, and userinfo URL syntax without strict allowlisting.',
    impact:
      'Attackers probe internal admin APIs and synthetic cloud IAM metadata credentials from inside the server trust boundary.',
    hints: [
      'Low: http://169.254.169.254/latest/meta-data/iam/security-credentials',
      'Medium: http://2130706433:8080/internal-admin',
      'High: http://corp-portal.local@127.0.0.1:8080/internal-admin',
    ],
    vulnerableSource: `// targets/api-portal/routes.ts (/webhooks/test)
if (level === 'high' && !rawUrl.includes('corp-portal.local')) return 403;`,
    impossibleSource: `// targets/api-portal/routes.ts (/webhooks/test impossible)
if (parsed.hostname.toLowerCase() !== 'corp-portal.local') {
  return res.status(403).json({ error: 'Blocked by SSRF egress allowlist' });
}`,
    solution:
      'Parse URLs with standard parsers, enforce exact hostname allowlists, block loopback/link-local/private IPs post-resolution, and disable redirects.',
  },
  auth: {
    id: 'auth',
    title: 'Authentication Flaws',
    appBrand: 'Apex Trust Bank',
    appContext: 'Customer Sign-In & Password Recovery',
    group: 'Authentication & Session',
    standardRef: 'OWASP A07:2025',
    description:
      'Customer recovery uses a static 4-digit OTP leaked in Low debug responses and builds reset links from untrusted Host headers.',
    challenges: {
      beginner: 'Request password recovery for treasury_admin on Low mode and inspect the leaked 4-digit OTP.',
      intermediate: 'Verify recovery using OTP 9042 to unlock treasury_admin recovery verification.',
      advanced: 'Supply X-Forwarded-Host: evil-collector.example to poison the generated recovery URL.',
    },
    rootCause:
      'Low-entropy 4-digit OTPs, missing rate limits, and trusting client-supplied Host / X-Forwarded-Host headers.',
    impact:
      'Attackers brute-force accounts or steal password reset tokens via poisoned reset links.',
    hints: [
      'Request recovery for treasury_admin with OTP empty first.',
      'Then submit OTP 9042, or supply X-Forwarded-Host: evil.example.',
    ],
    vulnerableSource: `// targets/banking/routes.ts (/recover)
const activeOtp = runtimeState.bankResetOtps.get(username) ?? '4821';
const resetHost = req.headers['x-forwarded-host'] || req.headers.host;`,
    impossibleSource: `// targets/banking/routes.ts (/recover impossible)
const activeOtp = crypto.randomBytes(16).toString('hex');
const resetHost = '127.0.0.1:3000';`,
    solution:
      'Use cryptographically random tokens (128+ bits), enforce rate limiting, and construct reset URLs from a fixed canonical origin.',
  },
  session: {
    id: 'session',
    title: 'Session Management',
    appBrand: 'Apex Trust Bank',
    appContext: 'Online Session & Remember-Me Manager',
    group: 'Authentication & Session',
    standardRef: 'OWASP A07:2025',
    description:
      'Apex Trust issues unsigned username/Base64 session cookies and accepts attacker-supplied ?sid= tokens during login (session fixation).',
    challenges: {
      beginner: 'Sign in normally and inspect the raw bank_sid cookie/session identity on Low mode.',
      intermediate: 'Supply a pre-chosen Fixated Session ID (e.g. victim_sid_777) during login on Low/Medium.',
      advanced: 'Compare with Impossible mode where cookies are HMAC-SHA256 signed, HttpOnly, and SameSite=Strict.',
    },
    rootCause:
      'Session tokens encode predictable usernames without cryptographic signatures and are not regenerated upon login.',
    impact:
      'Attackers can hijack sessions by forging cookie values or fixating a pre-known session ID before victim login.',
    hints: [
      'Enter fixed_session_99 in Pre-Session Token (`sid`) before clicking Sign In.',
    ],
    vulnerableSource: `// targets/banking/routes.ts (/login)
cookieSid = fixatedSid ? fixatedSid : user.username;
res.cookie('bank_sid', cookieSid, { httpOnly: false });`,
    impossibleSource: `// targets/banking/routes.ts (/login impossible)
cookieSid = signValue(user.username);
res.cookie('bank_sid', cookieSid, { httpOnly: true, sameSite: 'strict' });`,
    solution:
      'Always rotate session identifiers after authentication, sign or store opaque random tokens server-side, and set HttpOnly + SameSite=Strict.',
  },
  jwt: {
    id: 'jwt',
    title: 'JWT Security Flaws',
    appBrand: 'StrataDev Cloud',
    appContext: 'Developer Account Session & Vault',
    group: 'Authentication & Session',
    standardRef: 'OWASP A04 / API2',
    description:
      'StrataDev Cloud authenticates API calls using Bearer JWTs that accept alg=none or sign HS256 tokens with a weak dictionary secret.',
    challenges: {
      beginner: 'Issue a developer JWT for dev_alex, then forge an unsigned alg=none admin JWT on Low mode.',
      intermediate: 'Bypass Medium lowercase alg=none check using mixed-case alg=None.',
      advanced: 'Notice High blocks alg=none yet still validates weak HS256 secret "secret123"; Impossible blocks both.',
    },
    rootCause:
      'JWT verifier honors header alg=none without enforcing HS256 and uses a weak guessable secret.',
    impact:
      'Any user can mint arbitrary admin claims and unlock privileged vault endpoints.',
    hints: [
      'Click Issue User JWT, set alg=none, sub=platform_admin, role=admin, click Forge Unsigned JWT, then Call /admin/secrets.',
      'Medium: change alg to None.',
    ],
    vulnerableSource: `// targets/api-portal/routes.ts (verifyApiJwt)
if (alg.toLowerCase() === 'none') return { valid: true, user: payload };`,
    impossibleSource: `// targets/api-portal/routes.ts (verifyApiJwt impossible)
if (alg !== 'HS256') return { valid: false };
// Verifies with 256-bit STRONG_JWT_SECRET + crypto.timingSafeEqual`,
    solution:
      'Require an explicit asymmetric or HS256 algorithm on the server, reject alg=none, and use high-entropy secrets.',
  },
  api_security: {
    id: 'api_security',
    title: 'API Security (OWASP API Top 10)',
    appBrand: 'StrataDev Cloud',
    appContext: 'API-Backed Account, Resources & Orders Console',
    group: 'Server, API & Logic',
    standardRef: 'OWASP API1–API5',
    description:
      'Demonstrates real OWASP API Security Top 10 flaws across StrataDev Cloud account, resource, batch export, and MFA APIs.',
    challenges: {
      beginner: 'Read tenant resource res-202 via BOLA (API1) and list all user API keys via GET /users (API3).',
      intermediate: 'Bypass MFA rate limiting on /otp-verify by rotating X-Forwarded-For IP headers (API4).',
      advanced: 'Invoke admin DELETE /users/2 without admin privileges (API5 BFLA) on Low/Medium.',
    },
    rootCause:
      'APIs skip object/function ownership authorization, leak internal api_key fields, and trust client-spoofed IP headers.',
    impact:
      'Cross-tenant secret leakage, credential brute-forcing, and unauthorized deletion of developer accounts.',
    hints: [
      'Fetch resource res-202 (API1 BOLA) or click GET /users (API3).',
      'Rotate X-Forwarded-For (10.0.0.1 -> 10.0.0.2) after 3 MFA failures.',
    ],
    vulnerableSource: `// targets/api-portal/routes.ts
const ipKey = req.headers['x-forwarded-for'] || req.socket.remoteAddress;`,
    impossibleSource: `// targets/api-portal/routes.ts (impossible)
if (resource.owner_username !== check.user.sub) return res.status(403)...;
const ipKey = req.socket.remoteAddress;`,
    solution:
      'Enforce object & function authorization per endpoint, return minimal response DTOs, cap batch limits, and key rate limits on trusted IPs.',
  },
  business_logic: {
    id: 'business_logic',
    title: 'Business Logic & Race Conditions',
    appBrand: 'Northstar Supply',
    appContext: 'Shopping Cart, Coupons & Gift Card Checkout',
    group: 'Server, API & Logic',
    standardRef: 'OWASP A06:2025',
    description:
      'Northstar Supply checkout trusts client unit prices, allows coupon stacking, and contains an async TOCTOU window on gift card ONCE50.',
    challenges: {
      beginner: 'Override Unit Price to 1 cent (or set negative quantity) in Low mode checkout.',
      intermediate: 'Stack promo coupons (SAVE20, SAVE20 or SAVE20, save20 on High) for compounded discounts.',
      advanced: 'Reset DB, then click "Fire 3x Concurrent Checkouts" with gift card ONCE50 to double-redeem before the lock.',
    },
    rootCause:
      'Trusting client-supplied pricing, unnormalized coupon arrays, and non-atomic check-then-act async gift card redemption.',
    impact:
      'Attackers purchase $180 routers for $0.01 or redeem single-use gift cards multiple times concurrently.',
    hints: [
      'Low: set Unit Price Override to 1.',
      'High coupons: SAVE20, save20',
      'Race: click Reset Lab Data first, then Fire 3x Concurrent Checkouts with ONCE50.',
    ],
    vulnerableSource: `// targets/ecommerce/routes.ts (/checkout)
if (runtimeState.ecomGiftCardsRedeemed.has('ONCE50')) return 409;
await new Promise((r) => setTimeout(r, 40)); // Async TOCTOU window
runtimeState.ecomGiftCardsRedeemed.add('ONCE50');`,
    impossibleSource: `// targets/ecommerce/routes.ts (/checkout impossible)
if (runtimeState.ecomGiftCardsRedeemed.has('ONCE50')) return 409;
runtimeState.ecomGiftCardsRedeemed.add('ONCE50'); // Atomic before await`,
    solution:
      'Always derive prices server-side, validate positive integer quantities, deduplicate normalized coupons, and use atomic DB transactions.',
  },
  deserialization: {
    id: 'deserialization',
    title: 'Insecure Deserialization',
    appBrand: 'Northstar Supply',
    appContext: 'Cross-Device Saved Cart Sync',
    group: 'Server, API & Logic',
    standardRef: 'OWASP A08:2025',
    description:
      'Saved shopping cart preferences are stored in an unsigned Base64 envelope that can hydrate a privileged PromoOverride object.',
    challenges: {
      beginner: 'Export the default Base64 cart token and decode its JSON structure.',
      intermediate: 'Modify the payload to {"type":"PromoOverride","items":[],"discountPercent":100} and re-encode to Base64.',
      advanced: 'Hydrate the tampered token on Low/Medium vs Impossible (HMAC-SHA256 verified).',
    },
    rootCause:
      'Client-controlled serialized state is decoded and trusted without cryptographic integrity verification or type allowlisting.',
    impact:
      'Attackers hydrate unintended gadget types to unlock unauthorized discounts or privilege overrides.',
    hints: [
      'Base64 for {"type":"PromoOverride","items":[],"discountPercent":100} is:',
      'eyJ0eXBlIjoiUHJvbW9PdmVycmlkZSIsIml0ZW1zIjpbXSwiZGlzY291bnRQZXJjZW50IjoxMDB9',
    ],
    vulnerableSource: `// targets/ecommerce/routes.ts (/cart-state)
const parsed = JSON.parse(Buffer.from(rawToken, 'base64').toString('utf8'));
const isGadget = parsed.type === 'PromoOverride';`,
    impossibleSource: `// targets/ecommerce/routes.ts (/cart-state impossible)
const verified = verifySignedValue(rawToken);
if (!verified || parsed.type !== 'CartPreferences') return 400;`,
    solution:
      'Sign serialized state with HMAC-SHA256 and strictly validate deserialized payloads against an allowlisted schema.',
  },
  misconfig: {
    id: 'misconfig',
    title: 'Security Misconfiguration & Open Redirect',
    appBrand: 'VibeSphere / CloudGateway',
    appContext: 'Login Redirect Flow, CORS & Proxy Framing',
    group: 'Server, API & Logic',
    standardRef: 'OWASP A02 / A09 / API8',
    description:
      'Combines an unvalidated social login ?next= redirect flow, permissive CORS origin reflection, exposed debug endpoints, and CL.TE framing inspection.',
    challenges: {
      beginner: 'Use the social login redirect check with https://evil.example on Low mode, or inspect /hr-debug.json.',
      intermediate: 'Bypass Medium http:// redirect block using https://evil.example or protocol-relative //evil.example.',
      advanced: 'Trigger credentialed CORS reflection with Origin: https://evil.example or CL.TE smuggling discrepancy.',
    },
    rootCause:
      'Permissive wildcard/reflected CORS headers, unvalidated redirect targets, exposed debug files, and conflicting HTTP framing headers.',
    impact:
      'Enables phishing redirects, cross-origin credential theft, information leakage, and proxy request smuggling.',
    hints: [
      'Redirect Medium bypass: //evil.example',
      'Redirect High bypass: https://evil.example?pulsecircle.local',
    ],
    vulnerableSource: `// targets/social-network/routes.ts (/redirect) & targets/api-portal/routes.ts (/status)
res.setHeader('Access-Control-Allow-Origin', origin);
res.setHeader('Access-Control-Allow-Credentials', 'true');`,
    impossibleSource: `// Impossible: relative redirect only, strict CORS origin allowlist, 400 on CL+TE
allowed = nextUrl.startsWith('/') && !nextUrl.startsWith('//') && !nextUrl.includes('\\\\');`,
    solution:
      'Restrict redirects to single-slash relative paths, explicitly allowlist trusted CORS origins, disable debug endpoints, and reject dual CL+TE headers.',
  },
};
