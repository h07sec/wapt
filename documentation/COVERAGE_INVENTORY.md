# VulnLab Complete Feature & Vulnerability Coverage Inventory

## Architectural Separation

1. **VulnLab Control Panel (`/`)**: DVWA-inspired central training manager providing target launcher, global security level selector (`low`, `medium`, `high`, `impossible`), challenge instructions, progressive hints, flag verification, progress tracking, health check, and full database reset. Zero vulnerability testing forms reside inside the Control Panel.
2. **Six Independent Target Websites (`/target/*`)**: Each target has dedicated branding, navigation, pages, SQLite tables, user accounts, and workflows, completely isolated visually from VulnLab.

---

## Target Applications & Vulnerability Mapping

### Target 1: Apex Trust Bank (`/target/banking` · `/api/targets/banking`)
- **Features**: Customer Login & Registration, Account Dashboard (Checking/Savings), Transaction History & Search, Wire/Internal Transfers, Password Recovery, Profile & Security Settings.
- **Vulnerabilities**:
  - SQL Injection (Auth bypass on login + `UNION SELECT` on transaction search)
  - Authentication Failures & Weak Password Recovery (predictable OTP / leaked recovery token)
  - Session Fixation & Unsigned Session Cookies (`?sid=` fixation, unverified `bank_sid`)
  - IDOR & Broken Access Control (accessing other customers' account statements & receipts)
  - Business Logic & Race Condition (negative transfer amounts + async check-then-act double-spend)
  - CSRF & Clickjacking (missing CSRF token, missing `SameSite`, missing `frame-ancestors`)
  - Host-Header Injection (password reset URL built from untrusted `Host` header)

### Target 2: PulseCircle (`/target/social` · `/api/targets/social` · `/sandbox/social`)
- **Features**: Public Feed & Post Composer, Comments, User Profiles, Profile Search, Direct Messaging, Friend Requests, Avatar Image Upload, Outbound Link Redirect.
- **Vulnerabilities**:
  - Stored XSS (posts/comments rendered raw inside origin-isolated `/sandbox/social/:level/feed`)
  - Reflected XSS (profile/hashtag search rendered raw inside `/sandbox/social/:level/search`)
  - DOM-based XSS (client-side `#status=` profile greeting using `innerHTML` vs `textContent`)
  - CSRF (friend requests & bio updates missing anti-CSRF token)
  - IDOR & Broken Access Control (reading private Direct Messages & hijacking friend requests)
  - File Upload Weaknesses (avatar MIME/extension spoofing & SVG XSS)
  - Open Redirect (`/redirect?next=` allowing arbitrary external phishing redirects)

### Target 3: Northstar Supply (`/target/ecommerce` · `/api/targets/ecommerce`)
- **Features**: Product Catalogue, Standard & Advanced Filter Search, XML Technical Spec Viewer, Shopping Cart, Checkout & Gift Card Redemption, Saved Cart Preferences, Order History, Product Reviews.
- **Vulnerabilities**:
  - SQL Injection (catalogue search & review query)
  - NoSQL Injection (MongoDB-style JSON operator filter `$lt`, `$ne`, `$regex` exposing hidden SKUs)
  - XPath Injection (XML product specification lookup dumping supplier cost nodes)
  - IDOR (viewing arbitrary customer order invoices `/orders/:orderId`)
  - Price Manipulation & Coupon Abuse (client `unitPriceCents`, negative qty, coupon stacking/normalization)
  - Race Condition (async double-redemption of single-use gift card `ONCE50`)
  - Insecure Deserialization (Base64 cart preference envelope hydrating `PromoOverride` gadget)

### Target 4: CloudVault Media (`/target/media` · `/api/targets/media`)
- **Features**: User Registration/Login, Image & Document Uploader, Workspace File Manager, Public/Private Share Links, File Downloader, Image Filename Processor, Batch XML Metadata Importer.
- **Vulnerabilities**:
  - File Upload, Extension & MIME Validation Flaws (double extension `.png.html`, spoofed `Content-Type`)
  - SVG-related XSS (inline `image/svg+xml` without CSP)
  - Path Traversal & LFI (document download escaping `/srv/app/public/docs` within Synthetic VFS)
  - XXE Injection (XML metadata importer resolving `<!ENTITY xxe SYSTEM "file:///...">` inside Synthetic VFS)
  - Unsafe File Processing / Command Injection Concepts (filename processor parsed against synthetic tool dispatcher — never host OS shell)
  - Information Disclosure & Predictable Share Tokens

### Target 5: Meridian People (`/target/hr` · `/api/targets/hr`)
- **Features**: Employee Login, Employee Directory Search, Leave Request Workflow, Payroll & Tax Statements, Custom HR Announcement Template Preview, Admin Audit Dashboard.
- **Vulnerabilities**:
  - Broken Access Control & Privilege Escalation (missing role guards on `/admin/audit` & leave approval)
  - LDAP Injection (synthetic LDAP filter `(&(department=Engineering)(cn=${input}))` exposing restricted accounts)
  - SSTI (sandboxed `{{...}}` expression evaluator exposing `hrContext` & `config.secretFlag` — never host Node globals)
  - IDOR & Mass Assignment (reading peer payroll & mutating `role`/`salary`)
  - Information Disclosure & Security Misconfiguration

### Target 6: StrataDev Cloud (`/target/api` · `/api/targets/api`)
- **Features**: Interactive API Docs, API Key Management, Tenant User Management, Resource Endpoints, API Testing Console, Webhook Tester, Usage & Rate-Limit Metrics, HTTP Proxy Discrepancy Inspector.
- **Vulnerabilities**:
  - OWASP API1:2023 BOLA (cross-tenant resource access `/resources/:id`)
  - OWASP API2:2023 Broken Auth & JWT Flaws (`alg=none`, mixed-case `None`, weak secret `secret123`)
  - OWASP API3:2023 BOPLA (Excessive Data Exposure & Nested Mass Assignment)
  - OWASP API4:2023 Unrestricted Resource Consumption & Rate-Limiting Bypass (`limit=100000`, `X-Forwarded-For` spoof)
  - OWASP API5:2023 BFLA (standard dev deleting users / rotating admin keys)
  - OWASP API7:2023 SSRF (Synthetic Internal Network metadata & internal admin pivot)
  - OWASP API8:2023 Security Misconfiguration, CORS Reflection, Security Headers & HTTP Request Smuggling Concepts (CL.TE discrepancy parser)

---

## Standards Coverage Matrix

### OWASP Top 10 (2025)
1. **A01 Broken Access Control**: Banking IDOR, Social DM IDOR, Ecommerce Order IDOR, HR Privilege Escalation, Path Traversal, CSRF, Open Redirect
2. **A02 Security Misconfiguration**: API & Banking security headers, CORS reflection, Clickjacking, Exposed debug manifests, Host-header injection
3. **A03 Software Supply Chain / Deserialization & Integrity**: Ecommerce Insecure Deserialization gadget hydration, File Upload integrity
4. **A04 Cryptographic Failures**: Weak JWT secret `secret123`, unsigned cookies, weak 4-digit recovery OTP
5. **A05 Injection**: SQLi, NoSQLi, LDAPi, XPath, SSTI, Command Injection concepts, Reflected/Stored/DOM XSS, XXE
6. **A06 Insecure Design**: Banking negative transfers & Race Condition, Ecommerce coupon stacking & Race Condition
7. **A07 Authentication Failures**: Banking SQLi & session fixation, JWT `alg=none`, API brute-force / rate-limit bypass
8. **A08 Software or Data Integrity Failures**: Unsigned serialized cart state, File Upload MIME/magic-byte bypass
9. **A09 Security Logging & Monitoring Failures**: Exposed diagnostic stack traces & silent audit bypasses
10. **A10 Server-Side Request Forgery / Mishandling**: API Portal Synthetic SSRF (`169.254.169.254`, `127.0.0.1:8080`, userinfo `@` bypass)

### OWASP API Security Top 10 (2023)
- API1 BOLA, API2 Broken Auth, API3 BOPLA, API4 Unrestricted Resource Consumption, API5 BFLA, API6 Unrestricted Access to Sensitive Business Flows (Ecommerce/Banking Logic & Race Conditions), API7 SSRF, API8 Security Misconfiguration, API9 Improper Inventory Management (exposed `/debug.json` & legacy endpoints), API10 Unsafe Consumption of APIs (Webhook SSRF & XML/deserialization parsing).
