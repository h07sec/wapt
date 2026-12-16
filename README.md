# VulnLab — Multi-Target WAPT Training Environment

VulnLab is an isolated, local-first Web Application Penetration Testing (WAPT) platform featuring a DVWA-inspired **Control Panel (`/`)** and **six independent, realistic target web applications (`/target/*`)** covering OWASP Top 10 (2025) and OWASP API Security Top 10 (2023).

> **Security Notice**: This environment intentionally implements genuine vulnerable web behaviors for authorized local training. Run it **only on localhost** inside an isolated container or local dev environment. Never expose VulnLab on internet-facing networks.

## Architecture

1. **VulnLab Control Panel (`/`)**: Central training manager for switching the global security level (`low`, `medium`, `high`, `impossible`), launching targets, reading challenge instructions/hints, verifying flags, tracking progress, resetting databases, and running live target checks.
2. **Six Independent Target Websites**:
   - **Apex Trust Bank (`/target/banking`)** — SQLi, auth/OTP recovery flaws, session fixation, IDOR, negative transfer/race condition, CSRF, clickjacking, host-header injection.
   - **PulseCircle (`/target/social`)** — Stored/Reflected XSS in origin-isolated `/sandbox/social` iframes, DOM XSS, CSRF, DM IDOR, avatar upload flaws, open redirect.
   - **Northstar Supply (`/target/ecommerce`)** — SQLi, NoSQL operator injection, XPath injection, order IDOR, price/coupon manipulation, gift-card race condition, Base64 deserialization gadget.
   - **CloudVault Media (`/target/media`)** — File upload MIME/extension/SVG XSS, predictable share tokens, path traversal/LFI & XXE inside Synthetic VFS, synthetic command-injection concepts.
   - **Meridian People (`/target/hr`)** — LDAP injection, payroll IDOR, mass assignment, broken access control, sandboxed SSTI, debug info disclosure.
   - **StrataDev Cloud (`/target/api`)** — OWASP API1 BOLA, API2 JWT (`alg=none` & weak secret), API3 BOPLA, API4 rate-limit/resource consumption, API5 BFLA, API7 SSRF (Synthetic Network), API8 CORS reflection & CL.TE smuggling concepts.

## Quick Start (Docker Compose)

```bash
docker compose up --build
```

Open `http://127.0.0.1:3000` in your browser or route traffic through Burp Suite (`127.0.0.1:8080`).

## Local Development & Commands

```bash
npm install
HOST=127.0.0.1 npm run dev
npm run reset-db
npm test
```
