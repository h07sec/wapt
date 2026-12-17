# VulnLab — Multi-Target WAPT Training Environment

VulnLab is an isolated, local-first Web Application Penetration Testing (WAPT) platform. It includes a DVWA-inspired learning/control panel with six fictional in-app practice scenarios, plus a **Targets** launcher for five separate upstream training environments: DVWA, OWASP Juice Shop, OWASP WebGoat, OWASP Mutillidae II, and Metasploitable 2.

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


## Independent Target Range

The **Targets** page launches the original upstream applications as separate environments:

- **DVWA** — PHP web vulnerability training.
- **OWASP Juice Shop** — modern web application security challenges.
- **OWASP WebGoat** — guided security lessons.
- **OWASP Mutillidae II** — broad web security practice application.
- **Metasploitable 2** — separate vulnerable Linux VM; run it on the ThinkPad using a host-only network, not as a Pi container.

The target services are defined separately in `docker-compose.targets.yml`. Follow [the target deployment guide](docs/targets-deployment.md) for startup, SSH tunnelling, VM networking, architecture notes, and reset instructions. All target ports bind to host loopback only.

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
