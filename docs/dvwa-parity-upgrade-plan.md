# VulnLab DVWA-Parity Upgrade Plan

## Product goal

Keep the existing VulnLab control-panel and target-app UI, but progressively replace demonstrations that only imitate server behaviour with real, reproducible backend exercises. The goal is a DVWA-like practical learning experience with a distinct interface.

This is an incremental upgrade. Do not discard the current React, Express, SQLite, target-app, challenge, hint, or reset systems.

## Current baseline (repository audit, 2026-12-16)

- React + Vite UI and Express API are already present.
- Six themed target applications and a central control panel are present.
- SQL injection exercises use actual SQLite queries, including intentionally unsafe query paths.
- Authentication, access-control, CSRF, JWT and business-logic exercises have server-side routes, but each needs module-by-module verification.
- Media uploads currently use Multer memory storage and an in-process Map. Uploaded bytes are lost when the Node process restarts.
- The media file route returns uploaded bytes, but it is not a durable, conventional upload directory.
- LFI/path traversal and XXE use a synthetic virtual filesystem.
- SSRF uses a synthetic network model.
- LDAP and SSTI use constrained synthetic evaluators.
- Command-injection exercises use a synthetic dispatcher and must not execute arbitrary host commands.
- The existing Docker Compose service binds the control panel to host loopback and uses a persistent volume for the SQLite database.

## Architecture direction

1. **Control plane:** retain the current React/Vite + Express control panel, progress, challenge metadata, security-level selector and reset workflow.
2. **Target plane:** keep each fictional target as a separate application boundary. Add dedicated runtime containers only where the learning objective genuinely requires a different runtime (for example, PHP/Apache).
3. **Isolation:** vulnerable runtimes must not share the Pi host filesystem, Docker socket, host network, or unrestricted outbound network. Publish only loopback ports for access through an SSH tunnel. Do not expose vulnerable targets to the public internet.
4. **Persistence:** uploads and target data must survive process/container restarts when the lab is not reset. Reset must remove only the selected lab's training data.
5. **Parity:** reproduce observable HTTP behaviour—URLs, methods, status codes, headers, cookies, redirects, content types and response bodies—not merely a frontend success message.
6. **Security levels:** each module must document what changes at Low, Medium, High and Impossible, and have automated tests for both vulnerable and secure behaviour.

## Upgrade sequence

### Phase 1 — Runtime and storage foundation
- Fix and test ARM64-compatible Docker builds.
- Add durable upload storage with safe path handling, metadata, size limits and reset support.
- Add an isolated PHP runtime target for PHP-specific training exercises. Keep it separate from the Node control plane.
- Add health checks and documented local-only access.

### Phase 2 — File upload parity
- Implement multipart upload and stable file URLs.
- Reproduce filename, extension, MIME, magic-byte, storage-location and content-disposition behaviours per security level.
- Provide safe PHP execution demonstrations in the isolated runtime; do not expose host files, Docker control, or unrestricted host/network access.
- Add tests for upload, retrieval, restart persistence, reset and secure-mode rejection.

### Phase 3 — Module-by-module parity audit
For every module, record:
- Is the vulnerable behaviour implemented by a real parser/runtime/database/protocol, or simulated?
- Exact request and response behaviour.
- Low/Medium/High/Impossible differences.
- A reproducible beginner challenge and secure counterpart.
- Automated regression tests.

Prioritize SQLi, XSS, authentication/session, IDOR/BAC, CSRF, file upload, path handling, SSRF, XXE and API security.

### Phase 4 — Additional runtimes and protocol realism
Add isolated runtime services only where required. Do not implement arbitrary command execution on the Raspberry Pi host. Any command-execution learning target must be container-confined and resource-limited.

### Phase 5 — Acceptance
- Test on Raspberry Pi 5 ARM64.
- Verify every target is reachable only through intended local routes.
- Verify data persistence and reset.
- Run build, type-check and full automated tests.
- Update setup and troubleshooting documentation.

## Non-goals

- Rewriting the application from scratch.
- Replacing the current UI or removing existing modules.
- Running deliberately vulnerable targets on an internet-facing interface.
- Giving vulnerable containers access to the Pi host filesystem, Docker socket, or unrestricted network.
- Claiming DVWA parity for any module until its behaviour is implemented and covered by tests.
