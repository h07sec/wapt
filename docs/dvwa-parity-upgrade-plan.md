# VulnLab multi-target upgrade plan

## Product goal

Evolve VulnLab into a Pentest-Ground-style local training platform with one central VulnLab launcher and exactly five independently running targets:

1. **DVWA** — classic PHP web application vulnerabilities.
2. **OWASP Juice Shop** — modern web application security and OWASP Top 10 practice.
3. **Metasploitable 2** — a deliberately vulnerable Linux virtual machine for network and service security practice.
4. **OWASP WebGoat** — guided, lesson-based web security exercises.
5. **OWASP Mutillidae II** — a broad collection of web application security exercises.

Do not add crAPI, NodeGoat, VAmPI, Security Shepherd, or other targets unless the user explicitly changes this scope.

Keep the existing VulnLab React/Express control panel, progress, challenges, hints, and reset experience. The five targets are separate environments, not simulated pages inside the control panel.

## Deployment model

- **Raspberry Pi 5 / DietPi:** host VulnLab and the container-based web targets where their images support ARM64.
- **ThinkPad VM:** run Metasploitable 2 as a separate virtual machine. It is an old x86 virtual appliance and should not be assumed to run natively or efficiently as a Pi container.
- **Control plane:** central VulnLab homepage lists all five targets, describes their learning focus, and provides launch links and availability status.
- **Target plane:** each target runs its own upstream application/runtime and its own data/reset boundary. Do not recreate their vulnerabilities in VulnLab's Node process.
- **Access:** home-LAN only. Bind published target ports to loopback or a trusted private interface and access remotely through SSH tunnelling. Do not expose vulnerable targets to the public internet.

## Isolation requirements

- No vulnerable target receives the Docker socket.
- No target receives broad host filesystem mounts or host networking.
- Apply container CPU, memory and process limits where supported.
- Use dedicated persistent volumes only where the target needs persistence; provide a clear reset/recreate path.
- Restrict outbound network access by default. Only allow the connectivity needed for installation, updates, and explicitly intended lab interactions.
- Keep Metasploitable 2 on a host-only or isolated lab network. Do not bridge it directly to the public internet or an untrusted LAN.
- Make clear in the UI which targets are intentionally vulnerable and should only be used inside the user's lab.

## Current VulnLab baseline (repository audit, 2026-12-16)

- React + Vite UI and Express API are present.
- Six themed target applications and a central control panel are present.
- SQL injection exercises use actual SQLite queries, including intentionally unsafe query paths.
- Authentication, access-control, CSRF, JWT and business-logic exercises have server-side routes, but each needs module-by-module verification.
- Uploads previously used Multer memory storage and an in-process Map; the current upgrade branch adds durable upload storage.
- LFI/path traversal and XXE use a synthetic virtual filesystem.
- SSRF uses a synthetic network model.
- LDAP and SSTI use constrained synthetic evaluators.
- Command-injection exercises use a synthetic dispatcher and must not execute arbitrary host commands.
- Existing Docker Compose binds the control panel to host loopback and uses a persistent volume for the SQLite database.

## Implementation phases

### Phase 1 — Stabilize the existing control panel
- Validate the current storage and upload-persistence changes.
- Run lint, tests, production build, and an ARM64 container build.
- Keep the existing UI and challenge functionality intact.

### Phase 2 — Add the target catalog and launcher
- Add exactly the five targets listed above to the VulnLab homepage.
- Show a short description, runtime type, access URL, and health/availability state.
- Do not display a target as ready until its service is actually healthy.
- Provide start/stop/reset guidance without exposing Docker control to target containers.

### Phase 3 — Deploy container-based web targets
- Add isolated services for DVWA, Juice Shop, WebGoat, and Mutillidae II using maintained upstream images or documented upstream deployment methods.
- Verify image architecture compatibility before enabling each service on Raspberry Pi 5.
- Assign non-conflicting local-only ports and document them.
- Keep each target's data and reset operation independent.

### Phase 4 — Integrate Metasploitable 2
- Treat Metasploitable 2 as a separate VM, not a Dockerized web app.
- Provide a connection/status card in VulnLab with the VM's lab-only address/port details supplied by the user.
- Use an isolated host-only network between the ThinkPad VM and the authorized lab clients.
- Do not assume the VM is running on the Pi.

### Phase 5 — Acceptance
- Test each target from the ThinkPad browser or lab tools through the intended private connection.
- Verify service isolation, health status, persistence and reset behaviour.
- Verify all published ports are private and no vulnerable target is internet-facing.
- Run lint, tests, build and Raspberry Pi 5 ARM64 deployment checks.
- Document installation, startup, shutdown, reset, troubleshooting and target-specific licensing/attribution.

## Non-goals

- Rewriting VulnLab from scratch.
- Adding targets beyond the five explicitly selected.
- Replacing upstream target applications with superficial simulations.
- Running deliberately vulnerable targets on an internet-facing interface.
- Giving vulnerable containers access to the Pi host filesystem, Docker socket, or unrestricted network.
- Claiming a target is integrated until it has been deployed and health-checked.
