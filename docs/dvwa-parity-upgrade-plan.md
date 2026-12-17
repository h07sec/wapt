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
- **Control plane:** the VulnLab Targets page lists all five targets, explains their learning focus, and provides launch links. Current cards are launch directories, not live health checks or container start/stop controls.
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

## Implementation phases and status

### Phase 1 — Stabilize the existing control panel
- [x] Add durable upload storage and persistence test coverage.
- [x] Keep the existing UI and challenge functionality intact.
- [ ] Complete CI tests, production build, and ARM64 container validation.

### Phase 2 — Add the target catalog and launcher
- [x] Add exactly the five agreed targets to the VulnLab Targets page.
- [x] Show each target's purpose, runtime category, and local launch URL or VM connection field.
- [ ] Add live health checks; current cards do not claim a service is healthy.
- [ ] Add start/stop/reset controls only through a separately secured control-plane mechanism.

### Phase 3 — Add isolated web-target deployment definitions
- [x] Add a separate Compose overlay for DVWA, Juice Shop, WebGoat, and Mutillidae II.
- [x] Bind published ports to host loopback, use separate internal networks, and set resource limits.
- [x] Document target ports, SSH tunnelling, and architecture caveats.
- [ ] Validate the merged Compose file and pull/run all four services on the actual Raspberry Pi.
- [ ] Verify target-specific reset behaviour and image architecture. Mutillidae ARM64 support is not assumed.

### Phase 4 — Integrate Metasploitable 2
- [x] Add a launcher field for the VM's host-only IPv4 address.
- [x] Document separate ThinkPad VM deployment and host-only networking.
- [ ] Import/start the VM and verify connectivity from the user's workstation.

### Phase 5 — Acceptance
- [ ] Test each target from the ThinkPad browser or lab tools through the intended private connection.
- [ ] Verify service isolation, persistence, and reset behaviour.
- [ ] Verify all published ports are private and no vulnerable target is internet-facing.
- [ ] Run lint, tests, build, Compose validation, and Raspberry Pi 5 ARM64 deployment checks.
- [ ] Document final installation, startup, shutdown, reset, troubleshooting, and target-specific licensing/attribution.

## Non-goals

- Rewriting VulnLab from scratch.
- Adding targets beyond the five explicitly selected.
- Replacing upstream target applications with superficial simulations.
- Running deliberately vulnerable targets on an internet-facing interface.
- Giving vulnerable containers access to the Pi host filesystem, Docker socket, or unrestricted network.
- Claiming a target is integrated until it has been deployed and health-checked.
