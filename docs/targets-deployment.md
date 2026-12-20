# VulnLab independent target range

VulnLab now has a **Targets** page that launches five separately managed training environments. The launcher is a directory and learning entry point; it does not copy or simulate these upstream applications.

## Included targets

| Target | Runtime | Local URL / connection |
|---|---|---|
| DVWA | PHP + MariaDB containers | http://127.0.0.1:4280 |
| OWASP Juice Shop | Node.js container | http://127.0.0.1:3001 |
| OWASP WebGoat | Java container | http://127.0.0.1:8084/WebGoat |
| OWASP Mutillidae II | Apache/PHP + database + LDAP containers on ThinkPad | http://mutillidae.localhost:8083 |
| Metasploitable 2 | Separate VM on the ThinkPad | VM's isolated host-only IP |

DVWA, Juice Shop and WebGoat are defined in `docker-compose.targets.yml` for the ARM64 Raspberry Pi. Mutillidae II is AMD64-only and has its own `docker-compose.mutillidae.yml` stack for the x86_64 ThinkPad. Metasploitable 2 is deliberately not a Docker service.

## Start the VulnLab app and web targets

From the repository root on the Raspberry Pi:

```bash
docker compose -f docker-compose.yml -f docker-compose.targets.yml config
docker compose -f docker-compose.yml -f docker-compose.targets.yml pull
docker compose -f docker-compose.yml -f docker-compose.targets.yml up -d
```

The first command validates the merged Compose configuration. This Pi stack contains only the three targets whose manifests you verified include ARM64: DVWA, Juice Shop and WebGoat. Mutillidae is intentionally excluded from this file. Do not force `linux/amd64` emulation on the Pi.

To see service state:

```bash
docker compose -f docker-compose.yml -f docker-compose.targets.yml ps
```

To stop the full stack:

```bash
docker compose -f docker-compose.yml -f docker-compose.targets.yml down
```

To remove target data as well (this deletes target databases and LDAP state):

```bash
docker compose -f docker-compose.yml -f docker-compose.targets.yml down -v
```

## Access from the ThinkPad through SSH

The VulnLab app and the three Pi target ports are published only on the Pi's loopback interface. From Windows PowerShell, open an SSH tunnel (replace the host with the Pi's current LAN IP):

```powershell
ssh -L 3000:127.0.0.1:3000 -L 4280:127.0.0.1:4280 -L 3001:127.0.0.1:3001 -L 8084:127.0.0.1:8084 -L 9091:127.0.0.1:9091 root@192.168.1.13
```

Keep that SSH window open. Browse to `http://localhost:3000` and choose **Targets**. The launcher uses the browser's current hostname for the Pi-hosted target links. Mutillidae is different: run its stack directly on the ThinkPad as described below; its `mutillidae.localhost` link resolves to the ThinkPad itself.

If you access the services without the SSH tunnel, do not change the Compose port bindings to `0.0.0.0`. Keep the targets private and use a deliberate, trusted access method.

## Target-specific notes

### DVWA
- The container uses the upstream DVWA image and a dedicated MariaDB service.
- Open `http://localhost:4280`.
- The standard initial login for DVWA is commonly `admin` / `password`; change/reset it only within this disposable lab.

### OWASP Juice Shop
- Open `http://localhost:3001`.
- Juice Shop stores its own challenge state inside the container. Recreating the container resets its ephemeral state.

### OWASP WebGoat
- Open `http://localhost:8084/WebGoat` (or the root landing page if provided by the image).
- Port 9091 on the host maps to the companion WebWolf service port 9090.

### OWASP Mutillidae II (ThinkPad)
- On the x86_64 ThinkPad, clone/pull the same repository branch and run: `docker compose -f docker-compose.mutillidae.yml pull` followed by `docker compose -f docker-compose.mutillidae.yml up -d`.
- Open `http://mutillidae.localhost:8083` in a browser on the ThinkPad.
- The web, database and LDAP images were each checked and publish AMD64 manifests but no ARM64 manifest. Keep all three services on the ThinkPad; do not start this stack on the Pi.
- The upstream project may show a first-run database warning. Follow its database setup/rebuild link once.

### Metasploitable 2
- Import the Metasploitable 2 virtual appliance into VMware or VirtualBox on the ThinkPad.
- Use a **Host-only** network adapter. Do not use Bridged mode and do not attach it to an internet-facing network.
- Start the VM, find its host-only IP from its local console, and enter that IPv4 address into the Metasploitable card on the VulnLab Targets page.
- The launcher opens its HTTP page; other service testing should be done only from your own lab workstation on that isolated host-only network.
- The VM is separate from the Pi's Docker networks. The browser/workstation must have a route to the host-only VM network for the link to work.

## Isolation boundaries

- Each web target has its own Docker network; those networks are marked internal.
- Database and LDAP services are not published to the host.
- Published web ports bind to `127.0.0.1` only.
- Container resource limits are set to reduce the chance that a lab consumes all Pi resources.
- The vulnerable target containers are not given the Docker socket or host filesystem mounts.
- Do not expose these intentionally vulnerable applications to the public internet.

## Architecture compatibility

- Juice Shop's upstream project documents linux/arm64 Docker images.
- WebGoat's project added an ARM64 Docker image; the actual tag pulled should still be checked.
- DVWA's official image is used, but this Compose file does not force an architecture. Confirm the published manifest on the Pi before relying on it.
- Mutillidae's web, database and LDAP images were checked and are AMD64-only; use the ThinkPad Compose file.
- Metasploitable 2 is an old x86 virtual appliance and should run on the ThinkPad, not as a Pi container.

## Useful references

- DVWA: https://github.com/digininja/DVWA
- Juice Shop: https://github.com/juice-shop/juice-shop
- WebGoat: https://github.com/WebGoat/WebGoat
- Mutillidae Docker setup: https://github.com/webpwnized/mutillidae-docker
- Metasploitable 2: https://sourceforge.net/projects/metasploitable/
