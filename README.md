# Quarkus Portless Extension

A Quarkus extension that replicates the behavior of [portless.sh](https://portless.sh/). When added to a Quarkus application, it automatically exposes the application and its Dev Services (databases, Keycloak, caches, ...) under human-friendly local domains — `https://quarkus.localhost/` instead of `http://localhost:8080/`, `postgres.localhost` instead of `localhost:54321`.

Portless runs in **dev mode** (`quarkus:dev`) and **test mode** (`@QuarkusTest`) — the launch modes where Dev Services exist. Nothing — not the proxy, not BouncyCastle, not the hosts/trust tooling — is ever included in a production application: the runtime artifact is empty and the whole feature lives in the deployment module behind a launch-mode build-step condition. Three safeguards keep test runs predictable:

- **CI environments** (detected via `CI`, `GITHUB_ACTIONS`, `GITLAB_CI`, `JENKINS_URL`, and similar variables) disable Portless automatically, so builds never hang on an elevation prompt — set `quarkus.portless.enabled=true` explicitly to force it on anyway.
- **Continuous testing** (tests running inside dev mode) skips Portless for the test application; the dev mode proxy already owns the ports.
- In test mode the proxy routes to `quarkus.http.test-port` (8081 by default), so the same `https://quarkus.localhost/` URL works while tests run. In the common case the hosts file and CA are already set up from dev runs, so test startup performs no system changes at all.

---

## Why Quarkus Portless?

During local development, Quarkus boots Dev Services (via Testcontainers) on random, ephemeral ports. That forces developers to dig through console logs to find connection ports and reconfigure their database tools after every restart.

With Quarkus Portless you get:

- **Friendly web URLs:** `https://quarkus.localhost/` instead of `http://localhost:8080/`.
- **Stable database addresses on native ports:** each TCP Dev Service gets a dedicated loopback IP and listens on its protocol's *default* port — so `psql -h postgres.localhost` or `mysql -h mysql.localhost` just work, with **no port flag at all**, no matter which random port the container got.
- **HTTPS by default:** a local, *name-constrained* certificate authority signs a wildcard certificate on the fly.
- **Zero configuration:** services are discovered from the authoritative Dev Services build items — not by guessing from config — so only services that actually started are mapped.

---

## How it works

### 1. Dev Services discovery

Discovery is two-phase. Legacy ("discovered") Dev Services publish their config through `DevServicesResultBuildItem` / `DevServicesLauncherConfigResultBuildItem` and are wired immediately at augmentation time. Modern ("owned"/Startable) Dev Services — including datasources since Quarkus 3.3x — only start when the application boots, so a short background poll of the cross-classloader `RunningDevServicesRegistry` picks them up a moment later and completes the wiring (TCP routes, certificate SANs via TLS hot-swap, hosts entries — written once, so there is a single elevation prompt covering all domains). Classified endpoints:

| Service | Domain | Address | Listens on |
|---|---|---|---|
| Quarkus app | `quarkus.localhost` | `127.0.0.1` | proxy ports 80/443 (Host header) |
| PostgreSQL | `postgres.localhost` | `127.0.0.2` | `5432` |
| SQL Server | `mssql.localhost` | `127.0.0.3` | `1433` |
| MySQL | `mysql.localhost` | `127.0.0.4` | `3306` |
| MariaDB | `mariadb.localhost` | `127.0.0.5` | `3306` |
| Oracle | `oracle.localhost` | `127.0.0.6` | `1521` |
| Redis | `redis.localhost` | `127.0.0.7` | `6379` |
| MongoDB | `mongodb.localhost` | `127.0.0.8` | `27017` |
| Kafka | `kafka.localhost` | `127.0.0.9` | `9092` |
| Elasticsearch | `elasticsearch.localhost` | `127.0.0.10` | `9200` |
| RabbitMQ | `rabbitmq.localhost` | `127.0.0.11` | `5672` |
| DB2 | `db2.localhost` | `127.0.0.12` | `50000` |
| Keycloak | `keycloak.localhost` | `127.0.0.1` | proxy ports 80/443 (Host header) |

Named datasources get their own domain: `quarkus.datasource."users".jdbc.url` → `users-postgres.localhost`. Unrecognized Dev Services exposing a loopback endpoint are mapped generically onto a dynamically allocated IP (`127.0.0.20+`) at the same port.

Because TCP services use their native default ports (all above 1024), no elevated privileges are needed for them — only the shared HTTP/HTTPS proxy ports 80/443 may require elevation, and they are configurable.

### 2. Reverse proxy

A Vert.x-based proxy (owned by the deployment classloader, so it survives live reloads — mappings are refreshed in place, the certificate is hot-swapped via `updateSSLOptions` when domains change):

- **HTTP/HTTPS (80/443):** routes by Host header, streams request/response bodies with backpressure, strips hop-by-hop headers, sets `X-Forwarded-Host`/`-Proto`/`-For`, and proxies WebSockets including handshake headers and subprotocols.
- **TCP:** raw bidirectional piping from `dedicated-ip:native-port` to the real container port. Note: TCP routes are plain byte pipes — there is no TLS termination on them; use the service's own protocol (e.g. plain `psql`).
- **Dev UI compatibility:** `Origin`/`Referer` are rewritten to the backend origin **only when they already point at a Portless-managed domain**. A foreign Origin (e.g. a malicious web page) is passed through untouched so the Quarkus Dev UI's CORS/CSRF protection keeps working.

### 3. Local CA & certificates

- A persistent root CA is created once under `~/.quarkus/portless/` using EC P-256 keys.
- The CA carries a **critical X.509 Name Constraints extension** limiting it to `.localhost` (plus your configured TLD and any custom route domains) and `127.0.0.0/8` — even if the CA key leaks, it cannot mint trusted certificates for real-world domains. If you later change the TLD, the CA is automatically regenerated to cover it and re-installed (stale "Portless Dev CA" entries are removed from the trust store first).
- Key files are restricted to the owning user (POSIX permissions / Windows ACL).
- The server certificate (SANs: `*.localhost`, your domains) is cached on disk and only regenerated when the domain set changes or expiry approaches.
- `ca.crt` is exported as PEM (required by Linux `update-ca-certificates`, accepted everywhere else).
- **Trust installation is automatic** (Windows: user-level `certutil` store, shows a consent dialog; macOS: login keychain; Linux: `pkexec` into the system anchors). This is safe to automate precisely because the CA is name-constrained — it cannot vouch for anything outside your dev TLD. Set `quarkus.portless.ca.auto-install=false` to handle trust yourself; Portless then prints the exact command. The trust marker records the CA fingerprint, so a regenerated CA is detected and re-installed.

### 4. Hosts file management

- Portless maintains a managed block in the hosts file containing **exactly the mappings of the current run** — stale entries from earlier runs (e.g. a previous TLD) are cleaned up automatically. Content outside the block is never touched.
- Direct writes are atomic (temp file + rename) and a backup is kept at `~/.quarkus/portless/hosts.bak`.
- When elevation is needed: Windows uses PowerShell `-EncodedCommand` (Base64, immune to quoting issues) behind a single UAC prompt; macOS uses `osascript ... with administrator privileges` and also creates the extra loopback aliases (`127.0.0.2`, ...) that macOS doesn't configure by default; Linux uses `pkexec`.
- When the block already matches, nothing is written — reloads and restarts are no-ops.
- Set `quarkus.portless.hosts.auto-update=false` to never touch the hosts file (instructions are printed instead).

---

## Configuration

All settings go in `application.properties`:

| Property | Type | Default | Description |
|---|---|---|---|
| `quarkus.portless.enabled` | `boolean` | `true` | Disable Portless entirely. |
| `quarkus.portless.http-port` | `int` | `80` | HTTP reverse proxy port. |
| `quarkus.portless.https-port` | `int` | `443` | HTTPS reverse proxy port. |
| `quarkus.portless.tld` | `String` | `localhost` | TLD for generated domains. |
| `quarkus.portless.hosts.auto-update` | `boolean` | `true` | Keep the hosts file up to date automatically; set to `false` to get printed instructions instead. |
| `quarkus.portless.ca.auto-install` | `boolean` | `true` | Install the root CA into the OS trust store automatically. |
| `quarkus.portless.state-dir` | `String` | `~/.quarkus/portless` | Where CA/certificates/markers are stored. |
| `quarkus.portless.routes.*` | `Map<String, String>` | — | Custom routes (see below). |

### Custom routes

```properties
# Rename the domain of a known service (bare names get the TLD appended)
quarkus.portless.routes.quarkus=my-app
quarkus.portless.routes.postgres=my-database

# Expose an extra local HTTP service through the host-header proxy
# -> http(s)://wiremock.localhost/ proxies to localhost:9000
quarkus.portless.routes.wiremock=9000

# Expose an extra local TCP service on a dedicated loopback IP (same port)
# -> smtp.localhost:1025 pipes to localhost:1025
quarkus.portless.routes.smtp=tcp:1025
```

---

## Trying it out

### 1. Build and install the extension

```bash
mvn clean install -DskipTests
```

### 2. Run the demo application

```bash
cd portless-demo-app
mvn quarkus:dev
```

Typical log output:

```text
[io.quarkiverse.portless] Discovered postgres on port 54321 -> my-custom-db.localhost:5432 (from quarkus.datasource.reactive.url)
[io.quarkiverse.portless] Configuring 2 domain(s) in the hosts file: [my-custom-app.localhost, my-custom-db.localhost]
[io.quarkiverse.portless] HTTP proxy listening on 127.0.0.1:80
[io.quarkiverse.portless] HTTPS proxy listening on 127.0.0.1:443
[io.quarkiverse.portless] TCP route 'my-custom-db.localhost' listening on 127.0.0.2:5432 -> 127.0.0.1:54321
[io.quarkiverse.portless] Portless is up: https://my-custom-app.localhost/ (proxy ports 80/443)
```

### 3. Use it

```bash
# The app, over HTTP and HTTPS
curl http://my-custom-app.localhost/hello
curl https://my-custom-app.localhost/hello        # after trusting the CA, or add -k

# The Dev UI works through the proxy too
open https://my-custom-app.localhost/q/dev-ui/

# PostgreSQL on its native port — no -p needed
psql -h my-custom-db.localhost -U quarkus quarkus
```

---

## Troubleshooting

**Port conflicts on 80/443** — another process (IIS, nginx, ...) owns the port, or your OS requires elevation for ports below 1024. Either free the port or move the proxy:

```properties
quarkus.portless.http-port=8081
quarkus.portless.https-port=8443
```

**Domains don't resolve** — check the managed block in your hosts file (`C:\Windows\System32\drivers\etc\hosts` or `/etc/hosts`); on Windows, make sure you accepted the UAC prompt. A backup of the pre-modification file is kept at `~/.quarkus/portless/hosts.bak`.

**Certificate warnings** — the root CA hasn't been trusted yet. The startup log prints the exact command for your OS, or set `quarkus.portless.ca.auto-install=true`. To force re-trust after regenerating the CA, delete `~/.quarkus/portless/trusted.marker` and restart.

**Changed `quarkus.portless.tld`** — the CA is name-constrained, so a TLD change triggers an automatic CA regeneration and re-installation on the next start; expect one new trust prompt. Note that browsers only treat `.localhost` as automatically loopback — for any other TLD the hosts entries are required.
