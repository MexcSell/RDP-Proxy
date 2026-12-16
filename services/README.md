# Optional multi-user download service

This service uses the desktop proxy's loopback CONNECT port and the same range engine. It has its own job queue and storage. The desktop panel and CLI continue to work without Docker. The optional service is intended for a trusted Windows host with separate authenticated accounts. It does not expose a public proxy.

## Startup

Use a Windows account with Node.js 24, npm and Docker Compose with Linux containers. Keep the existing VPN configuration. No command in this service manages a VPN device. Docker itself can create virtual networks, so review its network configuration before enabling it on a VPN host.

Start the updated Local or Proxy server in Per-app mode. Check that node.exe and the selected destination use a proxy route. In PowerShell from the extracted folder, run

```powershell
./services/Start-Services.ps1 -Workers 2
```

The supervisor generates random credentials in the current Windows user's local application data folder. It starts PostgreSQL, Redis, Prometheus, Pushgateway and Grafana using Compose. It runs schema migrations, then starts the API and two native worker processes. The workers are native so that 127.0.0.1 reaches the same user's Windows proxy. A terminated worker restarts on the next supervisor check. Ctrl+C stops the supervised Windows processes. Compose services retain their data.

In a second PowerShell window, create a limited account with an exact destination allowlist. Replace the example host with the actual public origin. Keep the displayed account token private. It is shown once and only a digest is stored in PostgreSQL.

```powershell
./services/Account.ps1 -Action add -Name local -Domains "example.org,downloads.example.org" -Rate 10485760
```

Open [Download Intelligence](http://127.0.0.1:18771) and enter the account token. The dashboard uses authenticated REST and WebSocket connections on loopback. It shows queue status, segment metadata, active throughput, verified reuse, retries, gateway health and the user's event history. File saving uses a browser file picker. Disconnect to clear the token from the page. Use add-admin to allow access to aggregate metrics, rotate to replace a token, disable to prevent new sessions, or limit with -Rate to change the bytes-per-second ceiling for subsequent transfers.

[Grafana](http://127.0.0.1:13000) uses the admin login and the generated GRAFANA_PASSWORD in the private settings file. Metrics contain aggregate counters and no account tokens or download addresses. The API pushes metrics to loopback port 19091 every 15 seconds. The scraper stays inside the Compose network.

## Operations and restrictions

- PostgreSQL holds account policies, encrypted URLs, status, checksums, segment records and an event history. Preserve the data key with a separately protected backup. Losing it makes old URLs unreadable.
- Redis and BullMQ coordinate work using IDs and job generations. PostgreSQL rejects duplicate claims. Workers reconcile stale running jobs after two minutes. Preparation for publishing a file records its digest before the final link, so a worker can recover a verified publication after a crash.
- One active job per account and origin bounds total upstream bandwidth per account and concurrent origin connections. Each process accepts two jobs. Priority selection rotates high, normal and low at 4:2:1. The user must be authorized for the exact origin. Authenticated origin sessions, redirections and cross-account sharing are disabled.
- The queue reserves 5 GiB per unfinished job against the account's default 20 GiB quota. Files are limited to 5 GiB. Storage must support hard links and SQLite locking. Keep at least 256 MiB free in addition to staging space. Operators are responsible for backups, historical data retention and disk monitoring.
- The default authorized route is 127.0.0.1 port 18768. PAIRED_GATEWAYS may contain up to eight comma-separated loopback ports for equivalent, authorized proxy instances. Set it before starting the supervisor. Use identical access policies across gateways. Failover is restricted to connection failure or 502/503/504 before the TLS tunnel begins. An access denial stops the request. The database may show an idle gateway without measurements until it receives traffic.
- This deployment runs multiple workers on one host. Separate hosts need the same protected database, Redis, encryption key, an authorized local proxy per host and consistent shared storage with reliable SQLite locks. Cross-host deployment and automatic disaster recovery have not been verified.
- The standalone desktop queue remains single-user and stores its URLs locally in SQLite. The multi-user database and dashboard do not import or administer that queue.

To stop the infrastructure without discarding volumes, use

```powershell
docker.exe compose --env-file "$env:LOCALAPPDATA\PairedAppProxy\services\deployment.env" -f services/compose.yaml stop
```

## API

Send an Authorization header with Bearer and the account token. GET and POST /api/v1/downloads list and create jobs. Use a JSON body containing url, optional priority, bytesPerSecond and sha256. GET /api/v1/downloads/{id} returns status. Append /file or /segments for results. POST /pause, /resume or /retry under that job to control it. DELETE on the job cancels it. GET /api/v1/health and /api/v1/events show gateway measurements and the account's audit events. GET /api/v1/metrics requires an administrator. WebSocket /events accepts the token as its first message and closes unauthenticated clients after four seconds.

## Tests

Run npm ci --ignore-scripts and npm test inside services. The tests use embedded PostgreSQL, real HTTP and WebSocket connections and an injected transfer fixture. They do not start Docker, Redis or Grafana. The desktop integration test separately verifies real local TLS and tunnel failover.
