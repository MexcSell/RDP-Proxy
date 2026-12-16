# December 16 implementation scope

The working copy is `E:\RDP-Proxy-Update`. The original program and its running session have separate files. Both desktop versions use the same single-instance lock, settings and ports. Starting a new copy while the old one is active can reopen the old panel.

## Adapter and process routing

Windows listed the original PairedAppProxy interface but no Astrill VPN interface. The signed Astrill Edition of tapctl created a Wintun device named Astrill VPN using the previously installed driver. Windows assigned GUID {4BDB97BE-6ACA-4064-BB99-7BBF8587B3AF}. The original interface remained up under {0B3E7C34-E4E2-FF90-1DEF-2CB94847977F}. Astrill VPN was disconnected. The client has not confirmed it will use the new device. No existing device was renamed, disabled or removed.

The standalone Ensure-AstrillAdapter.ps1 script checks for an existing interface, verifies the vendor signature and refuses ambiguous device inventories. It is never launched by the proxy. The application never opens a Wintun session or requests a route change. The original, separately running program still uses its own legacy binary and remains outside this build's control.

Automatic mode follows Windows routes. Require Astrill checks the selected interface for each upstream socket, pins that socket to the matching interface and rechecks active connections once per second. Loss of the required route aborts those upstream sockets. This does not cover local DNS, explicit Direct routes, applications outside the proxy or machine-wide traffic.

The Go worker uses the [modified upstream Windows searcher and path matcher](runtime/native/README.md). Python handles the existing paired protocol, HTTP, SOCKS5 and Windows control panel. The release package leaves out the stock executable. It includes the modified source and license. This build does not include a complete modified VPN daemon or proprietary Astrill protocols, infrastructure or service features.

[Astrill’s public filtering model](https://www.astrill.com/features/website-and-app-filter) informed the inclusion and exclusion controls. Only apps sending traffic to this proxy are covered. TCP and UDP have independent settings. The Windows executable owning the HTTP or SOCKS5 control connection determines program selection. UDP follows that association. IP filters use literal IPv4 addresses and networks. Unknown ownership fails closed when a program filter applies.

## Forwarding and download design

HTTP and HTTPS CONNECT enter the tunnel directly after same-user and policy checks. An HTTP stream adapter preserves the paired frame format and traffic counters. Simultaneous Windows clients share a fresh TCP table lookup only if they were waiting before the read began. The peer addresses, ports and owner are checked independently. The Host can stagger two approved IPv4 connection attempts by 250 ms. Only the successful socket receives application data. The panel warns about an upstream already routed through PairedAppProxy.

[IDM describes dynamic segmentation and connection reuse](https://internetdownloadmanager.com/support/segmentation.html). A free connection can handle more work while a slower one is still transferring. Here an explicit HTTPS job probes capabilities, then uses a bounded shared queue of preplanned ranges. This keeps restart boundaries stable. There is no mid-request splitting or TLS interception. Ordinary CONNECT traffic stays opaque. The implementation cannot accelerate every site, interactive stream or application.

The first 2 MiB request doubles as a range check on new jobs. Smaller files can finish in one response. An origin that ignores Range can supply its whole response on that same request. A lost connection during a segment can resume at the measured partial length within a running job. Committed segments survive a restart and are verified again before reuse. Old versions with different segment boundaries need a fresh transfer. Sequential downloads can retry transient connection loss from the beginning. Ordinary proxied requests are never retried by this engine.

The default keeps one connection up to 2 MiB. For eligible files above 2 MiB and below 10 MB, it starts with two. The PDF suggests one below 10 MB. The fixed-worker benchmark overrides this policy with a 512 KiB prefix so multiple connections can be tested on the same small file. Concurrency decreases on temporary origin errors or when one stream fills the bandwidth budget. Healthy completions allow a gradual increase up to the original size limit. Workers share a cooldown. Live CPU and disk load do not currently control the worker count. The desktop and optional service occasionally sample an alternative healthy upstream on a new connection, within the existing approved choices.

## Coverage of the update documents

The two PDF files in `E:\update` had identical hashes. The desktop program retains a local queue. The optional [service deployment](services/README.md) adds a separate multi-user queue.

| PDF phase | Implemented in this build | Limits |
|---|---|---|
| Gateway | Existing paired Host, HTTP and CONNECT, SOCKS5, authentication, quotas on connections | Machine-wide interception stays disabled |
| Download engine | Explicit HTTPS jobs, strong validators, range checks, two to eight workers, TLS pooling, sequential fallback | Public IPv4 on port 443, 5 GiB maximum, no redirects or signed-in sessions |
| Recovery | SQLite state, verified chunks, retries, pause and resume, optional expected SHA-256, no-overwrite publication | Restart after interrupted work requires Resume. Incomplete chunks restart |
| Routing | Startup probe, latency, bandwidth, failure cooldown and bounded failover. The service supports administrator-approved loopback gateways with a health score | The desktop upstream uses the configured server’s addresses. An access refusal is terminal |
| Optimization | Bounded in-memory GET and HEAD cache with public freshness, Vary separation, ETag checks, unsafe-method invalidation, range download queue, priorities and bandwidth caps | Only explicit public responses qualify. The desktop queue has one active job. The service allows one per origin and owner |
| Operations | PostgreSQL migration, Redis/BullMQ worker code, account policies, encrypted URLs, event history, authenticated REST and WebSocket dashboard, Compose configuration, Prometheus and Grafana provisioning | Docker and Redis unavailable on this PC. The API passed 100 simultaneous account reads on embedded PostgreSQL. Live Redis scheduling, Grafana, multi-host operation, disaster recovery and concurrent production downloads across 100 accounts remain unverified |

## Verification status

The Windows suite passed 75 tests with one Linux-only skip. The desktop Node suite covers gateway refusal, 503 failover, interrupted downloads and worker limits. The service tests include 100 authenticated reads using embedded PostgreSQL. Real Internet tests showed substantial variation. The current Windows route already uses the original proxy. A guaranteed speed increase and full feature parity remain unproven.

See [verification results](BENCHMARK.md) and [usage instructions](README.txt).
