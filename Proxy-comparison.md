# HTTP CONNECT and SOCKS5 TCP • 16 December 2026

Four paired rounds per site, with Astrill disconnected. Each pair used the same upstream IP, port, destination IPv4 address and TLS hostname. Both started together. Each request used a fresh connection and verified TLS certificates. The deadline was 23 seconds. Times are in seconds.

| Protocol | Round | Host | Tunnel setup | Response headers | Total | Bytes | Result |
|---|---:|---|---:|---:|---:|---:|---|
| http | 1 | api.ipify.org | 0.492 | 3.996 | 3.998 | 15 | OK |
| socks5 | 1 | api.ipify.org | 1.688 | 5.124 | 5.126 | 15 | OK |
| http | 1 | example.com | 0.514 | 1.053 | 1.053 | 577 | OK |
| socks5 | 1 | example.com | 3.359 | 5.215 | 5.215 | 577 | OK |
| http | 1 | speed.cloudflare.com | 0.49 | 2.663 | 5.129 | 262144 | OK |
| socks5 | 1 | speed.cloudflare.com | 1.685 | 3.23 | 5.743 | 262144 | OK |
| http | 2 | api.ipify.org | 0.516 | 2.318 | 2.318 | 15 | OK |
| socks5 | 2 | api.ipify.org | 1.002 | 3.777 | 3.778 | 15 | OK |
| http | 2 | example.com | 0.493 | 1.001 | 1.001 | 577 | OK |
| socks5 | 2 | example.com | 0.991 | 2.404 | 2.404 | 577 | OK |
| http | 2 | speed.cloudflare.com | 1.598 | 2.692 | 5.413 | 262144 | OK |
| socks5 | 2 | speed.cloudflare.com | 2.465 | 4.668 | 8.953 | 262144 | OK |
| http | 3 | api.ipify.org | 0.532 | 1.398 | 1.398 | 15 | OK |
| socks5 | 3 | api.ipify.org | 1.029 | 1.574 | 1.575 | 15 | OK |
| http | 3 | example.com | 0.518 | 2.328 | 2.328 | 577 | OK |
| socks5 | 3 | example.com | 1.748 | 9.207 | 9.207 | 577 | OK |
| http | 3 | speed.cloudflare.com | 0.522 | 1.083 | 3.418 | 262144 | OK |
| socks5 | 3 | speed.cloudflare.com | 1.762 | 4.747 | 10.496 | 262144 | OK |
| http | 4 | api.ipify.org | 1.529 | 16.384 | 16.384 | 15 | OK |
| socks5 | 4 | api.ipify.org | 1.692 | 8.189 | 8.189 | 15 | OK |
| http | 4 | example.com | 0.505 | 1.038 | 1.038 | 577 | OK |
| socks5 | 4 | example.com | 0.992 | 7.918 | 7.918 | 577 | OK |
| http | 4 | speed.cloudflare.com | 2.281 | 4.865 | 23.002 | — | TimeoutError |
| socks5 | 4 | speed.cloudflare.com | 4.046 | 6.512 | 18.235 | 262144 | OK |

HTTP completed 11/12, median successful time 2.328 s. SOCKS5 completed 12/12, median 6.831 s. The HTTP failure occurred during a 256 KiB transfer after receiving a 200 response. Setup fallback cannot resume a partial transfer.

## Installed HTTP-first router

Seconds to complete an HTTPS exit check. Every successful check matched the configured IP. MuMu timing includes Android DNS resolution and ADB overhead.

| Application | Run 1 | Run 2 |
|---|---:|---:|
| Windows curl | 2.99 | 2.59 |
| Windows PowerShell | 3.32 | 3.81 |
| Windows Python | 3.37 | 1.09 |
| Windows Node.js | 5.52 | 2.21 |
| MuMuPlayer Android 15 | 3.41 | 3.36 |

MuMu also returned the proxy IP over plain HTTP. HTTPS to example.com in MuMu returned 200 in 3.53 s and 12.87 s. The second, powered-off instance was not tested.
