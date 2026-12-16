# Proxy verification

## December 16 · Updated forwarding and download tests

**Ordinary CONNECT traffic missed the 10% throughput target.** The revised build improved local forwarding throughput and recovered from a dropped transfer. Revalidated local copies reduced completion time when the public origin permitted reuse. The original app remained active throughout. Results below supersede historical measurements further down this file. [Trial records](runtime/benchmark-results.json) include failed attempts.

### Why the Windows baseline matters

Windows selected the existing PairedAppProxy interface for all six checked addresses. Its routes include 160.0.0.0/5 and 172.64.0.0/10. The default Ethernet route alone did not describe the actual path. The reference client followed Windows routing. The test proxy added an isolated Local and Host on this PC before using that same Windows route. Both paths used the same pinned origin IP within a run. These tests cannot isolate a bare ISP connection, measure a separate remote Host or prove the performance of a replacement for the running app.

No adapter, system route, Windows proxy setting or running session was switched for these tests. The Astrill VPN device remained disconnected with its original GUID. The running copy in E:\RDP-Proxy-main_w kept ports 1080 and 18768. The new code runs only in the updated copy. Its panel now warns about an already proxied upstream.

### Final small-file policy on 104.16.6.34

Fresh jobs now request the first 2 MiB and keep a complete shorter representation when the server returns it. This avoids opening a second TLS connection for this 1,009,319-byte file. The repeat of the npm default test used the same SHA-512, 120-second per-attempt limit and order as the earlier two-worker trial. Each completed transfer passed the integrity check.

| Path | Complete | Mbps or error in run order | Median completed Mbps |
|---|---|---|---|
| Updated proxy | 3/4 | 0.085, aborted, 0.512, 0.168 | 0.168 |
| Windows route | 2/4 | aborted, aborted, 0.499, 0.092 | 0.295 |

Among completed attempts, the proxy median was 43.1% below the Windows median. This short trial on the existing route cannot establish a sustained gain. Earlier results below describe the previous 512 KiB prefix and two-worker policy. DNS selected a different CDN address for each run. Comparisons between runs include route and timing variation.

### Ordinary HTTPS forwarding

Cloudflare transfers alternated route order and required HTTP 200 with exactly the specified byte count within 90 seconds. TLS verification was enabled. The previous package used 172.66.0.218. The updated CONNECT path used 162.159.140.220. The first package timed out on one of four transfers, after 904,878 bytes. The second completed four of four. Between runs the IP and network conditions changed.

| Updated CONNECT test | Proxy Mbps | Windows Mbps |
|---|---|---|
| 131,072 bytes | 0.333, 0.313 | 0.044, early close |
| 1,000,000 bytes | 0.433, 0.352 | 0.518, 0.680 |

The Host saw gaps of 346 to 3,072 ms between incoming reads. Delivery from the final Host read to the client took 0.64 to 1.04 ms. The largest measured delays occurred before the proxy received those bytes. That observation does not distinguish origin throttling, the older tunnel and wider network congestion. The final-read measurement covers only the last portion of the relay.

### Earlier explicit HTTPS downloads with a 512 KiB prefix

The browser's TLS stays opaque. The separate download engine can inspect a public URL supplied by the user. The benchmark timed each request from start to checksum verification, including file publication for the proxy. Windows used one HTTPS GET into memory. The proxy wrote and verified a file. Neither benchmark ran any downloaded code.

| Public resource | Proxy | Windows |
|---|---|---|
| npm Luxon, 1,009,319 bytes, first series | 4/4, median 0.598 Mbps | 3/4, median 0.833 Mbps |
| Same resource, repeat series | 4/4, median 0.532 Mbps | 3/3, median 0.801 Mbps |
| npm combined, all cold transfers | 8/8, median 0.532 Mbps | 6/7, median 0.817 Mbps |
| PyPI pip, 1,841,526 bytes | First transfer 17.20 s, then 8.41, 4.82 and 12.26 s with verified reuse | 67.55 and 15.34 s, one aborted transfer |

The combined npm median was about 35% below the Windows median among completed transfers. One proxy request recovered with a retry. npm sent a cookie and no cached bytes were reused. The PyPI response permitted caching. Each repeat checked a fresh 206 response and strong ETag and verified the full local file against its SHA-256. Its reported Mbps includes reused bytes and is not a network rate. Cache reuse for eligible completed jobs existed in the previous build. The tests used published package digests for [Luxon](https://registry.npmjs.org/luxon/3.7.2) and [pip](https://pypi.org/project/pip/25.0.1/#files). Small sample sizes and concurrent local test work limit comparisons.

An earlier worker sweep downloaded Luxon twice per setting. Two workers took 9.16 and 25.92 s. Four took 9.76 and 32.94 s. A single Windows GET took 12.99 and 18.65 s. Two workers remained the small segmented job setting. Fresh eligible jobs now keep the first 512 KiB instead of discarding a one-byte capability response. Retryable failures reduce the number of new requests, with gradual recovery and a shared Retry-After delay. The final backoff and periodic routing changes were regression-tested separately after the timed trials.

### Loopback load and account isolation

Each client requested 128 KiB through the actual local HTTP or CONNECT listener and paired TLS tunnel. Both versions delivered all 322 payloads exactly. The test used a dedicated loopback origin, in-memory bodies, temporary credentials and local-only fixture exceptions. No public test endpoint received this load. The previous package was extracted before making changes. The final comparison ran it first and the revised copy second.

| Method | Clients | Previous Mbps | Updated Mbps | Previous p95 ms | Updated p95 ms | Updated RSS MiB |
|---|---:|---:|---:|---:|---:|---:|
| HTTP | 1 | 24.16 | 28.03 | 41.9 | 37 | 43.3 |
| CONNECT | 1 | 25.48 | 42.35 | 40.8 | 24.5 | 44.2 |
| HTTP | 10 | 44.35 | 55.4 | 233 | 184.7 | 52.9 |
| CONNECT | 10 | 38.19 | 101.03 | 271 | 99.7 | 62.6 |
| HTTP | 50 | 39.92 | 96.44 | 1290.8 | 528.6 | 62.4 |
| CONNECT | 50 | 34.19 | 95.46 | 1505.6 | 531.6 | 64.6 |
| HTTP | 100 | 39.14 | 80.59 | 2639.2 | 1264.6 | 66.1 |
| CONNECT | 100 | 38.51 | 91.44 | 2658.1 | 1081.2 | 68.8 |

A profile of the intermediate implementation showed 2.21 s in 322 Windows TCP owner lookups. Removing an internal SOCKS hop alone had mixed results. After batching fresh table reads across already waiting connections, 100-client HTTP throughput rose from 39.14 to 80.59 Mbps and CONNECT from 38.51 to 91.44 Mbps in the comparison above. At that load the process including both test endpoints used 1.26 and 1.31 CPU cores on average. Retransmit deltas are machine-wide and process I/O counters are not disk-specific. Disk-only throughput and long-duration soak tests remain open.

The optional service originally reset connections at 100 simultaneous account reads. Raising the bounded loopback listener from 64 to 256 connections allowed the test to pass. Each of 100 authenticated readers saw only its own job on embedded PostgreSQL. The test did not run 100 distributed downloads or a live Redis and Grafana stack.

### Updated local HTTPS size matrix

Each trial used a deterministic TLS origin, a local CONNECT fixture and a fresh output. All 15 SHA-256 digests matched. CPU time includes the client and origin. RSS is a sample. Sixteen workers are a benchmark override.

| MB | Workers | Requests | Mbps | First payload ms | CPU ms | RSS MiB |
|---:|---:|---:|---:|---:|---:|---:|
| 10 | 1 | 3 | 51 | 646 | 751 | 88 |
| 10 | 2 | 3 | 59 | 64 | 640 | 91 |
| 10 | 4 | 5 | 77.8 | 59 | 500 | 80 |
| 10 | 8 | 9 | 105.6 | 44 | 500 | 114 |
| 10 | 16 | 17 | 34.9 | 46 | 735 | 121 |
| 100 | 1 | 9 | 125.5 | 31 | 4953 | 87 |
| 100 | 2 | 13 | 81.1 | 83 | 5734 | 82 |
| 100 | 4 | 13 | 73.2 | 1158 | 4891 | 82 |
| 100 | 8 | 17 | 75 | 144 | 5202 | 85 |
| 100 | 16 | 17 | 100 | 57 | 4125 | 87 |
| 500 | 1 | 9 | 113.2 | 3714 | 19500 | 88 |
| 500 | 2 | 17 | 109.6 | 1181 | 17703 | 89 |
| 500 | 4 | 33 | 121 | 175 | 18798 | 139 |
| 500 | 8 | 64 | 114.2 | 1581 | 15734 | 96 |
| 500 | 16 | 64 | 101.8 | 244 | 20812 | 102 |

### Reproduce from the application folder

```powershell
./runtime/python.exe -I -B runtime/trace_wan.py
./runtime/python.exe -I -B runtime/trace_wan.py --artifact --default
./runtime/python.exe -I -B runtime/trace_wan.py --artifact --repeat
./runtime/python.exe -I -B runtime/trace_wan.py --artifact --repeat --wheel
./runtime/python.exe -I -B runtime/benchmark_load.py
node runtime/benchmark_ranges.mjs
```

The artifact and size tests require Node.js 24. The first four commands use the Internet. Results vary with current routes and origin policy.

## Historical tests from previous builds


## December 16 · Internet measurements

The benchmark requested HTTPS data from speed.cloudflare.com with certificate
verification. All test listeners were on loopback. The proxy path used
HTTP CONNECT, authenticated SOCKS5, the real paired TLS tunnel and a temporary
Host on this same PC. The fixture changed the Host's loopback source binding
to let Windows select its outbound address. It kept the public-address check.
The baseline connected through normal Windows routing. The pre-existing
system proxy remained active, so the baseline is not a guaranteed bare ISP
connection. Astrill was disconnected. No traffic was forced onto a different
adapter. These are real Internet measurements, not a separate remote Host test.

Each run alternated the order of three 1,000,000-byte requests per path and
made five additional 32,768-byte requests through the test proxy. A success
required HTTP 200 and the exact byte count. Speed includes connection setup.
There was no automatic retry. Medians below include only completed transfers.

| Run | Timeout per request | Proxy, successful Mbps samples | Proxy complete | Baseline, successful Mbps samples | Baseline complete | Small probes |
|---|---:|---|---:|---|---:|---:|
| 1 | 45 s | 0.446 | 1/3 | 0.205, 0.496 | 2/3 | 5/5 |
| 2 | 45 s | 0.200, 0.631 | 2/3 | 0.214, 1.105 | 2/3 | 5/5 |
| 3 | 120 s | 0.141, 0.342, 0.980 | 3/3 | 0.475, 0.594, 0.643 | 3/3 | 5/5 |

The first two runs overlapped dependency downloads. The third ran after
installation traffic finished. Its median was **0.342 Mbps through the proxy**
and **0.594 Mbps on the baseline**. Across all three, six of nine 1 MB
proxy requests and seven of nine baseline requests completed. All failures
were timeouts. All 15 small proxy probes passed. The latest median was 42%
below baseline. These trials do not establish a speed gain or meet the
blueprint's proposed 10% regression threshold. Concurrent traffic, sample
size and timeout changes limit attribution.

Run `./runtime/python.exe -I -B runtime/benchmark_internet.py` from the
application folder. Add `--extended` for the 120-second timeout. Each run
requests up to 6,163,840 payload bytes.

## Size and concurrency trials

`node runtime/benchmark_ranges.mjs` uses an isolated local CONNECT gateway
and TLS origin, verifies each file against SHA-256 and discards test output.
Each row is a single run. Requests include the one-byte probe. The time to
first payload is measured by the worker. CPU includes server and client time.
RSS is a single process snapshot, not a peak. The 16-worker option is for
the benchmark. Normal desktop jobs use at most eight workers.

| MB | Workers | Requests | Mbps | First payload ms | CPU ms | RSS MiB |
|---:|---:|---:|---:|---:|---:|---:|
| 10 | 1 | 3 | 150.7 | 98 | 562 | 88 |
| 10 | 2 | 3 | 162 | 37 | 547 | 90 |
| 10 | 4 | 5 | 160.3 | 48 | 360 | 120 |
| 10 | 8 | 9 | 127.9 | 68 | 484 | 80 |
| 10 | 16 | 17 | 70.1 | 106 | 970 | 78 |
| 100 | 1 | 9 | 118.6 | 51 | 3890 | 79 |
| 100 | 2 | 13 | 56.2 | 203 | 4219 | 85 |
| 100 | 4 | 13 | 113.9 | 58 | 3842 | 81 |
| 100 | 8 | 17 | 87.5 | 2529 | 3376 | 95 |
| 100 | 16 | 17 | 102.9 | 144 | 3875 | 88 |
| 500 | 1 | 9 | 149 | 2683 | 16797 | 89 |
| 500 | 2 | 17 | 124.7 | 1196 | 14813 | 91 |
| 500 | 4 | 33 | 125.2 | 367 | 14375 | 95 |
| 500 | 8 | 65 | 147.3 | 861 | 14141 | 95 |
| 500 | 16 | 65 | 142.5 | 276 | 14890 | 97 |

All 15 files matched their expected checksums. The matrix is local and does
not predict WAN speed. It did not exercise a 100-user load, retransmission
statistics, or a production Redis cluster.

## December 16, 2026 · Earlier Windows test

The existing PairedAppProxy device remained up with the same interface GUID.
Windows did not list an Astrill VPN adapter. Tests used loopback or simulated
adapter inventories. The old running instance was left alone. No live Astrill
or two-PC Internet speed result is available for this build.

### Paired TLS proxy comparison

Thirty short transfers and five 64 MiB transfers per version used the same
Windows host, embedded interpreter, loopback test server and SHA-256 checks.
The benchmark uses temporary identities, a test-only DPAPI replacement
and a loopback destination exception inside the test process.

| Code directory | Verified | Median first byte | Median 64 MiB throughput | Range |
|---|---:|---:|---:|---:|
| RDP-Proxy-main_w | 35/35 | 13.63 ms | 517.7 Mbps | 370.3–574.5 Mbps |
| RDP-Proxy-Update | 35/35 | 13.42 ms | 589.2 Mbps | 460.7–598.4 Mbps |

The ranges overlap. Separate runs of the update produced medians of 300.7
and 515.2 Mbps, so these figures do not establish a repeatable speed gain.
The test exercises the internal paired tunnel, bypassing application filters.

### Download engine

The local test origin serves the same 24 MiB payload through CONNECT. It
paces each socket at roughly 4 MiB/s. The sequential case lacks a strong
ETag. The parallel case advertises a strong validator and supports ranges.
Timings include queue submission, transfer, verification and publication.

| Local run | Sequential | Two workers | Verified result |
|---|---:|---:|---|
| Initial three chunks | 30.87 Mbps | 40.61 Mbps | Both SHA-256 digests matched |
| Final four chunks | 27.06 Mbps | 29.64 Mbps | Both SHA-256 digests matched |

This test models a per-connection bottleneck. Parallel transfers cannot
increase capacity on a saturated shared connection. The final scheduler
balances the number of chunks across workers. Timing varied between runs,
so the change itself has no demonstrated speed advantage.

The integration test also confirmed two tunnels for four chunks and a probe,
deduplication, rate limiting, a one-byte cache revalidation, repair after
local corruption, and recovery after repeated HTTP 503 failures. A 6 MiB
verified chunk was reused on retry. A separate 48 MiB fixture verified
six ranges over two tunnels. The Python suite passed 63 tests and skipped
one Linux-only test. All eight Node tests passed.

### Reproduce in PowerShell

Run the suites separately because both test the local queue on port 18769.
The Windows tests need access to normal per-user DPAPI and loopback sockets.

```powershell
Push-Location runtime
./python.exe -B -m unittest discover
./python.exe -B benchmark_proxy.py E:\RDP-Proxy-main_w\runtime
./python.exe -B benchmark_proxy.py
$env:PAIRED_BENCHMARK = "1"
node --test test_panel.js download.test.ts download-api.test.ts download-integration.test.ts
Pop-Location
```

## Earlier results

December 15, 2026, Windows, one machine.

## Paired TLS tunnel

The original and updated Python runtimes each ran a Host and Local on
loopback, with clients connecting through SOCKS5. The test ran 30 short
transfers and five 64 MiB transfers for each runtime. Every transfer
was checked against the expected length and SHA-256. The fixture scoped
the destination policy to a loopback origin and bypassed DPAPI for its
temporary identity files. The production TLS and relay code ran in both
cases.

| Runtime | Exact transfers | Median short-transfer first byte | Median 64 MiB throughput | Throughput range |
| --- | ---: | ---: | ---: | ---: |
| Original | 35/35 | 13.91 ms | 769.5 Mbps | 688.9–780.9 Mbps |
| Updated | 35/35 | 12.46 ms | 784.1 Mbps | 611.5–850.5 Mbps |

The throughput ranges overlap. This run measures loopback performance and
does not establish a speed gain across two machines.

## Astrill

Windows selected interface 5, Astrill VPN, for the public TLS tests.
The proxy's outbound socket established TLS from Astrill's local address,
`198.18.6.40`. A 2 MB public test transfer completed at 1.10 Mbps.
A subsequent 2 MB attempt and the 10 MB trial timed out. This is a single
successful WAN sample, with timeouts on the same route. The public test
used the proxy's egress socket code and an HTTPS test origin. It did not
use an off-machine paired Host.

Windows still listed the same Astrill adapter ID in the Up state after
the tests. The tests made no adapter or route changes.

## Recovery and regression checks

- A 12 MiB HTTPS test through a local CONNECT fixture completed with two
  verified ranges. With a persistent 503 injected for the second range,
  the restarted job reused the first verified range and downloaded the
  second. The final SHA-256 matched.
- The Node test run passed five checks covering the API, range policy,
  and panel behavior.
- The native Python suite ran 52 tests outside the sandbox with 51
  passing and one skipped. It emitted resource warnings about stream and
  socket cleanup. Windows DPAPI failed for the original and updated
  suites inside the sandbox.
