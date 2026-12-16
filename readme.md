# Paired App Proxy

Paired App Proxy sends traffic from one Windows PC (**Local**) out through
another Windows PC's Internet connection (**Host**). The two computers are
linked by a TLS 1.3 tunnel that a one-line pairing code authenticates.
`Open-Proxy.cmd` launches the program. Its control panel, titled
**Start / Stop Proxy**, opens in a window of its own, and an icon in the
notification area (the tray) shows that the program is running.

Instead of a Host, Local can also use a SOCKS5 or HTTP proxy server, such as
one from a proxy provider (**Proxy** in the panel). See
[Proxy mode](#proxy-mode).

A PC can also *be* an ordinary SOCKS5 and HTTP proxy server for other people,
with a port and login you choose (**Host Proxy** in the panel). See
[Host Proxy](#host-proxy). Another PC running this program can use it as
**Local Proxy**: UDP by encrypted datagrams, a login that never sends the
password, and no login prompts for local apps. See [Local Proxy](#local-proxy).

Python and the Windows process matcher are bundled. The optional download
queue uses Node.js 24. The same folder runs on
both computers, and both must run the same version.

For step-by-step setup instructions for end users (firewall, MuMuPlayer and
quick checks), see [README.txt](README.txt). This file describes how the
program works, how it is configured, and how to develop it.

## How it works

```
LOCAL PC                                                        HOST PC
────────                                                        ───────
HTTP (Windows PAC)                    All programs (WinDivert router, admin)
  │                                      │
  ▼                                      ▼
HTTP proxy + PAC 127.0.0.1:18768      SOCKS5 127.0.0.1:1080
  └──────────────┬───────────────────────┘
          Local connection policy
                 │  warm, verified connections; TLS 1.3, pinned certificate
                 ├─────────────── TCP 8443 ─────────────►  listener 0.0.0.0:8443
                 │  app UDP: AES-256-GCM datagrams                 │
                 └─────────────── UDP 8443 ─────────────►  (same port number)
                                                                   ▼
                                                       public IPv4 Internet
                                       (source = the Host address the tunnel arrived on)
```

* **Host** listens on all of its network interfaces, port 8443, and needs no
  address settings, so it also works behind a router with a port forward. It
  accepts only clients that send the pairing token. It connects only to
  public IPv4 destinations, never to its own addresses. Each connection
  leaves from the Host address that the tunnel arrived on, so the exit IP
  stays the same.
* **Local** runs two loopback listeners:
  * A SOCKS5 server on port 1080 (TCP CONNECT and UDP ASSOCIATE). The panel
    provides a separate login for same-user apps. It changes on each Start.
  * An HTTP proxy on port 18768 that also serves the PAC scripts. It accepts
    only programs running as the same Windows user.
* **Route** on Local:
  * **HTTP**: **Start** points the current user's Windows (WinINet)
    LAN proxy setting at `http://127.0.0.1:18768/windows.pac`. **Stop**
    restores the previous setting.
  * **All programs** (labelled SOCKS5 in older versions) needs
    administrator rights. The packet router that Proxy uses
    (Packet routing with WinDivert, or Virtual Ethernet) captures new public
    IPv4 TCP and UDP connections of every program and hands them to the
    SOCKS5 listener, which sends them to the Host. The Host IP, LAN
    addresses and Direct IPs stay outside capture, and DNS goes over HTTPS
    through the Host. Apps can still use the SOCKS5 listener directly with
    **Show SOCKS5 login**.
  * **SOCKS5 · per app** needs no administrator rights and changes nothing
    system-wide. It only starts the listeners. Set each app's SOCKS5 proxy to
    `127.0.0.1:1080` with the **Show SOCKS5 login** credentials (they change
    at each Start). Apps that only accept an HTTP proxy can use
    `127.0.0.1:18768`, as **Open routed terminal** does. The traffic filters
    apply. Proxy doesn't offer this choice and refuses it (mode
    `apps`).
* **Speed**: while running, the panel shows ↓ download and ↑ upload speed
  through the tunnel (see [Speed](#speed)).
* While Local is stopped, the HTTP helper normally sends traffic directly.
  TCP Block, unreadable settings and Require Astrill prevent this fallback.

### Routing on Local while started

Both routes carry HTTP and HTTPS CONNECT from compatible clients. Direct
IP exceptions bypass the upstream. SOCKS5 clients can also submit UDP traffic.
HTTP and CONNECT use the same tunnel code directly after checking ownership
and traffic policy. A warning appears if Windows has already selected
PairedAppProxy for an upstream address. The application leaves that route intact.
When Windows selects Astrill VPN for the paired Host or
proxy server, the upstream TCP socket uses that interface. The app leaves
VPN connection management and existing VPN settings to Windows and Astrill.

Open **TCP, UDP and traffic filters** while stopped. The **...** button
lists executables running as the current user. The native matcher checks
the program opening the connection, which may be a browser network process.
Unidentified clients are blocked when program filtering applies. Program
and IPv4 rules both have to match for Proxy. Unmatched traffic goes direct.
An IP allowlist sends hostnames direct because no extra DNS lookup is made,
except in [Local Proxy](#local-proxy).
Direct and Block apply to the whole selected protocol. **Require Astrill VPN**
requires Windows to select that interface for the upstream socket. Explicit
Direct routes and applications outside the proxy remain under Windows control.

### Proxy mode

Choose **Proxy** → **Edit proxy**. Enter the endpoint and login from
your provider, choose **Proxy protocol** and click **Save proxy**. This role
uses its own list of **Direct IP** exceptions. To keep a saved password,
leave the password field empty. The panel never displays the saved password.

| Proxy protocol | Route | How a new connection starts |
|---|---|---|
| **HTTP** | **Browsers** or **All programs** | HTTP CONNECT, including for HTTPS and plain HTTP |
| **SOCKS5** | **All programs** | SOCKS5 CONNECT for TCP and UDP ASSOCIATE for supported UDP traffic |
| **HTTP or SOCKS5** | **All programs**, TCP only | HTTP CONNECT first, with one SOCKS5 retry on a transient setup failure |

Use **HTTP or SOCKS5** only when the same address, port and login support
both protocols. A stalled handshake, interrupted setup or temporary gateway
error can trigger the retry within a shared 20-second setup budget. A login
failure or explicit policy denial ends the request. The app never retries a
connection after passing application data to the proxy. Applications must
retry interrupted transfers themselves.

**Browsers** uses the current user's Windows browser proxy setting.
**All programs** requires administrator rights. Start `Open-Proxy.cmd` as
administrator, set the program and IP filters to **All**, and choose
**Windows routing** independently of the proxy protocol.

| Windows routing | How traffic reaches the proxy |
|---|---|
| **Packet routing (WinDivert)** | The default. WinDivert captures eligible connections without a virtual Ethernet adapter. |
| **Virtual Ethernet (persistent)** | The app uses its own TAP-Windows6 device for traffic Windows already directs there. WinDivert handles the other eligible connections. |

Selecting **Virtual Ethernet** and starting the proxy installs the dedicated
device if absent. Later starts reuse it. **Stop proxy** and **Exit program**
leave it installed. Both methods use the signed WinDivert driver. Neither
rewrites Windows routes, DNS, adapter properties or the browser proxy setting.
Windows may retain the WinDivert service entry.

Under **Application traffic**, choose **TCP only** for browsing and HTTPS.
SOCKS5 also offers **TCP + UDP** and **UDP only**. UDP needs a compatible
relay on the proxy server's IP. **UDP only** blocks application TCP,
including **Check exit IP**, while SOCKS5 control and DNS over HTTPS still
use TCP. HTTP and automatic protocol selection carry application TCP only.

Click **Start proxy**. The app resolves the server name, checks the login
and, for **All programs**, validates DNS over HTTPS through the proxy
before capture begins. Open new connections after starting. **Stop proxy** lets
you change methods. The optional `--start-proxy` argument to `runtime/app.py`
starts a new copy in **All programs** mode with the saved server and the
last successful Windows routing choice.

Packet capture covers new public IPv4 connections. The proxy server, LAN
destinations, Direct IPs, existing TCP connections, RDP ports (3389 and
the Windows listener port) and existing Astrill UDP ports are excluded.
Captured IPv4 DNS uses HTTPS through the proxy. Unsupported application UDP
and new global IPv6 TCP and UDP connections are blocked. ICMP follows
Windows routes. Stopping the router or losing the helper ends capture.

### Host Proxy

Choose **Host Proxy** → **Edit port and login**. On first use the
editor opens with a random port (20000 to 49151, below the Windows dynamic
range that Hyper-V and WSL often reserve) and a random login (user
`u` + 7 characters, password of 20 characters from an unambiguous
alphabet). The browser's `crypto.getRandomValues` generates both.
**Generate random login** and **Random port** make new ones. **Save port and
login** stores them DPAPI-encrypted in `host-proxy.bin`. The login is
required: 1 to 255 printable ASCII characters without spaces, no colon in
the user name, and a password of at least 8 characters. Port 18768 (the
local helper) is refused.

**Start proxy** listens on all interfaces (`0.0.0.0:<port>`, TCP). Local
Proxy's UDP uses the UDP port with the same number, opened on first use on
the address the client reached. The first byte selects the protocol:

| Client sends | Handling |
|---|---|
| SOCKS5 (`0x05`) | Username/password (RFC 1929), or Local Proxy's challenge login (method `0x80`, preferred when offered); no-auth clients get `0xFF`. `CONNECT`, and after a challenge login Local Proxy's datagram association (command `0x83`); `UDP ASSOCIATE` and `BIND` get reply 7 |
| Anything else | HTTP proxy: `CONNECT host:port` and absolute `http://` requests with `Proxy-Authorization: Basic`. Missing or wrong logins get `407` with `Proxy-Authenticate`. The login header is removed before forwarding |

Wrong logins are answered after one second, and an address with 10 wrong
logins within 60 seconds is disconnected without an answer until the window
passes, also on connections it opened earlier (the table of addresses is
cleared past 4096 entries). Destinations
follow the Host's rule: public IPv4 only, never this PC's own addresses,
full hostnames only. Each connection leaves from the address the client
connected to, except that a client on `127.0.0.1` leaves by normal routing.
Refused destinations get SOCKS5 reply 2 or HTTP 403, unreachable ones 5 or
502, malformed requests 400. **Check exit IP** shows this PC's public IP
directly, and **Show login to share** fetches the password (`/api/host_login`)
only on request. The speed line counts like the Host: ↑ is what this PC sends
to clients.

To test from this PC, use `127.0.0.1` or the LAN IP: many routers don't
connect a LAN computer to their own public IP. If a VPN is on, **Check exit
IP** shows the VPN's address, which others can't use. If the router's WAN
address differs from **Check exit IP**, the line is behind carrier-grade NAT
and a port forward can't work; the provider has to assign a public IP.
SOCKS5 clients must send hostnames or IPv4 addresses. An app that resolves
names itself may send IPv6 and get reply 8: turn on remote DNS
(`socks5h://` in curl, *Proxy DNS when using SOCKS v5* in Firefox).

### Local Proxy

Local Proxy is Local's counterpart for a Host Proxy: the same routes
(**HTTP**, **All programs**, **SOCKS5 · per app**), traffic filters and
downloads, through the far PC's Host Proxy instead of a paired Host. Choose
**Local Proxy** → **Edit Host Proxy**. Pasting the text from the far PC's
**Show login to share** fills in the address, port, user name and password.
**Save Host Proxy** stores them, with Local Proxy's own Direct IPs,
DPAPI-encrypted in `local-proxy.bin`; the password never returns to the
panel.

**No login prompts.** Apps never get the far PC's login. They talk to this
PC's listeners, which need no login for programs of the same Windows user:
the HTTP proxy on `127.0.0.1:18768` (as in every role) and, in this role,
the SOCKS5 listener on `127.0.0.1:1080` without authentication (method 0,
checked with the same process-owner lookup). The **!** button next to
**Edit Host Proxy** explains the setup in the panel.

**Login and keys.** Local Proxy offers SOCKS5 methods `0x80` and `0x02`.
A current Host Proxy picks `0x80` and sends a 32-byte nonce; Local Proxy
answers with the user name, its own nonce and an HMAC proof. HKDF-SHA256
over the password, salted with both nonces and bound to the user name,
gives three keys: the client proof key, the server proof key and the
session's AES-256 datagram key. The Host Proxy answers with its own proof,
so Local Proxy also detects a server that doesn't know the password. Wrong
logins count towards the Host Proxy's lockout. An older Host Proxy picks
`0x02`: TCP still works, the login goes in clear, UDP is refused, and Start
says so. After the first successful challenge login, `local-proxy.bin`
records it (`verified`) and Local Proxy offers only `0x80` to that Host
Proxy, so a server on the path can't downgrade it to the clear login.
Saving the Host Proxy again clears the mark.

**UDP.** An app's SOCKS5 `UDP ASSOCIATE` (or All programs' UDP) opens a
logged-in control connection with command `0x83`. The Host Proxy answers
with its UDP port (the same number as its TCP port, or 0 without one) and an
8-byte session id. Local Proxy sends the datagrams to the address and port
it dialed for TCP, so a router that maps an external port to the Host
Proxy's port must forward it for UDP as well. Datagrams then use the datagram path that Local and Host use: AES-256-GCM
with per-direction nonces and replay rejection, probes and 10-second
keepalives through NAT, a 1,400-byte packet cap, and the control connection
as the fallback (2-byte length frames) until the Host Proxy answers, when
UDP is blocked, or after 35 seconds without answers. At Start, Local Proxy
checks this path and adds a note when UDP did not get through.

**Speed.** Logged-in SOCKS5 sessions are prepared after demand (up to
three, each kept 10 seconds), so a new connection costs one round trip. A
stalled setup is retried once on a fresh connection within 20 seconds, and
an address that keeps failing cools down. **Accelerated HTTPS downloads**
use several range requests through the local HTTP listener.

**Filters.** The Program and IP filters apply to the HTTP and SOCKS5 · per
app routes as in Proxy, with one addition: under **Proxy only listed IPs**,
a hostname is looked up on this PC (`getaddrinfo`, IPv4, 5-second limit) and
goes through the Host Proxy when one of its addresses is listed. The request
still carries the name, so the far PC resolves it again. Excluded IPs stay
literal, so names are never looked up just to check an exclusion. In **All
programs**, the IP filter goes into the WinDivert capture rule: "only"
captures just the listed public ranges (DNS on port 53 is still captured and
resolved through the Host Proxy), and "exclude" leaves the listed ranges
outside capture like Direct IPs. A rule over 240 field tests (WinDivert
compiles at most 256) is refused at Start; each range costs two. The Program
filter can't work there, since the router sees packets, not processes, so
Start asks for Program filter All. The IP filter there needs **Packet
routing**: Virtual Ethernet drops frames outside the rule, which would cut off
unlisted addresses Windows sends to the adapter. **Check exit IP** goes
through the local SOCKS5 listener while an IP filter is on, so it shows the
far PC's address even when the check service isn't listed. Start's note
names the traffic the filters leave on this PC's own connection.

## Speed

### Parallel file downloads

The desktop panel starts a private download service on demand. Use
**Accelerated HTTPS downloads** after Start and allow Node through your
filters. Closing the program stops its worker. The standalone API below
uses the same port and database, so run one service at a time.

With Local or Proxy mode running, Node.js 24 can download an explicit
HTTPS URL through the active proxy:

```powershell
node runtime/download.ts "https://example.com/file.zip" "C:\Downloads\file.zip"
```

The output directory must already exist and support hard links, as NTFS does.
The command uses two to eight concurrent workers for files above 2 MiB when the
origin proves range support and returns a strong ETag. Every segment must
match the probed representation and byte count. If the origin later sends a
full response or changes the representation, the command restarts sequentially.
The command prints a SHA-256 digest and accepts a trusted expected digest as the
optional third argument. It publishes the finished file without overwriting
an existing output. HTTPS stays encrypted through CONNECT. URLs requiring
redirects, credentials, direct routing, or a port other than 443 are unsupported.

Press **Ctrl+C** to pause the command. Run the same command again to resume.
New jobs request the first 2 MiB as the initial range. A shorter valid
response containing the entire file needs only one request. Eligible transfers
above 2 MiB keep these bytes and fetch the remaining ranges concurrently. Resume and
cache checks use a one-byte request. An interrupted range can continue
within a running job from the last written byte after validating the
remaining range against the original strong ETag. After restarting the app,
verified complete segments are reused only when the URL, strong ETag, total
size, segment boundaries, and saved checksums still match. Sequential
transfers and unfinished segments restart. The work directory beside the
output contains the local recovery databases.

### Download job API

Node.js 24 can also run the local single-user queue. Start Local or Proxy
server mode first, then start the service from PowerShell:

```powershell
$env:PAIRED_DOWNLOAD_TOKEN = node -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('hex'))"
node runtime/download-api.ts
```

Use the generated value in the `Authorization: Bearer` header of each
request to `http://127.0.0.1:18769`. Send a JSON object containing `url`
to `POST /api/v1/downloads`. Each job supports status, pause, resume,
retry, cancel, and completed-file retrieval under `/api/v1/downloads/{id}`.
`GET /api/v1/metrics` reports queue counts, active bytes, retries and workers.
Optional JSON fields are `priority` (high, normal or low), `bytesPerSecond`
(0 or 65536 through 1000000000) and `sha256` (64 hex digits). The queue
shares identical active jobs with the same rate and expected digest. It
serves priorities in a 4:2:1 rotation between jobs and skips empty queues.
Job status includes bytes received across attempts, verified bytes reused,
file size when known and retry count. The SQLite database stores full URLs.
Avoid signed links, private data and tokens.
The queue uses SQLite under `%LOCALAPPDATA%\PairedAppProxy\downloads`.
After a service restart, interrupted jobs appear paused. Resume them to
reuse verified chunks.

A new connection through the tunnel costs these round trips (RTT) between
Local and the Host before the application's own first exchange:

| Step | Before | Now |
|---|---|---|
| TCP and TLS handshake to the Host | 2 | 0: a few verified connections are kept ready ("warm pool") |
| Waiting for the Host to accept the token | 1 | 0: token and destination go out in one write |
| Waiting for the Host to reach the destination | 1 | 0: Local reports success at once ("optimistic connect") |

Measured on one machine with a relay that adds 60 ms RTT, the time to the
first reply byte of a new connection went from 308 ms (5.1 RTT) to 63 ms
(1.1 RTT; the remaining RTT is the application's own request), also after a
10-second pause. Throughput
was 80 MB/s or more in every run (up to about 180 MB/s), well above home
connections.

The warm pool keeps 2 to 16 connections ready, depending on how many tunnels
were opened in the last 8 seconds. Each is used or replaced within 8 seconds
because the Host drops a silent connection after 12. The pool stays warm for
a minute after the last new connection; after that Local keeps none.

With optimistic connect, a destination the Host can't reach shows up in the
application as a closed connection instead of an error page.

What code can't change: everything Local downloads, the Host uploads. The
Host's **upload** speed and the distance between the two PCs cap the
throughput. Commercial VPNs run on data-centre servers with far more upload
capacity.

### Speed in the control panel

While the proxy runs, the panel shows a line such as
`↓ 23.2 Mbps  ↑ 1.1 Mbps  Total ↓ 5.8 MB ↑ 0.3 MB · 42 connections`:

* **↓ and ↑** are the speeds over the last second, in Kbps or Mbps (bits per
  second, the unit speed tests use). The panel updates them every second.
* **Total** counts the data since the program was launched.
* Only traffic through the tunnel is counted. A Direct IP, and in Edge &
  Chrome mode every program that ignores the Windows proxy setting, uses
  Local's own connection and does not appear.
* Each PC counts from its own side: on Local, ↓ is what it receives from the
  Host; on the Host, ↑ is what it sends to Local. While Local downloads, the
  Host's ↑ should show about the same speed as Local's ↓.

If Local's ↓ stays close to the Host's upload speed from an online speed test
on the Host, the tunnel is not the bottleneck.

## Requirements

Use Windows 10 or 11, x64. You need one PC to use a proxy provider.
For a paired Host and Local, also check both requirements below.

* Local must be able to reach the Host on TCP 8443. Allow this port inbound
  on the Host, preferably only from Local's public IPv4 address, and forward
  it if a router is in front of the Host.
* Optional, for faster UDP (games, voice calls): allow and forward **UDP
  8443** the same way. Without it, UDP travels inside the TCP tunnel.
* Both computers need to stay awake while the connection is in use.

## Quick start

1. On the Host, run `Open-Proxy.cmd`, choose **Host** and click
   **Start proxy**. Then click **Show pairing code** and send the code
   privately to Local.
2. On Local, run `Open-Proxy.cmd` and choose **Local**. On first use the panel
   opens the address editor. Enter the **Host IP**, plus any **Direct IP**
   addresses, then click **Save addresses**.
3. Choose the **Route**, paste the code and click **Start proxy**. Local saves
   the code, so later starts can leave the field blank.
4. Leave the Host running. From then on, use **Start proxy** and
   **Stop proxy** on Local.
5. To check the connection, click **Check exit IP** on Local, or open
   `https://api.ipify.org` in a new Edge or Chrome tab.

To use a provider instead, follow [Proxy mode](#proxy-mode).
You can skip pairing and the Host firewall setup.

For curl and other command-line tools in **HTTP** mode, click
**Open routed terminal** on Local. The Command Prompt it opens has
`http_proxy`, `https_proxy` and `no_proxy` already set. `no_proxy` lists only
loopback addresses. Requests to Direct IPs go to the local helper, which sends
them out directly.

### Control panel window and tray icon

The control panel opens in its own window, without tabs or an address bar.
Windows has no built-in way for the bundled Python to show HTML, so the window
is Microsoft Edge in app mode, with its own profile, kept apart from your
browser. If Edge is missing, Chrome is used. Without either, the panel opens
in the default browser as before.

While the program runs, a round icon sits in the notification area:

| Icon colour | Meaning |
|---|---|
| Green | Running. The tooltip names the role and Route, e.g. *Running as Local · SOCKS5* |
| Amber | Starting |
| Grey | Proxy stopped (the program and its local helpers still run) |

* Click the icon (or choose **Open control panel** from its right-click menu)
  to open the window or bring it to the front.
* Closing the window leaves the program running in the notification area.
  Running `Open-Proxy.cmd` again also brings the window back.
* **Exit program**, in the panel or in the icon's right-click menu, stops the
  proxy, restores any browser proxy setting the app changed, removes the
  icon and closes the window. The dedicated Ethernet device stays installed.

If Windows hides new icons, it is under the **^** arrow on the taskbar.
Drag it onto the taskbar to keep it visible.

If the icon can't be created, the program runs without it. Closing the
window then leaves no way back into the panel: running `Open-Proxy.cmd` again
only reports that the program is already running.

## Configuration

You supply the server addresses. The Host needs none. On Local,
**Start proxy** stays disabled until the Host IP is entered.

| Setting | Default | Where to change it |
|---|---|---|
| Host IP | None, required on Local | Control panel → **Edit addresses** |
| Direct IP | None, optional | Control panel → **Edit addresses** (one per line) |
| Local route | HTTP | Control panel (**HTTP**, **All programs** or **SOCKS5 · per app**), remembered per PC |
| Windows routing | Packet routing (WinDivert) | **All programs** (Local, Proxy or Local Proxy) → **Windows routing** |
| Proxy protocol, address, port, user name, password, Direct IP | None | Control panel → **Proxy** → **Edit proxy** |
| Host Proxy port, user name, password | Random on first use | Control panel → **Host Proxy** → **Edit port and login** |
| Local Proxy's Host Proxy address, port, user name, password, Direct IP | None | Control panel → **Local Proxy** → **Edit Host Proxy** |
| Tunnel port | `8443` | `MAIN_PORT` in `runtime/proxy.py` |
| Local SOCKS5 port | `127.0.0.1:1080` | `LOCAL_PORT` in `runtime/proxy.py` |
| Local HTTP proxy / PAC port | `127.0.0.1:18768` | `PORT` in `runtime/routing.py` |

### Files on each PC

Each PC keeps its state in `%LOCALAPPDATA%\PairedAppProxy\settings\`:

| File | Contents |
|---|---|
| `main.bin` | The Host's TLS certificate, private key and access token, encrypted with Windows DPAPI for the current user |
| `end.bin` | The saved pairing code on Local, also DPAPI-encrypted |
| `addresses.bin` | The Host IP and Direct IPs you entered, DPAPI-encrypted. An older plain `addresses.json` is converted and deleted at startup. |
| `host-proxy.bin` | Host Proxy: the port, user name and password other computers use, DPAPI-encrypted. The password reaches the panel only through **Show login to share**. |
| `local-proxy.bin` | Local Proxy: the far PC's Host Proxy address, port, user name and password, and Local Proxy's Direct IPs, DPAPI-encrypted. The password is never sent back to the panel. |
| `proxy-server.bin` | The proxy server's type, address, port, user name, password and Direct IPs, DPAPI-encrypted. The password is never sent back to the panel. |
| `preferences.json` | The last role, route and successful all-program Windows routing choice |
| `split-routes-backup.json` | The Windows proxy settings from before Start. It is used to restore them after Stop or a crash. |
| `web-routes.lock` | Single-instance lock |

`web-routes.url.bin` and `web-routes.url.txt`, which older versions used to
hand the panel link to a second copy, are deleted at startup.

The control panel window keeps its Edge (or Chrome) profile in
`%LOCALAPPDATA%\PairedAppProxy\window\`. It holds no settings of this
program, and you can delete it while the program is closed.

Deleting `main.bin` gives the Host a new identity, and Local then needs a new
pairing code.

## Security model

* **Pairing code.** `PAIR1-` followed by the SHA-256 fingerprint of the
  Host's self-signed P-256 certificate and a 256-bit access token. Anyone who
  has the code can use the Host's Internet connection, so treat it as a
  password.
* **Tunnel.** TLS 1.3 only. Local checks the certificate fingerprint before it
  sends the token or any destination; warm connections are checked before
  they enter the pool. The Host compares the token in constant time.
* **UDP datagram path.** Each association gets its own random 256-bit
  AES-GCM key and session ID over the authenticated TLS connection.
  Packets without a valid tag and repeated counters are dropped. The Host
  answers only authenticated probes, so it can't be used to reflect traffic.
* **Destinations.** The Host resolves hostnames once, keeps only global
  unicast IPv4 addresses that are not its own, and connects to exactly those
  addresses. The same check applies to every UDP datagram. A UDP association
  only accepts replies from addresses it sent to. This stops a client from
  using the Host to reach the Host's LAN, loopback or own services.
* **Local listeners.** Both Local listeners bind to `127.0.0.1` only.
  * The SOCKS5 server (port 1080) requires a username and password (RFC 1929).
    The password is random, kept only in memory, and changes at every launch.
    Its UDP relay port only accepts datagrams from the client that opened it.
  * The HTTP proxy and PAC server (port 18768) look up which process opened
    each connection and refuse it (HTTP 403) unless that process runs as the
    same Windows user (or as LocalSystem).
* **Host Proxy.** The listener is open to the Internet on the chosen
  port, so the login is mandatory and compared in constant time, with a
  one-second delay after a wrong one and a one-minute cutoff for an address
  after 10 wrong ones. A 20-character random password is the real protection
  against guessing; the delay and cutoff only slow it. SOCKS5 and HTTP Basic
  logins travel unencrypted, so anyone on the path can read them. Clients
  reach only public IPv4 destinations, never this PC or its LAN, as with the
  Host. The listener accepts at most 1024 connections, and setup must finish
  within 12 seconds.
* **Local Proxy.** The challenge login keeps the password off the wire and
  authenticates the Host Proxy too. Someone who records a login can still
  try passwords offline against it, so a long random password matters.
  UDP datagrams are encrypted and authenticated with a per-login key;
  while they fall back to the TCP connection they travel unsealed, like the
  TCP traffic. TCP between the PCs is plain SOCKS5, as in Proxy mode: HTTPS
  stays encrypted end to end, but the path can see destinations. The local SOCKS5 listener
  accepts no-login connections only from programs of the same Windows user.
* **Proxy mode.** The connection to the proxy server is plain SOCKS5
  or HTTP. HTTPS stays encrypted end to end. The provider and anyone on the
  path to the proxy can see destinations and unencrypted proxy logins. The
  saved password is DPAPI-encrypted, and the panel only learns whether one is
  saved.
* **Control panel.** The panel listens on `127.0.0.1` at a random port.
  Requests must carry a per-launch secret, the correct `Host` and `Origin`
  headers, and they are served with a strict Content Security Policy. The
  panel window gets the link with the secret on its command line, which
  programs running as the same user can read. The program itself no longer
  writes the link to disk, but the window's Edge profile may keep it in its
  history. The secret changes at every launch, so a stored link is useless
  once the program exits. A second copy finds the running one through its
  hidden tray window and asks it to show the panel.
* **Window left over after a crash.** If the program ended unexpectedly, the
  next launch closes the old panel window, which still shows the dead link,
  and opens a new one.
* **Saved files.** Every file that holds an address or a secret is encrypted
  with DPAPI for the current Windows user. This protects the files against
  other users, copied profiles and offline access to the disk. It doesn't
  protect them from programs that run as the same user.
* **Windows proxy settings.** The program puts back the previous settings
  only if the current ones are still its own.
* **Limits.** The tunnel listeners (the Host's port 8443 and Local's SOCKS5
  port) accept at most 1024 connections at a time each. The HTTP proxy
  accepts at most 128.

## Project layout

```
Open-Proxy.cmd                Launcher: runs runtime\pythonw.exe -I runtime\app.py
README.txt                    End-user setup guide
runtime\
  app.py                      Entry point, single instance, control panel HTTP API, exit-IP check
  window.py                   Control panel window: Edge or Chrome app mode, own profile, bring to front
  tray.py                     Notification-area icon and its menu (Win32 through ctypes)
  split_app.py                SplitProxy: address settings, Route, Windows proxy switching, routed terminal
  proxy.py                    Host/Local/Proxy/Host Proxy/Local Proxy roles, SOCKS5 and HTTP servers, tunnel protocol, warm pool, TCP and UDP relay
  upstream.py                 Proxy and Local Proxy: SOCKS5 and HTTP proxy client (login, challenge login, CONNECT, UDP)
  traffic.py, peer.py         Local policies, socket ownership and private matcher pipes
  native\                     Windows Go source and executable for program selection and matching
  download_panel.py           Starts and controls the authenticated download queue
  download*.ts                HTTPS transfers, local job API and tests
  identity.py                 Certificate generation, DPAPI storage, pairing code format
  routing.py                  Local HTTP proxy (h11) and PAC script generation
  peer.py                     Same-user check for loopback connections
  windows_routes.py           Saves, applies and restores WinINet per-connection proxy settings
  windows_egress.py           Per-socket selection of an existing Astrill route
  tun_helper.py               Refuses adapter requests from older running versions
  tun.py, adapters.py         Legacy protocol and device inventory utilities
  desktop_tunnel.py           Manages the Windows packet router
  packet\                     Desktop router source, route.exe and WinDivert
  tap_device.py               Persistent application-owned TAP device
  tap\                        TAP-Windows6 driver, source archive and license
  sing-box\                   Legacy notices
  panel.html / .css / .js     Control panel UI
  test_*.py, test_panel.js    Tests
  Lib\                        Bundled packages: cryptography, cffi, pycparser, h11
  python*.dll, python314.zip  Embedded CPython 3.14 for Windows x64
```

The desktop launcher has no dependency on the legacy sing-box binary.
The desktop runs packet/route.exe for all-program routing.

### Tunnel protocol (`PAP1`)

After the TLS handshake, Local sends `PAP1` + 32-byte token + one opcode byte,
followed at once by the opcode's request. The Host reads them in order and
replies `Y` (accepted) or `N` (wrong token).

* Opcode `P` is a pairing probe. The Host closes the connection after `Y`.
* Opcode `T` opens a TCP tunnel. The request is a SOCKS5 CONNECT request; the
  Host replies with one SOCKS status byte after `Y`. Data then travels in
  frames: a 2-byte big-endian length followed by up to 32 KiB of payload. A
  zero-length frame signals end of stream in that direction, so half-closed
  TCP connections are preserved.
* Opcode `U` opens a UDP association. Both sides then exchange frames of a
  2-byte length, a SOCKS5 UDP address (type, address, port) and the
  datagram. A zero-length frame ends the association. A Host older than this
  version closes the connection instead of answering, and Local reports
  "Update the Host".
* Opcode `V` opens the same UDP association with a **datagram path**. After
  `Y` the Host sends `1` + an 8-byte session ID + a fresh 32-byte key, or
  `0` when it can't open its UDP port. The Host's UDP port has the TCP
  listener's port number and is bound to the address the tunnel arrived on.
  Each UDP packet is: session ID, 8-byte counter, then AES-256-GCM over a
  kind byte (probe, answer, data) and the same address + datagram as a `U`
  frame. The nonce is a 4-byte direction plus the counter. The session ID is
  the associated data. Receivers drop packets that fail authentication or
  repeat a counter (1024-packet window).

  Local probes at once and every 10 s. It sends data by UDP after the Host
  answers and returns to the `U` frames if answers stop for 35 s. The Host
  replies by UDP while Local's latest datagram arrived by UDP. The Host
  answers probes only from holders of the key, so it can't be used to
  reflect traffic. The TCP connection still bounds the association, and
  closing it ends both paths. A sealed packet is at most 1,400 bytes, so it
  is never IP-fragmented. Datagrams with more than 1,360 bytes of
  application data use the frames instead. A Host without `V` closes the connection. Local then uses `U`
  for 5 minutes before trying `V` again.

## Development and tests

The Windows-specific parts (WinINet, DPAPI, the routed terminal, the Windows
same-user check) only run on Windows. On Linux,
`peer.py` checks the user through `/proc/net/tcp`. On other systems it
accepts every loopback connection. The rest of the code also runs on Linux
and macOS, which is useful for tests.

Control panel test (Node.js):

```
node runtime/test_panel.js
```

Python tests (Python 3.12 or later, with `h11` 0.16 and `cryptography`
installed). Run them from the `runtime` folder:

```
python -m unittest test_address_settings test_panel_cancel test_local_access test_tun test_proxy_server test_routing_choice test_host_proxy_server test_local_proxy
```

* `test_proxy_server` runs Local against a fake SOCKS5 proxy and a fake HTTP
  proxy on loopback: TCP, UDP, wrong passwords, an unreachable proxy, a
  refused test destination, quiet UDP refusal on HTTP, the saved settings
  (the password never reaches the panel), All programs mode through a proxy
  (with Strict routing off), and refusing a proxy on this PC or a UDP relay
  elsewhere in All programs mode.
* `test_local_access` runs a real Host and Local on loopback: the SOCKS5
  password, the same-user check, pipelined and optimistic tunnels, the warm
  pool, UDP round trips and filtering, the byte counts behind the speed
  display, and the message for an older Host. It also covers the UDP datagram
  path: switching to UDP after the Host answers, fallback to the TCP frames
  without a Host UDP port, with UDP blocked, or with a Host from before
  `V`. It checks rejection of tampered, replayed, reflected and wrong-key
  packets.
* `test_host_proxy_server` runs the Host Proxy on loopback. It covers:
  SOCKS5 and HTTP `CONNECT` with the login, plain HTTP forwarding without the
  login header, refusing wrong and missing logins, no-auth and UDP, refusing
  LAN and short hostnames, `400` for malformed requests, the cutoff after
  10 wrong logins (also on connections opened in advance), a client on
  `127.0.0.1` leaving by normal routing, the settings
  validation, save and reload, keeping the password and `host_login`, a
  real start on a chosen port, and a Host start that keeps Local's Per-app
  SOCKS5 route.
* `test_local_proxy` runs a Host Proxy and a Local Proxy on loopback: the
  challenge login (the password never crosses the wire, a wrong one counts
  towards the lockout, a server without the password is detected), the
  plain login for other clients, refusing the plain login after a challenge
  login, UDP to the dialed port, TCP from an app without a login (also when
  it offers both methods) and the same-user check, the HTTP listener, an
  excluded IP going direct, UDP switching to sealed datagrams, the fallback
  to the TCP connection with UDP blocked, an older Host Proxy, and the
  settings and Start notes. It also checks the filters: a site by name under
  "only listed IPs" on the SOCKS5 and HTTP routes, the IP filter passed to
  the All programs router, the refused Program filter and Virtual Ethernet
  there, Check exit IP through the Host Proxy, and the capture rule itself,
  evaluated in Python for listed, unlisted, excluded and DNS packets, with
  the WinDivert size limit. On Windows, `test_desktop_tunnel` also compiles
  and evaluates these rules with the real WinDivert DLL.
* `test_routing_choice` checks the panel's start requests. These include
  Local's All programs route through the packet router with the Host IP
  excluded, TCP only, and the filter rule. They also check Local's per-app
  SOCKS5 route, which starts no router and leaves the Windows proxy alone,
  and that Proxy refuses it.
  When run as root on Linux with `setpriv` available, it also connects as user
  `nobody` to check that another user is refused.
* `test_tun` checks the sing-box configuration and the helper protocol with a
  fake helper (no UAC prompt, no sing-box), including Local's full start in
  All programs mode against a real Host. It also downloads a stand-in release
  archive through a stand-in proxy and checks that a wrong archive or a wrong
  `sing-box.exe` is refused without leaving files behind. It also checks the
  adapter guard with stand-in device lists: this program's own adapter ID
  (as sing-tun derives it), which adapters block Start, which disappeared
  adapters are named, and that a failed device listing blocks Start.
* `test_panel.js` checks the panel's buttons in each state, the speed shown
  from two readings, and compatibility with older panels.

Both commands pass on Linux with Python 3.12. The following command uses the
bundled Windows runtime. It is untested:

```
cd runtime
python.exe -m unittest test_address_settings test_panel_cancel test_local_access test_tun test_proxy_server test_routing_choice test_host_proxy_server test_local_proxy
```

Not covered by automated tests: the WinINet switching, DPAPI encryption, the
Windows same-user lookup, the launcher, the
control panel window (`window.py`) and the tray icon (`tray.py`).

## Known limitations

* **On Local with the HTTP route, LAN and intranet sites do not load in the
  browser.** The PAC script sends every `http(s)` host except loopback and
  the Direct IPs to the Host, and the Host refuses private addresses.
* The Host connects only to public IPv4 destinations. It refuses IPv6 and
  hostnames that contain underscores or have only one label.
* Plain `http://` requests that ask for a protocol upgrade (WebSocket over
  `ws://`) are refused in HTTP mode. `https://` and `wss://` work.
* On Local, Direct-IP rules match only the literal IP. A hostname that
  resolves to that IP is routed through the Host.
* In paired mode, UDP uses the Host's UDP port 8443 only when it is allowed
  and forwarded. Otherwise, and for the first datagrams of each
  association before the Host answers, UDP travels inside the TCP tunnel,
  where packet loss delays games and voice calls. So do datagrams with more
  than 1,360 bytes of data, which would otherwise be IP-fragmented.
* Relayed TCP connections have no idle timeout. UDP associations close after
  5 minutes without datagrams.
* The tunnel port (8443) can only be changed in code.
* **HTTP proxies** carry TCP only, and some allow `CONNECT` only to port 443,
  which breaks plain `http://` sites and other ports through them.
* **Host Proxy** carries UDP only for Local Proxy: other SOCKS5 clients get
  reply 7 for `UDP ASSOCIATE`. Their logins travel unencrypted, it refuses
  IPv6 destinations, and it has no idle timeout for open connections.
* **Local Proxy** needs a Host Proxy of this version for UDP and the
  challenge login. TCP between the PCs is not encrypted beyond what the
  apps do themselves (HTTPS). Its All programs route can filter by IP but
  not by program. Under "only listed IPs", the names it checks are looked
  up with this PC's DNS.
* Host Proxy and Local Proxy have not yet been tested on Windows, through
  Windows Firewall or a router port forward, or between two networks.

See [version.md](version.md) for the version history.


