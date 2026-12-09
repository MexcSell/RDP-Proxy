# Paired App Proxy

Paired App Proxy sends traffic from one Windows PC (**Local**) out through
another Windows PC's Internet connection (**Host**). The two computers are
linked by a TLS 1.3 tunnel that a one-line pairing code authenticates. The
browser control panel is titled **Start / Stop Proxy**, and
`Open-Proxy.cmd` launches the program.

Python is bundled, so nothing needs to be installed. The same folder runs on
both computers, and both must run the same version.

For step-by-step setup instructions for end users (firewall, MuMuPlayer and
quick checks), see [README.txt](README.txt). This file describes how the
program works, how it is configured, and how to develop it.

## How it works

```
LOCAL PC                                                        HOST PC
────────                                                        ───────
Route "Edge & Chrome"          Route "All programs"
Edge / Chrome / curl           every program (TCP and UDP)
  │ Windows proxy setting        │ virtual adapter (sing-box + Wintun,
  ▼ → PAC script                 │ started elevated by tun_helper.py)
HTTP proxy + PAC  :18768         │
  │                              │
  └──────────────┬───────────────┘
                 ▼
        SOCKS5 127.0.0.1:1080 (password per launch)
                 │  warm, verified connections; TLS 1.3, pinned certificate
                 └─────────────── TCP 8443 ─────────────►  listener 0.0.0.0:8443
                                                                   │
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
  * A SOCKS5 server on port 1080 (TCP CONNECT and UDP ASSOCIATE). Only the
    program itself uses it, with a password that changes at every launch.
  * An HTTP proxy on port 18768 that also serves the PAC scripts. It accepts
    only programs running as the same Windows user.
* **Route** on Local:
  * **Edge & Chrome**: **Start** points the current user's Windows (WinINet)
    LAN proxy setting at `http://127.0.0.1:18768/windows.pac`. **Stop**
    restores the previous setting.
  * **All programs**: **Start** asks for administrator approval and creates
    a virtual network adapter that takes all TCP and UDP traffic into the
    SOCKS5 server. **Stop** removes it. The Windows proxy setting is not
    touched.
* **Speed**: while running, the panel shows ↓ download and ↑ upload speed
  (in Kbps or Mbps, updated every second) and the totals since launch. They
  count the data this PC receives and sends through the tunnel, so a Direct
  IP and other traffic that stays on Local's own connection are not included.
  On the Host, ↑ is what it sends to Local.
* While Local is stopped, the HTTP helper keeps running and sends traffic
  directly. Clients that still point at it, such as an Android emulator,
  keep working, but they use Local's own Internet connection.

### Routing on Local while started

| Traffic | Edge & Chrome | All programs |
|---|---|---|
| `http://` and `https://` to Internet hosts | Host | Host |
| Other TCP (games, mail, SSH, apps without proxy settings) | Local's own connection | Host |
| UDP (voice, games) | Local's own connection | Host |
| DNS lookups | Local's own resolver | Host (TCP to 1.1.1.1)\* |
| HTTP/3 (QUIC) | Local's own connection | Refused, browsers fall back to TCP |
| A Direct IP (literal IP, any port) | Local's own connection | Local's own connection |
| LAN and loopback addresses | Local's own connection | Local's own connection |
| ping | Local's own connection | Local's own connection |
| IPv6 | Local's own connection | Blocked, programs use IPv4\* |

\* As designed in the sing-box configuration (`dns_mode` hijack with
`strict_route`, and an adapter without an IPv6 address). Not yet verified on
Windows: check with a DNS and IPv6 leak test on the first run.

## Speed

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

## Requirements

* Windows 10 or 11, x64, on both computers. **All programs** needs
  administrator approval on Local at every Start.
* Local must be able to reach the Host on TCP 8443. Allow this port inbound
  on the Host, preferably only from Local's public IPv4 address, and forward
  it if a router is in front of the Host.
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

Closing the browser tab leaves the program running. Opening `Open-Proxy.cmd`
again brings back the control panel. **Exit program** stops the proxy and
restores Local's network settings.

For curl and other command-line tools in **Edge & Chrome** mode, click
**Open routed terminal** on Local. The Command Prompt it opens has
`http_proxy`, `https_proxy` and `no_proxy` already set. `no_proxy` lists only
loopback addresses. Requests to Direct IPs go to the local helper, which sends
them out directly. In **All programs** mode every terminal is already routed.

## Configuration

No IP addresses are built into the program. The Host needs none. On Local,
**Start proxy** stays disabled until the Host IP is entered.

| Setting | Default | Where to change it |
|---|---|---|
| Host IP | None, required on Local | Control panel → **Edit addresses** |
| Direct IP | None, optional | Control panel → **Edit addresses** (one per line) |
| Route | Edge & Chrome | Control panel, remembered per PC |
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
| `preferences.json` | The last role and Route (not secret, plain JSON) |
| `split-routes-backup.json` | The Windows proxy settings from before Start. It is used to restore them after Stop or a crash. |
| `web-routes.lock` | Single-instance lock |
| `web-routes.url.bin` | The control panel URL and its secret, DPAPI-encrypted, while the program runs. An older plain `web-routes.url.txt` is deleted at startup. |

Deleting `main.bin` gives the Host a new identity, and Local then needs a new
pairing code. **All programs** mode writes no files: its configuration goes to
the elevated helper over a loopback socket, and sing-box's log stays in the
helper's memory.

## Security model

* **Pairing code.** `PAIR1-` followed by the SHA-256 fingerprint of the
  Host's self-signed P-256 certificate and a 256-bit access token. Anyone who
  has the code can use the Host's Internet connection, so treat it as a
  password.
* **Tunnel.** TLS 1.3 only. Local checks the certificate fingerprint before it
  sends the token or any destination; warm connections are checked before
  they enter the pool. The Host compares the token in constant time.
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
* **All programs mode.** The elevated helper refuses to run any
  `sing-box.exe` whose SHA-256 differs from the bundled 1.14.8 release. A
  missing or different file is replaced only by a download whose archive and
  `sing-box.exe` both match pinned SHA-256 values. It
  receives its configuration only from the program that started it (a
  one-time value on its command line) and puts sing-box in a Windows job
  object, so sing-box ends if the helper ends. If the program exits or
  crashes, the helper stops sing-box, which removes the adapter.
  The program folder is writable by the user, so a program already running
  as that user could change these files; administrator approval is asked at
  every Start.
* **Control panel.** The panel listens on `127.0.0.1` at a random port.
  Requests must carry a per-launch secret, the correct `Host` and `Origin`
  headers, and they are served with a strict Content Security Policy.
* **Saved files.** Every file that holds an address or a secret is encrypted
  with DPAPI for the current Windows user. This protects the files against
  other users, copied profiles and offline access to the disk. It doesn't
  protect them from programs that run as the same user.
* **Windows proxy settings.** The program puts back the previous settings
  only if the current ones are still its own.
* **Limits.** The tunnel listeners (the Host's port 8443 and Local's SOCKS5
  port) accept at most 1024 connections at a time each; in All programs mode
  every TCP flow, UDP association and warm connection counts. The HTTP proxy
  accepts at most 128.

## Project layout

```
Open-Proxy.cmd                Launcher: runs runtime\pythonw.exe -I runtime\app.py
README.txt                    End-user setup guide
runtime\
  app.py                      Entry point, single instance, control panel HTTP API, exit-IP check
  split_app.py                SplitProxy: address settings, Route, Windows proxy switching, routed terminal
  proxy.py                    Host/Local roles, SOCKS5 server, tunnel protocol, warm pool, TCP and UDP relay
  identity.py                 Certificate generation, DPAPI storage, pairing code format
  routing.py                  Local HTTP proxy (h11) and PAC script generation
  peer.py                     Same-user check for loopback connections
  windows_routes.py           Saves, applies and restores WinINet per-connection proxy settings
  tun.py                      All programs mode: sing-box configuration, elevation, helper lifecycle
  tun_helper.py               Elevated helper that runs sing-box
  sing-box\                   sing-box 1.14.8 (GPL-3.0-or-later), LICENSE and NOTICE.txt
  panel.html / .css / .js     Control panel UI
  test_*.py, test_panel.js    Tests
  Lib\                        Bundled packages: cryptography, cffi, pycparser, h11
  python*.dll, python314.zip  Embedded CPython 3.14 for Windows x64
```

`runtime/sing-box/sing-box.exe` is stored with Git LFS. Install Git LFS
(`git lfs install`) before cloning, or run `git lfs pull` after cloning.
Without it the file is a small text pointer. A GitHub "Download ZIP" also
has only the pointer unless the repository's "Include Git LFS objects in
archives" setting is on. In that case the first All programs Start downloads
the official sing-box 1.14.8 release archive (about 32 MB) through the Host,
checks the archive's and `sing-box.exe`'s SHA-256 against the values in
`tun.py`, and installs `sing-box.exe` into `runtime\sing-box`. The panel
shows the progress. If the download fails, the error names the archive to
download by hand.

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

## Development and tests

The Windows-specific parts (WinINet, DPAPI, the routed terminal, the Windows
same-user check, elevation and sing-box) only run on Windows. On Linux,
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
python -m unittest test_address_settings test_panel_cancel test_local_access test_tun
```

* `test_local_access` runs a real Host and Local on loopback: the SOCKS5
  password, the same-user check, pipelined and optimistic tunnels, the warm
  pool, UDP round trips and filtering, and the message for an older Host.
  When run as root on Linux with `setpriv` available, it also connects as user
  `nobody` to check that another user is refused.
* `test_tun` checks the sing-box configuration and the helper protocol with a
  fake helper (no UAC prompt, no sing-box), including Local's full start in
  All programs mode against a real Host.

Both commands pass on Linux with Python 3.12. The following command uses the
bundled Windows runtime. It is untested:

```
cd runtime
python.exe -m unittest test_address_settings test_panel_cancel test_local_access test_tun
```

Not covered by automated tests: the WinINet switching, DPAPI encryption, the
Windows same-user lookup, the UAC prompt, `tun_helper.py`, sing-box itself
and the launcher.

## Known limitations

* **In Edge & Chrome mode, LAN and intranet sites do not load in the
  browser.** The PAC script sends every `http(s)` host except loopback and
  the Direct IPs to the Host, and the Host refuses private addresses. All
  programs mode keeps LAN addresses on Local's own network.
* The Host connects only to public IPv4 destinations. It refuses IPv6 and
  hostnames that contain underscores or have only one label.
* In All programs mode, intranet hostnames that only Local's own DNS server
  knows can't be resolved, because lookups go through the Host.
* Plain `http://` requests that ask for a protocol upgrade (WebSocket over
  `ws://`) are refused in Edge & Chrome mode. `https://` and `wss://` work.
* Direct-IP rules match only the literal IP. A hostname that resolves to that
  IP is routed through the Host.
* UDP travels inside the TCP tunnel. That suits games, voice and DNS, but
  under packet loss it is slower than a UDP-based VPN.
* Relayed TCP connections have no idle timeout. UDP associations close after
  5 minutes without datagrams.
* The tunnel port (8443) can only be changed in code.

See [version.md](version.md) for the version history.
