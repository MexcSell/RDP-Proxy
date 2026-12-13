# Paired App Proxy

Paired App Proxy sends traffic from one Windows PC (**Local**) out through
another Windows PC's Internet connection (**Host**). The two computers are
linked by a TLS 1.3 tunnel that a one-line pairing code authenticates.
`Open-Proxy.cmd` launches the program. Its control panel, titled
**Start / Stop Proxy**, opens in a window of its own, and an icon in the
notification area (the tray) shows that the program is running.

Instead of a Host, Local can also use a SOCKS5 or HTTP proxy server, such as
one from a proxy provider (**Proxy server** in the panel). See
[Proxy server mode](#proxy-server-mode).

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
* **Strict routing** (All programs only, on by default): sing-box's
  `strict_route`. On, Windows blocks DNS outside the adapter and IPv6 is
  unreachable, so nothing leaks past the Host. Off, VirtualBox-based
  programs such as MuMu Player can resolve names again, but DNS and IPv6 may
  use Local's own connection. The choice is remembered.
* **Speed**: while running, the panel shows ↓ download and ↑ upload speed
  through the tunnel (see [Speed](#speed)).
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

\* With **Strict routing** on, as designed in the sing-box configuration
(`dns_mode` hijack with `strict_route`, and an adapter without an IPv6
address). Not yet verified on Windows: check with a DNS and IPv6 leak test on
the first run. With it off, Windows may send some lookups, and all IPv6
traffic, over Local's own connection.

### Proxy server mode

Choosing **Proxy server** makes Local send its traffic to a SOCKS5 or HTTP
proxy instead of the Host. Everything else works as on Local: both Routes,
Direct IPs (a separate list), **Check exit IP**, the speed display and the
routed terminal. Local's SOCKS5 server stays the single entry point: each
connection it accepts is forwarded to the proxy server.

| | SOCKS5 proxy | HTTP proxy |
|---|---|---|
| TCP | SOCKS5 CONNECT, hostnames resolved by the proxy | `CONNECT host:port`, also for plain `http://` |
| Login | RFC 1929 username and password, or none | `Proxy-Authorization: Basic`, or none |
| UDP | SOCKS5 UDP ASSOCIATE, if the proxy supports it | Not possible: the panel says so after Start |
| DNS in All programs | DNS over HTTPS to 1.1.1.1, through the proxy | Same (port 443, which HTTP proxies usually allow) |

**Start** resolves the proxy's name once, then opens one test connection
(to 1.1.1.1:443) to check that the proxy answers and accepts the login. Only
a failure of the proxy itself stops Start; a proxy that refuses that test
destination still starts. After Start, a refusal of the proxy itself
(unreachable, login rejected) is shown in the panel, while a refused
destination only fails that connection.

In All programs mode, the proxy's addresses are kept off the virtual
adapter. A proxy on this PC (loopback or one of its own addresses) is
refused there, because its own traffic would loop back into it, and so is
a SOCKS5 UDP relay at an address other than the proxy's.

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

* Windows 10 or 11, x64, on both computers. **All programs** needs
  administrator approval on Local at every Start.
* Local must be able to reach the Host on TCP 8443. Allow this port inbound
  on the Host, preferably only from Local's public IPv4 address, and forward
  it if a router is in front of the Host.
* Both computers need to stay awake while the connection is in use.
* If `runtime\sing-box\sing-box.exe` is missing (see
  [sing-box.exe and Git LFS](#sing-boxexe-and-git-lfs)), the Host must be able to reach
  `github.com` on the first All programs Start.

## Quick start

1. On the Host, run `Open-Proxy.cmd`, choose **Host** and click
   **Start proxy**. Then click **Show pairing code** and send the code
   privately to Local.
2. On Local, run `Open-Proxy.cmd` and choose **Local**. On first use the panel
   opens the address editor. Enter the **Host IP**, plus any **Direct IP**
   addresses, then click **Save addresses**.
3. Choose the **Route**, paste the code and click **Start proxy**. Local saves
   the code, so later starts can leave the field blank. For **All programs**,
   leave **Strict routing** on unless a program such as MuMu Player has no
   network.
4. Leave the Host running. From then on, use **Start proxy** and
   **Stop proxy** on Local.
5. To check the connection, click **Check exit IP** on Local, or open
   `https://api.ipify.org` in a new Edge or Chrome tab.

To use a proxy server instead of a Host, choose **Proxy server**, enter its
type, address, port, user name and password under **Edit proxy**, click
**Save proxy**, choose the **Route** and click **Start proxy**.

For curl and other command-line tools in **Edge & Chrome** mode, click
**Open routed terminal** on Local. The Command Prompt it opens has
`http_proxy`, `https_proxy` and `no_proxy` already set. `no_proxy` lists only
loopback addresses. Requests to Direct IPs go to the local helper, which sends
them out directly. In **All programs** mode every terminal is already routed.

### Control panel window and tray icon

The control panel opens in its own window, without tabs or an address bar.
Windows has no built-in way for the bundled Python to show HTML, so the window
is Microsoft Edge in app mode, with its own profile, kept apart from your
browser. If Edge is missing, Chrome is used. Without either, the panel opens
in the default browser as before.

While the program runs, a round icon sits in the notification area:

| Icon colour | Meaning |
|---|---|
| Green | Running. The tooltip names the role and Route, e.g. *Running as Local · All programs* |
| Amber | Starting |
| Grey | Proxy stopped (the program and its local helpers still run) |

* Click the icon (or choose **Open control panel** from its right-click menu)
  to open the window or bring it to the front.
* Closing the window leaves the program running in the notification area.
  Running `Open-Proxy.cmd` again also brings the window back.
* **Exit program**, in the panel or in the icon's right-click menu, stops the
  proxy, restores Local's network settings, removes the icon and closes the
  window.

If Windows hides new icons, it is under the **^** arrow on the taskbar.
Drag it onto the taskbar to keep it visible.

If the icon can't be created, the program runs without it. Closing the
window then leaves no way back into the panel: running `Open-Proxy.cmd` again
only reports that the program is already running.

## Configuration

No IP addresses are built into the program. The Host needs none. On Local,
**Start proxy** stays disabled until the Host IP is entered.

| Setting | Default | Where to change it |
|---|---|---|
| Host IP | None, required on Local | Control panel → **Edit addresses** |
| Direct IP | None, optional | Control panel → **Edit addresses** (one per line) |
| Route | Edge & Chrome | Control panel, remembered per PC |
| Strict routing (All programs) | On | Control panel, remembered per PC |
| Proxy server: type, address, port, user name, password, Direct IP | None | Control panel → **Proxy server** → **Edit proxy** |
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
| `proxy-server.bin` | The proxy server's type, address, port, user name, password and Direct IPs, DPAPI-encrypted. The password is never sent back to the panel. |
| `preferences.json` | The last role, Route and Strict routing choice (not secret, plain JSON) |
| `split-routes-backup.json` | The Windows proxy settings from before Start. It is used to restore them after Stop or a crash. |
| `web-routes.lock` | Single-instance lock |

`web-routes.url.bin` and `web-routes.url.txt`, which older versions used to
hand the panel link to a second copy, are deleted at startup.

The control panel window keeps its Edge (or Chrome) profile in
`%LOCALAPPDATA%\PairedAppProxy\window\`. It holds no settings of this
program, and you can delete it while the program is closed.

Deleting `main.bin` gives the Host a new identity, and Local then needs a new
pairing code. **All programs** mode writes no settings files: its
configuration goes to the elevated helper over a loopback socket, and
sing-box's log stays in the helper's memory. The only file it may write is
`runtime\sing-box\sing-box.exe` itself, when that file has to be downloaded.
The download uses two temporary files in the same folder,
`sing-box-download.zip.part` and `sing-box.exe.part`, which are deleted
afterwards.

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
  crashes, the helper ends sing-box. The adapter is never deleted (see
  *Other programs' network adapters* below).
  The program folder is writable by the user, so a program already running
  as that user could change these files; administrator approval is asked at
  every Start.
* **Proxy server mode.** The connection to the proxy server is plain SOCKS5
  or HTTP, as those protocols are: this program does not encrypt it. HTTPS
  sites stay encrypted end to end, but the proxy and anyone on the path to it
  can see the destinations, and an HTTP proxy's Basic login can be read. The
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
  port) accept at most 1024 connections at a time each; in All programs mode
  every TCP flow, UDP association and warm connection counts. The HTTP proxy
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
  proxy.py                    Host/Local/Proxy server roles, SOCKS5 server, tunnel protocol, warm pool, TCP and UDP relay
  upstream.py                 Proxy server mode: SOCKS5 and HTTP proxy client (login, CONNECT, UDP ASSOCIATE)
  identity.py                 Certificate generation, DPAPI storage, pairing code format
  routing.py                  Local HTTP proxy (h11) and PAC script generation
  peer.py                     Same-user check for loopback connections
  windows_routes.py           Saves, applies and restores WinINet per-connection proxy settings
  tun.py                      All programs mode: sing-box configuration, elevation, helper lifecycle
  tun_helper.py               Elevated helper that runs sing-box and ends it without deleting adapters
  adapters.py                 Lists Windows network adapters; guards other programs' Wintun adapters
  sing-box\                   sing-box 1.14.8 (GPL-3.0-or-later, Git LFS), LICENSE and NOTICE.txt
  panel.html / .css / .js     Control panel UI
  test_*.py, test_panel.js    Tests
  Lib\                        Bundled packages: cryptography, cffi, pycparser, h11
  python*.dll, python314.zip  Embedded CPython 3.14 for Windows x64
```

### sing-box.exe and Git LFS

`runtime/sing-box/sing-box.exe` (82 MB) is stored with Git LFS. These copies
contain only a 133-byte text pointer in its place:

* a Git clone made without Git LFS (fix: install Git LFS, then run
  `git lfs pull`);
* a GitHub "Download ZIP", unless the repository's "Include Git LFS objects
  in archives" setting is on.

Such a copy still works. At the first **All programs** Start, Local:

1. downloads the official sing-box 1.14.8 release archive (about 32 MB) from
   GitHub through its own HTTP proxy, so the download leaves from the Host.
   The panel shows the progress, and **Cancel start** stops it;
2. checks the archive's SHA-256 (`RELEASE_SHA256` in `tun.py`), extracts
   `sing-box.exe` and checks its SHA-256 (`SING_BOX_SHA256`);
3. puts the file in `runtime\sing-box` and continues with the
   administrator prompt.

If either check or the download fails, nothing is installed and the error
names the archive to download by hand. Start waits up to 10 minutes in total,
for a slow Host.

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
python -m unittest test_address_settings test_panel_cancel test_local_access test_tun test_proxy_server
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
  display, and the message for an older Host.
  When run as root on Linux with `setpriv` available, it also connects as user
  `nobody` to check that another user is refused.
* `test_tun` checks the sing-box configuration and the helper protocol with a
  fake helper (no UAC prompt, no sing-box), including Local's full start in
  All programs mode against a real Host. It also downloads a stand-in release
  archive through a stand-in proxy and checks that a wrong archive or a wrong
  `sing-box.exe` is refused without leaving files behind. It also checks the
  adapter guard with stand-in device lists: this program's own adapter ID
  (as sing-tun derives it), which adapters block Start, which disappeared
  adapters are named, and that a failed device listing lets Start go on.
* `test_panel.js` checks the panel's buttons in each state, the speed shown
  from two readings, and the download progress message.

Both commands pass on Linux with Python 3.12. The following command uses the
bundled Windows runtime. It is untested:

```
cd runtime
python.exe -m unittest test_address_settings test_panel_cancel test_local_access test_tun test_proxy_server
```

Not covered by automated tests: the WinINet switching, DPAPI encryption, the
Windows same-user lookup, the UAC prompt, `tun_helper.py`, the Windows device
listing in `adapters.py`, sing-box itself,
the sing-box download from GitHub through a real Host, the launcher, the
control panel window (`window.py`) and the tray icon (`tray.py`).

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
* **Other programs' network adapters.** This program deletes no network
  adapter. sing-box embeds Wintun 0.14.1 (`wintun.dll`), and Wintun's source
  shows that every time it creates, opens or closes an adapter, it deletes
  every Wintun adapter on the PC that is hidden (not present) or present
  with a problem such as *disabled*, whichever program it belongs to.
  Wintun's licence forbids changing the library, so the program works
  around it:
  * **Start** first lists the network adapters (`adapters.py`). If another
    program's Wintun adapter is present but disabled or failed, Start is
    refused with its name: enable it or connect its VPN, or use Edge &
    Chrome. Hidden leftovers can't be protected and don't block Start.
  * **Stop and Exit** end sing-box instead of asking it to stop, so Wintun's
    close (which deletes this program's adapter and sweeps the others) never
    runs. Windows removes the adapter's routes; the adapter stays as a hidden
    device that the next Start reuses.
  * Adapters that disappear anyway (any type, not only Wintun) are named in
    the panel after Start or Stop.

  Still open: Start itself creates the adapter, which triggers one sweep;
  hidden Wintun adapters of other programs are lost then. None of this has
  been run on Windows.
* **HTTP proxies** carry TCP only, and some allow `CONNECT` only to port 443,
  which breaks plain `http://` sites and other ports through them.
* **Proxy server mode with All programs** refuses a proxy program running on
  this PC; use Edge & Chrome for one.

See [version.md](version.md) for the version history.
