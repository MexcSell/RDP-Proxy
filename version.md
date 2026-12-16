# Version

**Current version: 0.1.0** (2026-12-09)

The source code contains no version string, so this file is the only record of
the version number.

## Unreleased

### Local Proxy: filters in All programs and for sites by name

* **Fixed:** Local Proxy's **All programs** route could not start while
  either traffic filter was set. The IP filter now goes into the WinDivert
  capture rule: "Proxy only listed IPs" captures just the listed public
  ranges (DNS is still resolved through the Host Proxy), and "Exclude listed
  IPs" leaves them on this PC's own connection, like Direct IPs. A rule too
  large for WinDivert is refused at Start with a clear message. The Program
  filter can't work in All programs, because the router sees packets, not
  programs: Start and the panel now say so and point to HTTP or SOCKS5 · per
  app. The IP filter there needs Packet routing, since Virtual Ethernet would
  drop unlisted addresses that Windows sends to its adapter.
* **Fixed:** under "Proxy only listed IPs", Local Proxy's **SOCKS5 · per
  app** and **HTTP** routes sent every app that asks for a site by name
  (browsers, most apps) to this PC's own connection. Local Proxy now looks
  the name up on this PC and sends it through the Host Proxy when its
  address is listed. Other roles are unchanged.
* **Fixed:** with an IP filter, Local Proxy's **Check exit IP** in All
  programs could show this PC's own IP, because the check service wasn't
  captured. It now goes through the local SOCKS5 listener.
* **Added:** Local Proxy's Start note says which traffic the Program and IP
  filters leave on this PC's own connection.

Verification: 159 Python tests and `test_panel.js` pass on Linux with
Python 3.12, including 9 new `test_local_proxy` tests (a site by name on
both routes, the IP filter handed to the router, the refused Program filter
and Virtual Ethernet, Check exit IP, and the capture rule evaluated in
Python). Removing each fix makes its test fail. A new Windows-only test in
`test_desktop_tunnel` compiles and evaluates the rules with the real
WinDivert DLL; it is skipped on Linux. **Not tested:** anything on Windows,
including that test.

### Local Proxy role; Host proxy server renamed Host Proxy

**Update both PCs** to use UDP and the new login: Local Proxy still carries
TCP through the previous Host Proxy, without UDP and with the login sent in
clear, and says so at Start.

* **Added: Local Proxy**, a fifth choice under *This computer*. It uses
  another PC's Host Proxy with Local's routes (HTTP, All programs, SOCKS5 ·
  per app), Direct IPs, the Program and IP filters, Check exit IP and the
  accelerated downloads.
  * **Settings:** **Edit Host Proxy** takes the far PC's address, port,
    user name and password, or the pasted **Show login to share** text, and
    saves them DPAPI-encrypted in `local-proxy.bin`.
  * **No login window:** apps use this PC's listeners, which need no login
    for programs of the same Windows user, including SOCKS5 on
    `127.0.0.1:1080` in this role. A **!** button explains the app setup.
  * **Login:** a private SOCKS5 method (`0x80`) proves the password with
    HMAC over two nonces instead of sending it, and the Host Proxy proves it
    back. It also derives the key for that session's UDP. After it works
    once, the clear login is never offered to that Host Proxy again.
  * **UDP:** a private command (`0x83`) carries app UDP as AES-256-GCM
    datagrams on the Host Proxy's port number, with replay protection, NAT
    keepalives and a 1,400-byte cap, falling back to the TCP control
    connection when UDP is blocked or stops answering. Datagrams go to the
    port that TCP dialed, so router port mappings work. Start notes when UDP
    did not get through.
  * **Speed:** prepared, logged-in SOCKS5 sessions make a new connection
    one round trip; stalled setups are retried once within 20 seconds.
* **Host Proxy** accepts the new login and datagram command next to the
  standard ones. Its UDP port (same number as the TCP port) is opened on
  first use; forward the port for TCP and UDP. Ordinary SOCKS5 clients still
  get reply 7 for `UDP ASSOCIATE`.
* **Changed:** **Host proxy server** is now labelled **Host Proxy** in the
  panel, tray, messages and docs. The internal role stays `server`; the new
  role is `client`. The role choices sit in one row of five, and the Host
  Proxy's share text mentions Local Proxy.

Verification: 149 Python tests and `test_panel.js` pass on Linux with
Python 3.12. They include the new `test_local_proxy` (17 tests: the login
and its downgrade protection, TCP, HTTP and UDP through a Host Proxy on
loopback, the IP filter, datagrams and the TCP fallback, an older Host
Proxy, settings and Start notes) and panel checks for the new role. On a Linux server, a Local Proxy reached real websites
through a Host Proxy with no login on the local SOCKS5 port, and a DNS query
went over the sealed UDP path. **Not tested:** Windows, Windows Firewall,
a router port forward, two different networks, and the five-column role
row in a real window.

### Host proxy server role; Proxy server renamed Proxy

* **Added: Host proxy server**, a fourth choice under *This computer*. It
  makes this PC an ordinary SOCKS5 and HTTP proxy that other people use with
  this PC's IP, a port and a login. They don't need this program.
  * **Settings:** set the port, user name and password under **Edit port and
    login**. **Generate random login** and **Random port** fill them in, and
    first use opens the editor already filled. Random ports are 20000 to
    49151, below the Windows range that Hyper-V and WSL often reserve. The
    settings are saved DPAPI-encrypted in `host-proxy.bin`. A login is
    always required.
  * **Start proxy** listens on `0.0.0.0:<port>`. One port serves SOCKS5
    (username/password, `CONNECT`) and HTTP (`CONNECT` and plain `http://`
    with `Proxy-Authorization: Basic`, which is removed before forwarding).
    Wrong logins are answered after one second. An address that sends 10
    wrong logins within a minute is cut off until that minute has passed,
    including on connections it opened in advance.
    A client on this PC itself (`127.0.0.1`) is sent out by normal routing.
  * **Destinations** follow the Host's rule: public IPv4 only, never this PC
    or its LAN.
  * **Sharing:** **Check exit IP** shows this PC's public IP, and **Show
    login to share** gives the text to send.
  * **Not offered:** TCP only, so SOCKS5 UDP ASSOCIATE gets reply 7, "not
    supported". IPv6 destinations get reply 8, which includes apps that
    resolve names themselves and get an IPv6 address; they need remote DNS
    (`socks5h://` in curl).
* **Changed:** the **Proxy server** role is now labelled **Proxy** in the
  panel, the tray tooltip, messages and the docs. Saved settings keep
  working (the role is still `proxy` internally). The role choices sit in one
  row of four.
* **Fixed:** looking at Host or Host proxy server in the panel no longer
  switches Local's **Per-app SOCKS5** route back to HTTP.

Verification: 132 Python tests and `test_panel.js` pass on Linux with
Python 3.12. They include the new `test_host_proxy_server` (16 tests:
SOCKS5 and HTTP on loopback, logins, the lockout, a client on this PC,
refusals, settings, a real start, Host started with Local's Per-app route)
and panel checks for the new role. With
curl on a Linux server, SOCKS5 (`socks5h://`), HTTP `CONNECT` and plain
HTTP through the proxy reached real websites, and LAN, this-PC and
wrong-login requests were refused. **Not tested:** a client on another network
connecting through Windows Firewall and a router port forward, DPAPI on
Windows, and the four-column role row in a real window.

### Local: All programs through the Host, and UDP over UDP (2026-12-16)

**Update both PCs.** The UDP datagram path needs a Host of this version. An
older Host still works, with UDP inside the TCP tunnel.

* **Fixed: Local's second Route (SOCKS5) did not send traffic through the
  Host.** It only started the local listeners, so every program not set up
  by hand used Local's own connection and IP. The route is now **All
  programs**. It uses the packet router that Proxy server already uses
  (Packet routing with WinDivert, or Virtual Ethernet; administrator rights
  needed) and sends every program's new public IPv4 TCP and UDP connections
  to the Host. The Host IP, LAN addresses and Direct IPs stay outside
  capture, and DNS goes over HTTPS through the Host. Application traffic
  (TCP + UDP, TCP only, UDP only), the Windows routing choice and the
  all-filters rule work as for Proxy server. The HTTP route is unchanged.
* **Added: UDP datagram path between Local and the Host** (new tunnel
  operation `V`). App UDP (games, voice and video calls) travels as
  AES-256-GCM-encrypted UDP packets on the Host's port 8443. Before, it went
  inside the TCP tunnel, where one lost packet holds back the rest. Each
  association gets a fresh key and session ID over the pinned TLS
  connection. The protection covers replays, reflection and tampering.
  Local's keepalive probes, every 10 s, keep NAT mappings open. UDP socket
  buffers are 4 MiB. Sealed packets stay at or under 1,400 bytes so routers
  never fragment them. The path falls back to the TCP frames on its own when
  UDP 8443 is blocked, when answers stop, when a datagram carries more than
  1,360 bytes, or when the Host is older. Start in All programs says so when the Host's UDP
  port does not answer. To use it, allow and forward **UDP 8443** on the
  Host as well as TCP 8443.
* **Added: SOCKS5 · per app**, a third Route on Local (mode `apps`) next to
  HTTP and All programs. It needs no administrator rights and changes nothing
  system-wide. It starts only the listeners, and you set each app to
  `127.0.0.1:1080` with the Show SOCKS5 login (or the HTTP proxy
  `127.0.0.1:18768`). This keeps the per-app use that the SOCKS5 Route
  offered before it became All programs. The choice shows only for Local
  with the packet router and is remembered. Proxy server doesn't offer it and
  refuses the value. The Route choices sit in one row, so the panel still
  fits 700 × 700. The tray tooltip names it "SOCKS5 per app".
* Changed messages: the panel labels Local's second Route **All programs**
  when the packet router is available. The message for an old saved "All
  programs" preference now says that it uses packet routing.
* Unchanged: Proxy server mode (`upstream.py`, `pipe`, `relay_udp_upstream`,
  `desktop_tunnel.py`, `packet/route.exe`). `test_proxy_server` passes
  without changes.

Verification: 116 Python tests and `test_panel.js` pass on Linux with
Python 3.12 (9 skipped as before; `test_download_panel` needs Windows
`ProgramFiles` and was not run). New tests cover Local's All programs start
requests and the datagram path between a real Host and Local on loopback:
the switch to UDP, a 2,000-byte datagram while UDP is active, UDP to a
hostname, fallback without a Host UDP port, with UDP blocked or with a Host
from before `V`, and tampered, replayed, reflected and wrong-key packets.
`test_panel.js` covers the Local All programs and per-app SOCKS5 panel
states and the fallback when Proxy server or an older program is selected.
The one-row Route layout was not viewed in a real window. **Not tested:** anything Windows-only. That includes
WinDivert capture with Local, the Windows Firewall and router forward for
UDP 8443, UDP between two real PCs across the Internet, Astrill-pinned UDP
sockets and any speed measurement of the datagram path.

### Windows proxy routing

* The proxy editor offers HTTP, SOCKS5 and HTTP or SOCKS5. The combined
  option tries HTTP CONNECT first and uses SOCKS5 for a single retry on
  transient connection setup failures.
* All programs supports Packet routing and Virtual Ethernet. The latter
  keeps a dedicated TAP device and uses WinDivert for traffic Windows
  sends to other interfaces. Neither choice edits the Windows route table.

Changes since 0.1.0, not yet given a version number. **Update both PCs**:
All programs mode needs a Host of this version, and the roles were renamed.

**Git history was rewritten** to move `sing-box.exe` into Git LFS: every
commit ID changed (`a0df3ce` → `41f9d70`, `6c2d526` → `831ceab`, `7da3c06`
→ `9b9d772`). A clone that still has the old IDs must be cloned again, or
reset with `git fetch` and `git reset --hard origin/main`; a plain `git pull`
fails or brings the 82 MB file back into the history.

### Changed

* Roles renamed in the control panel and messages: Main computer → **Host**,
  End computer → **Local**. Address labels: **Host IP** and **Direct IP (It
  does not go through the Host IP.)**. Internally the roles keep their names
  (`main`, `end`), so saved settings still work.
* The Host needs no address settings and no longer shows them. It listens on
  all network interfaces, so it also works behind a router with a port
  forward. Each connection leaves from the Host address the tunnel arrived
  on, and the Host refuses destinations that are its own addresses.
* The program remembers the last role and Route and preselects them.
* The control panel is compact: every state fits in a 700 × 700 window
  without scrolling (the optional help section, when opened, may scroll).
* The panel waits up to 10 minutes for **Start** (was 150 seconds), so a
  sing-box download over a slow Host and the administrator prompt both fit.
* The connection counter under the buttons now reads "42 connections" and
  sits in the speed line.
* README.txt no longer claims that MuMu Player needs no setting in All
  programs mode: it explains Strict routing and MuMu's bridge mode instead.
* The panel accepts requests of up to 4096 bytes (was 2048), for the proxy
  settings.

### Protecting other programs' network adapters

Astrill's virtual network adapter was reported to disappear. This program has
no code that deletes adapters; the Wintun library inside sing-box (0.14.1)
deletes every Wintun adapter on the PC that is hidden or disabled, whichever
program owns it, whenever it creates, opens or closes an adapter. Its licence
forbids changing it, so All programs mode now avoids triggering it:

* **Start** lists the network adapters first and is refused, naming the
  adapter, while another program's Wintun adapter is disabled or failed.
* **Stop** and **Exit program** end sing-box instead of asking it to close
  its adapter, so Wintun's close never runs: nothing is deleted at the end,
  and this program's own adapter stays as a hidden device that the next
  Start reuses.
* Any network adapter that disappears during Start or while the mode runs is
  named in the panel. If Windows can't list the adapters, or the check
  fails in any way, Start goes ahead unchecked and says so.

Still open: creating the adapter at Start runs one sweep, which removes other
programs' *hidden* Wintun adapters (they can't be protected).

### Added

* **Control panel window and tray icon.** The panel opens in its own window
  (Edge app mode with a separate profile in
  `%LOCALAPPDATA%\PairedAppProxy\window\`; Chrome if Edge is missing; the
  default browser if neither is found) instead of a browser tab. A
  notification-area icon shows the program runs: green running, amber
  starting, grey stopped, with the role and Route in its tooltip. Clicking
  it opens the window; its menu has **Open control panel** and **Exit
  program**. Closing the window leaves the program in the notification
  area. Exit program, in either place, also removes the icon and closes the
  window. New files: `runtime/window.py`, `runtime/tray.py`.
* A second copy now asks the running one to show its window instead of
  opening the stored panel link, so the program no longer writes the link
  and its secret (`web-routes.url.bin`). The old files are deleted at
  startup. The window's Edge profile may still keep the link in its history;
  the secret changes at every launch.
* A panel window left over from a run that ended unexpectedly is closed at the
  next launch and replaced, so it doesn't show a dead link.
* **Proxy server** as a third choice under *This computer*: Local's traffic
  goes to a SOCKS5 or HTTP proxy (type, address or name, port, user name,
  password) instead of a Host, with its own Direct IP list, both Routes,
  Check exit IP and the speed display. The settings are saved
  DPAPI-encrypted in `proxy-server.bin`; the panel never receives the saved
  password back. UDP works through SOCKS5 proxies that support it. In All
  programs mode, DNS goes over HTTPS through the proxy, and a proxy on this
  PC is refused (it would loop).
* **Strict routing** check box for All programs mode (on by default,
  remembered): sing-box's `strict_route`. Turning it off is meant for
  programs such as MuMu Player that lose their network with it on, at the
  cost of possible DNS and IPv6 leaks.
* **Route** choice on Local: **Edge & Chrome** (the Windows proxy setting, as
  before) or **All programs**: a virtual network adapter (sing-box 1.14.8 with
  Wintun) sends every program's TCP and UDP traffic through the Host. It asks
  for administrator approval at every Start, sends DNS through the Host,
  refuses HTTP/3 so browsers use TCP, and keeps LAN addresses, Direct IPs and
  ping on Local's own connection.
* UDP through the tunnel: SOCKS5 UDP ASSOCIATE on Local and a new `U` tunnel
  operation on the Host, with the same public-address check per datagram.
* Bundled `runtime\sing-box\` (sing-box.exe, 82 MB, GPL-3.0-or-later, with
  LICENSE and NOTICE.txt). The elevated helper only runs the file with the
  pinned SHA-256. The file is stored in Git LFS (`.gitattributes`).
* If `sing-box.exe` is missing or wrong (such as the Git LFS pointer in a
  clone without Git LFS or a GitHub ZIP), All programs mode downloads the
  official 1.14.8 release archive through the Host at Start, instead of
  stopping with "runtime\sing-box\sing-box.exe is not the expected file".
  The archive and `sing-box.exe` must both match pinned SHA-256 values; the
  panel shows the download progress. See *sing-box.exe and Git LFS* in
  [readme.md](readme.md).
* Network speed in the control panel while running: ↓ download and ↑ upload
  through the tunnel in Kbps or Mbps, updated every second, with totals since
  launch. On the Host, ↑ is what it sends to Local.

### Faster

* New connections start in about 1 round trip instead of about 5: a warm
  pool of verified connections to the Host, the token and request sent in one
  write, and optimistic connect. Measured on loopback with a 60 ms relay:
  308 ms → 63 ms to the first reply byte, also after a 10-second pause. See
  *Speed* in [readme.md](readme.md).
* The tunnel listeners accept 1024 connections each instead of 128, for All
  programs mode.
* Download speed is still capped by the Host's upload speed and the distance
  between the PCs, which code can't change.

### Verification

Tested on Linux with Python 3.12, not with the bundled Windows runtime:

* 50 Python tests and the control panel test pass. They include a real Host
  and Local on loopback (TCP, UDP, warm pool, optimistic connect, an older
  Host without UDP, byte counts in both directions), All programs mode with a
  fake elevated helper (including stopping when sing-box exits on its own),
  the sing-box download with a stand-in archive and proxy (good file,
  wrong archive, wrong `sing-box.exe`), the adapter guard with stand-in
  device lists (only fakes: the Windows device listing itself is
  untested), and proxy server mode against fake
  SOCKS5 and HTTP proxies (TCP, UDP, logins, settings, All programs mode).
  The proxy server tests also pass with no network access.
* In Chromium, the proxy server flow was clicked through (save, Start,
  Check exit IP) with no script errors.
* The control panel was rendered with Chromium at 700 × 700 in ten states
  (Local first use, Local editing addresses, Local running in each Route,
  Local stopped with a 700-character start error, Host running with the
  pairing code shown, Local with Strict routing, Proxy server first use,
  editing and running), with simulated traffic in the speed line. None needs
  scrolling.
* The sing-box configuration was written against the 1.14.8 documentation and
  compared with v2rayN's Windows TUN template. It has **not** been run: this
  environment can't run sing-box or Windows.

The sing-box download was run once against the real GitHub release (the
pinned hashes match); its route through Local's HTTP proxy and the Host was
tested with a stand-in proxy.

The control panel window and tray icon were not run either: they use only
Windows (Edge and the Win32 notification-area API). On Linux, the existing
tests still pass, the start and Exit program flow was run once with the
browser stubbed, and the icon's shape was checked as pixels.

Not run: a real SOCKS5 or HTTP proxy server, and anything on Windows, in
particular the UAC prompt, `tun_helper.py` (including ending sing-box
without Wintun's close, and whether the next Start reuses the hidden
adapter), the device listing in `adapters.py`, sing-box with the generated
configuration (including Strict routing off and DNS over HTTPS), the virtual
adapter's routes and DNS, and whether IPv6 and DNS really stay off Local's
own connection.

## 0.1.0 (2026-12-09)

This is the first versioned snapshot of Paired App Proxy. README.txt mentions
an earlier, unversioned build of the program. This version can run on End
while the earlier build keeps running on Main.

### Features

* Main and End roles started from one launcher, `Open-Proxy.cmd`, with a
  browser control panel on `127.0.0.1`. The program preselects the role by
  checking whether this PC owns the main IP.
* TLS 1.3 tunnel on TCP 8443. A self-signed P-256 certificate is pinned
  through a `PAIR1-` pairing code, which also carries a 256-bit access token.
* Main connects only to public IPv4 destinations, and from the main IP.
* End starts a SOCKS5 server (`127.0.0.1:1080`) and an HTTP proxy with PAC
  scripts (`127.0.0.1:18768`). The SOCKS5 server requires a password that
  changes at every launch. The HTTP proxy accepts only programs running as
  the same Windows user.
* **Start** and **Stop** switch the current user's Windows LAN proxy setting
  to the PAC script and back. After a crash, the previous settings are
  restored at the next launch.
* No IP addresses are built in. The user enters the main IP, and optionally
  a list of direct-connection IPv4 addresses that skip the tunnel, in the
  control panel. The panel asks for them on first use, and Start stays
  disabled until the main IP is set.
* **Check exit IP** looks up the tunnel's public address through api.ipify.org.
* **Open routed terminal** opens a Command Prompt with the proxy environment
  variables set. The direct IPs are not put in its environment.
* A PAC endpoint for MuMuPlayer and other Android emulators
  (`http://10.0.2.2:18768/mumu.pac`).
* Saved secrets and addresses, and the control panel link, are encrypted
  with Windows DPAPI.
* Only one copy runs per user. Launching the program again reopens the
  control panel.
* **Cancel start** stops a start that is still connecting.

### Upgrading from the earlier build

The earlier build had the main and direct addresses built in. This version
has none. If a PC never saved addresses through **Edit addresses**, enter
them once after upgrading. Addresses that were already saved in
`addresses.json` are kept: the file is converted to the encrypted
`addresses.bin` and then deleted.

The SOCKS5 port on End (1080) now requires a password that only the program
knows. Any app that was set up by hand to use `127.0.0.1:1080` directly
stops working. Use the Windows proxy setting or the routed terminal instead.

### Bundled components

| Component | Version |
|---|---|
| CPython, embeddable package, Windows x64 | 3.14.10 |
| cryptography | 51.0.0 |
| cffi | 2.1.1 |
| pycparser | 3.12 |
| h11 | 0.16.0 |

### Verification

Tested on Linux, not with the bundled Windows runtime:

* `node runtime/test_panel.js` passes (Node 24).
* `python -m unittest test_address_settings test_panel_cancel test_local_access`
  passes all 12 tests (Python 3.12, h11 0.16.0, current cryptography). The
  tests check that:
  * no addresses are built in, Start is refused and the panel asks for an
    address until one is saved;
  * invalid main addresses such as `0.0.0.0` are rejected;
  * the SOCKS5 server refuses clients with no password, a wrong password or
    the previous launch's password;
  * the HTTP proxy serves this user and refuses another Linux user;
  * plain `addresses.json` is converted and deleted, and an unreadable file
    makes the panel ask for the addresses again;
  * the routed terminal's environment contains no direct IPs.
* A loopback smoke test of Main and End passed. A wrong pairing code was
  rejected, the correct code paired, and Main refused a private destination
  (SOCKS reply code 2).
* An end-to-end loopback test passed through the HTTP helper, the
  password-protected SOCKS5 server and the tunnel. With the correct
  password, the request reached Main. With a wrong one, it was refused on
  End and never reached Main.

Not run in this version: anything on Windows, including the launcher, the
WinINet proxy switching, DPAPI, the routed terminal, the Windows same-user
lookup in `peer.py` and the bundled Python 3.14 runtime. Real Internet
traffic through Main was also not run.

### Known limitations

See *Known limitations* in [readme.md](readme.md). The one users notice most
is that LAN and intranet websites do not load in the browser while End is
started.
