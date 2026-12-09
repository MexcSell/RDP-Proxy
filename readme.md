# Paired App Proxy

Paired App Proxy sends web traffic from one Windows PC (**End**) out through
another Windows PC's Internet connection (**Main**). The two computers are
linked by a TLS 1.3 tunnel that a one-line pairing code authenticates. The
browser control panel is titled **Start / Stop Proxy**, and
`Open-Proxy.cmd` launches the program.

Python is bundled, so nothing needs to be installed. The same folder runs on
both computers.

For step-by-step setup instructions for end users (firewall, MuMuPlayer and
quick checks), see [README.txt](README.txt). This file describes how the
program works, how it is configured, and how to develop it.

## How it works

```
END PC                                                          MAIN PC
──────                                                          ───────
Edge / Chrome / curl / Android emulator
        │  (Windows proxy setting points to a PAC script)
        ▼
HTTP proxy + PAC server  127.0.0.1:18768
        │                      │
        │ direct IPs,          │ other http:// and https://
        │ loopback,            ▼
        │ other schemes   SOCKS5  127.0.0.1:1080
        ▼                      │
  End PC's normal network      │  TLS 1.3, pinned certificate
                               └──────── TCP 8443 ──────────►  listener <main IP>:8443
                                                                       │
                                                                       ▼
                                                           public IPv4 Internet
                                                           (source = <main IP>)
```

* **Main** listens on `<main IP>:8443`. It accepts only clients that send the
  pairing token. It connects only to public IPv4 destinations and uses
  `<main IP>` as the source address.
* **End** runs two loopback listeners:
  * A SOCKS5 server on port 1080 that forwards every request through the
    tunnel. Only the program itself uses it, with a password that changes at
    every launch.
  * An HTTP proxy on port 18768 that also serves the PAC scripts. It accepts
    only programs running as the same Windows user.
* **Start** on End points the current user's Windows (WinINet) LAN proxy
  setting at `http://127.0.0.1:18768/windows.pac`. **Stop** restores the
  previous setting.
* While End is stopped, the HTTP helper keeps running and sends traffic
  directly. Clients that still point at it, such as an Android emulator,
  keep working, but they use End's own Internet connection.

### Routing on End while started

| Traffic | Route |
|---|---|
| `http://` and `https://` to any other host | Main's Internet connection |
| URL whose host is a configured direct IP (literal IP, any port) | End's normal network |
| `localhost`, `127.0.0.1`, `::1` | Direct |
| Other URL schemes, SSH, UDP, ping, and apps that ignore the Windows proxy | End's normal network |

## Requirements

* Windows 10 or 11, x64, on both computers.
* **Main must own the main IP address on one of its own network interfaces.**
  Main uses this one address for three things: it is the address Main listens
  on, the source address of outbound connections, and the address End dials.
  When the program starts, it tries to bind to the address. If that succeeds,
  it preselects the Main role.

  A Main computer behind ordinary NAT, which only has a private LAN address,
  cannot use its public IP here. A Hyper-V guest that has the public address
  assigned directly does work.
* End must be able to reach Main on TCP 8443. Allow this port inbound on Main,
  and preferably only from End's public IPv4 address.
* Both computers need to stay awake while the connection is in use.

## Quick start

1. On both computers, run `Open-Proxy.cmd`. On first use the panel opens the
   address editor. Enter the main computer's IPv4 address on both, plus any
   direct-connection addresses on End, then click **Save addresses**.
2. On Main, choose **Main computer** and click **Start proxy**. Then click **Show pairing code** and send the code
   privately to End.
3. On End, choose **End computer**, paste the code and
   click **Start proxy**. End saves the code, so later starts can leave the
   field blank.
4. Leave Main running. From then on, use **Start proxy** and **Stop proxy** on
   End.
5. To check the connection, click **Check exit IP** on End, or open
   `https://api.ipify.org` in a new Edge or Chrome tab.

Closing the browser tab leaves the program running. Opening `Open-Proxy.cmd`
again brings back the control panel. **Exit program** stops the proxy and
restores the Windows proxy settings.

For curl and other command-line tools, click **Open routed terminal** on End.
The Command Prompt it opens has `http_proxy`, `https_proxy` and `no_proxy`
already set. `no_proxy` lists only loopback addresses. Requests to direct IPs
go to the local helper, which sends them out directly.

## Configuration

No IP addresses are built into the program. Each PC starts with no
addresses, and **Start proxy** stays disabled until the main address is
entered.

| Setting | Default | Where to change it |
|---|---|---|
| Main IPv4 address | None, required | Control panel → **Edit addresses** (saved per PC) |
| Direct-connection IPv4 addresses | None, optional | Control panel → **Edit addresses** (one per line) |
| Main tunnel port | `8443` | `MAIN_PORT` in `runtime/proxy.py` |
| End SOCKS5 port | `127.0.0.1:1080` | `LOCAL_PORT` in `runtime/proxy.py` |
| End HTTP proxy / PAC port | `127.0.0.1:18768` | `PORT` in `runtime/routing.py` |

Stop the proxy before you edit addresses. Use the same main IP on both
computers.

### Files on each PC

Each PC keeps its state in `%LOCALAPPDATA%\PairedAppProxy\settings\`:

| File | Contents |
|---|---|
| `main.bin` | Main's TLS certificate, private key and access token, encrypted with Windows DPAPI for the current user |
| `end.bin` | The saved pairing code on End, also DPAPI-encrypted |
| `addresses.bin` | The main IP and direct IPs you entered, DPAPI-encrypted. An older plain `addresses.json` is converted and deleted at startup. |
| `split-routes-backup.json` | The Windows proxy settings from before Start. It is used to restore them after Stop or a crash. |
| `web-routes.lock` | Single-instance lock |
| `web-routes.url.bin` | The control panel URL and its secret, DPAPI-encrypted, while the program runs. An older plain `web-routes.url.txt` is deleted at startup. |

Deleting `main.bin` gives Main a new identity, and End then needs a new
pairing code.

## Security model

* **Pairing code.** `PAIR1-` followed by the SHA-256 fingerprint of Main's
  self-signed P-256 certificate and a 256-bit access token. Anyone who has the
  code can use Main's Internet connection, so treat it as a password.
* **Tunnel.** TLS 1.3 only. End checks the certificate fingerprint before it
  sends the token or any destination. Main compares the token in constant
  time.
* **Destinations.** Main resolves hostnames once, keeps only global unicast
  IPv4 addresses (not Main's own), and connects to exactly those addresses.
  This stops a client from using Main to reach Main's LAN or loopback. Only
  TCP CONNECT is supported, and hostnames must be fully qualified.
* **Local listeners.** Both End listeners bind to `127.0.0.1` only.
  * The SOCKS5 server (port 1080) requires a username and password (RFC 1929).
    The password is random, kept only in memory, and changes at every launch,
    so only the program itself can use the tunnel this way.
  * The HTTP proxy and PAC server (port 18768) look up which process opened
    each connection and refuse it (HTTP 403) unless that process runs as the
    same Windows user (or as LocalSystem). Other users on the PC can't use
    the tunnel or read the direct-IP list in the PAC script. Programs that
    run as the same user, including Android apps inside the emulator, are
    accepted.
* **Control panel.** The panel listens on `127.0.0.1` at a random port.
  Requests must carry a per-launch secret, the correct `Host` and `Origin`
  headers, and they are served with a strict Content Security Policy. While
  the program runs, the panel URL and its secret are stored DPAPI-encrypted
  in `web-routes.url.bin` so a second launch can reopen the panel.
* **Saved files.** Every file that holds an address or a secret is encrypted
  with DPAPI for the current Windows user. This protects the files against
  other users, copied profiles and offline access to the disk. It doesn't
  protect them from programs that run as the same user, which can decrypt
  them the same way the program does.
* **Windows proxy settings.** The program puts back the previous settings
  only if the current ones are still its own. Changes you make in Windows
  while the proxy runs are kept.
* **Limits.** Each listener accepts at most 128 connections at a time.

## Project layout

```
Open-Proxy.cmd                Launcher: runs runtime\pythonw.exe -I runtime\app.py
README.txt                    End-user setup guide
runtime\
  app.py                      Entry point, single instance, control panel HTTP API, exit-IP check
  split_app.py                SplitProxy: adds address settings, Windows routing and routed terminal
  proxy.py                    Main/End roles, SOCKS5 server, TLS tunnel protocol and relay
  identity.py                 Certificate generation, DPAPI storage, pairing code format
  routing.py                  End-side HTTP proxy (h11) and PAC script generation
  peer.py                     Same-user check for loopback connections
  windows_routes.py           Saves, applies and restores WinINet per-connection proxy settings
  panel.html / .css / .js     Control panel UI
  test_*.py, test_panel.js    Tests
  Lib\                        Bundled packages: cryptography, cffi, pycparser, h11
  python*.dll, python314.zip  Embedded CPython 3.14 for Windows x64
```

### Tunnel protocol (`PAP1`)

After the TLS handshake, End sends `PAP1` + 32-byte token + one opcode byte.
Main replies `Y` (accepted) or `N` (wrong token).

* Opcode `P` is a pairing probe. Main closes the connection after replying.
* Opcode `T` opens a tunnel. End then sends a SOCKS5 CONNECT request, and
  Main replies with a single SOCKS status byte.

Data then travels in frames: a 2-byte big-endian length followed by up to
32 KiB of payload. A zero-length frame signals end of stream in that
direction, so half-closed TCP connections are preserved.

## Development and tests

The Windows-specific parts (WinINet, DPAPI, the routed terminal, the Windows
same-user check and the message boxes) only run on Windows. On Linux,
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
python -m unittest test_address_settings test_panel_cancel test_local_access
```

When run as root on Linux with `setpriv` available, `test_local_access` also
connects as user `nobody` to check that another user is refused. Otherwise
that test is skipped.

Both commands pass on Linux with Python 3.12. The following command uses the
bundled Windows runtime. It is untested, but `python314._pth` puts `runtime`
and `runtime\Lib` on the import path:

```
cd runtime
python.exe -m unittest test_address_settings test_panel_cancel test_local_access
```

No automated tests cover HTTP forwarding through the proxy, the WinINet
switching, DPAPI encryption or the Windows same-user lookup. DPAPI and the
lookup only exist on Windows, so the Linux run covers neither. The launcher
has no automated test either.

## Known limitations

* **LAN and intranet sites do not load in the browser while End is started.**
  The PAC script sends every `http(s)` host except loopback and the direct IPs
  to Main, and Main refuses private addresses. The browser shows a 502 error.
* Main connects only to public IPv4 destinations. It refuses IPv6, UDP, and
  hostnames that contain underscores or have only one label.
* Plain `http://` requests that ask for a protocol upgrade (WebSocket over
  `ws://`) are refused. `https://` and `wss://` traffic goes through CONNECT
  and works.
* Direct-IP rules match only URLs that contain the literal IP. A hostname
  that resolves to that IP is routed through Main.
* Only the current user's default LAN connection is switched. VPN and dial-up
  entries, apps with their own proxy settings, and terminals opened before
  Start are not affected.
* Relayed connections have no idle timeout.
* The Main port (8443) can only be changed in code.

See [version.md](version.md) for the version history.
