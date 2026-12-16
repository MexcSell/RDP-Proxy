START / STOP PROXY     Windows 10 or 11, x64

Extract the ZIP and double-click Open-Proxy.cmd. Python is included.
Use the same ZIP on both PCs, and update both: the Host and Local must run
the same version. An active older copy owns the shared ports and launcher
lock. Opening another copy may bring up the older panel. Schedule the
changeover separately if the old version is carrying live traffic.

Five choices under "This computer":
  Host           shares its Internet connection. It needs no address
                 settings.
  Local          uses the Host's connection. You enter the Host IP here.
  Proxy          uses a SOCKS5 or HTTP proxy server instead of a Host. You
                 enter the proxy's address, port, user name and password.
                 See PROXY below.
  Host Proxy     makes this PC an ordinary SOCKS5 and HTTP proxy that other
                 people use with your IP, a port and a login. They don't
                 need this program. See HOST PROXY below.
  Local Proxy    uses another PC's Host Proxy, faster than an ordinary proxy
                 app: games and calls (UDP) go over UDP, and apps on this PC
                 never ask for a login. See LOCAL PROXY below.

FIRST USE

If the panel warns that PairedAppProxy already carries the upstream
connection, the proxy is adding another hop. The warning is read-only.
The app leaves VPN connections under VPN control and keeps adapters installed.

You supply the server addresses. Below, <Host IP> means the Host's
public IPv4 address and <Direct IP> means an address you want Local to reach
over its own connection. You enter both yourself, on Local only.

1. On the Host, choose Host and click Start proxy. Click Show pairing code
   and send the code privately to Local.
2. On Local, choose Local. The address editor opens on first use: enter
   <Host IP>, and any <Direct IP> addresses (one per line, optional).
   Click Save addresses.
3. Choose the Route (see below), paste the pairing code and click Start
   proxy. A previously saved pairing code is picked up automatically.
4. Leave the Host running. From then on, use Start proxy or Stop proxy on
   Local. Closing the control panel window leaves the program running.
   Click its icon in the notification area, or open the launcher again, to
   get the window back. Exit program stops routing and the local helpers
   on that PC.

The Host must be reachable from Local on TCP 8443. Allow inbound TCP 8443 on
the Host from Local's PUBLIC IPv4 only: in Windows Defender Firewall with
Advanced Security, create an inbound Custom TCP rule with local port 8443
and that remote IP under Scope. If a router is in front of the Host, forward
TCP 8443 to the Host. The Host listens on all of its network interfaces.
For faster games, voice calls and other UDP apps, also allow inbound UDP
8443 from the same IP (a second rule, protocol UDP) and forward UDP 8443 on
the router. Without it, UDP still works, inside the slower TCP tunnel.
Local initiates the connection. Ports 1080 and 18768 on Local stay on its
loopback interface. Port 1080 accepts authenticated SOCKS5 clients.
The app password changes at each Start. Port 18768 accepts only programs
running as the same Windows user. Keep both computers awake while using
the connection.

CONTROL PANEL WINDOW AND TRAY ICON

The control panel opens in its own window (Microsoft Edge in app mode, with
no tabs or address bar, kept apart from your browser; Chrome if Edge is
missing). A round icon in the notification area shows the program runs:
  Green   running (hover for the role and Route)
  Amber   starting
  Grey    proxy stopped
Click the icon to open the window. Right-click it for Open control panel
and Exit program. If you can't see it, it is under the ^ arrow on the
taskbar.

ROUTE: CHOOSE ONE ON LOCAL

HTTP
  Switches the current user's Windows proxy setting. Browsers and other
  programs that use it go through the Host; everything else stays on
  Local's own connection. No administrator rights are needed.

  HTTP or HTTPS to an Internet site     Through the Host
  http(s)://<Direct IP> on any port     Direct from Local
  Other URL schemes, SSH, UDP, ping     Local's own connection

ALL PROGRAMS (shown as SOCKS5 in older versions)
  Run Open-Proxy.cmd as administrator. Every program's new public IPv4
  connections, TCP and UDP, go through the Host without per-app settings.
  The Host IP, LAN addresses, Direct IPs, existing connections and the
  RDP ports stay on Local's own connection. DNS queries go over HTTPS
  through the Host. New global IPv6 connections are blocked. Windows
  routes, DNS settings and the Windows proxy setting are left alone.

  Choose Windows routing (Packet routing or Virtual Ethernet) and
  Application traffic (TCP + UDP, TCP only or UDP only); both work as
  described under PROXY. Leave both traffic filters set to All.
  Click Start proxy, then reopen apps so they make fresh connections.
  Check exit IP should show the Host's IP. The Host must run this
  version. Without administrator rights, use the HTTP route.

  Apps can also use the local SOCKS5 server directly (Show SOCKS5 login).
  After Stop the HTTP helper normally goes direct. Block TCP and Require
  Astrill keep the stopped helper blocked.

SOCKS5 · PER APP
  No administrator rights are needed, and nothing changes system-wide.
  Start the proxy, click Show SOCKS5 login, and set each app's SOCKS5
  proxy to 127.0.0.1 port 1080 with that login (it changes at each Start).
  Apps that only take an HTTP proxy can use 127.0.0.1 port 18768 instead.
  Open routed terminal sets this up for command-line tools. Only the apps
  you configure go through the Host; everything else uses Local's own
  connection. UDP from these apps also uses the Host's UDP port 8443 when
  it is open. The program and IP filters apply.

  Both routes leave network adapters under Windows and VPN control. With
  Astrill connected, the proxy uses its interface for destinations Windows
  routes through Astrill.

TCP, UDP AND TRAFFIC FILTERS

  Stop the proxy to edit the filters. Choose Proxy, Direct or Block for
  each protocol. Press ... to choose running programs, then Use selection.
  Select an IP filter and enter literal IPv4 addresses or CIDR ranges.
  Save traffic settings before starting. With Proxy selected, traffic
  outside either filter goes direct. Hostnames do not match IP ranges.
  For All programs (Local or Proxy), leave both filters set to All.
  See PROXY below for the available traffic choices.

  For SOCKS5, start Local or Proxy, then use Show SOCKS5 login.
  Configure the client with 127.0.0.1 port 1080 and the displayed login.
  UDP requires SOCKS5 UDP ASSOCIATE and a compatible upstream or Host.
  An HTTP proxy has no UDP relay.

  Require Astrill VPN blocks upstream connections unless Windows selects
  the Astrill VPN interface. Direct traffic still follows Windows routing.
  Astrill itself manages the VPN session. The separate administrator
  script Ensure-AstrillAdapter.ps1 checks for an existing device before
  creating a missing one with the signed Astrill utility. Use -CheckOnly
  to inspect the inventory. It does not start the VPN or change routes.

  See services/README.md for the optional multi-user download service,
  dashboard, PostgreSQL, Redis and monitoring deployment.

ACCELERATED HTTPS DOWNLOADS

  With a working proxy, expand Accelerated HTTPS downloads. Use a public
  file URL, set priority and optional SHA-256, and click Download. The
  optional limit accepts 64 to 976562 KiB/s or zero for unlimited.
  Open folder shows completed files. Match the job ID to the filename.
  Downloads use Node.js 24 in Program Files and local port 18769.
  If the program filter is on, allow node.exe through the proxy. A
  download cannot use a direct route. Use public URLs because the job
  database stores URLs locally in clear text.
  Exit an older running copy before opening the updated launcher.

On Local, enter the literal IP in the app or URL for a Direct IP rule.
A hostname that resolves to the same IP has its own routing decision.
The Host accepts only public IPv4 destinations.
A separately configured VPN may have its own rules.

For Local's HTTP route, Firefox needs "Use system proxy settings" if you set
a manual proxy before. For curl or other command-line tools, press Open
routed terminal on Local and enter commands in that new Command Prompt.
Pre-existing terminals keep their environments.

STOP AND QUICK CHECK

In Local's HTTP mode or Proxy's Browsers mode, Stop restores the
previous Windows browser proxy setting. Make a fresh request after
switching. If the app closed unexpectedly while running, reopen
Open-Proxy.cmd to restore the saved browser settings.

With Local's HTTP route running, open https://api.ipify.org in Edge or
Chrome. It should show the Host's public exit IP. Check exit IP checks
the tunnel separately. For a direct exception, make a new request to the literal
<Direct IP>. If its server logs are available, they should show Local's
public exit IP. The website must have a valid TLS certificate for an HTTPS
request to that IP to succeed.

SPEED

For a paired Host and Local, download speed through the tunnel is
capped by the Host's UPLOAD speed and by the distance between the two PCs:
a page that Local downloads is uploaded by the Host. A home connection with
20 Mbit/s upload gives Local at most about 20 Mbit/s, whatever this program
does. Commercial VPNs use data-centre servers with far more upload capacity.
To see what limits you, run a speed test on the Host (look at upload) and
ping the Host IP from Local.

UDP (games, voice calls, video calls) between Local and the Host: when UDP
8443 is allowed and forwarded on the Host (see FIRST USE), every datagram
travels as its own encrypted UDP packet, so a lost packet delays only
itself, as with a VPN's UDP mode. Otherwise UDP travels inside the TCP
tunnel, where one lost packet holds back everything behind it. Datagrams
over 1,360 bytes also use the TCP tunnel, so routers never split them. If
the Host's UDP port does not answer, Start in All programs says so; the
connection still works over TCP.

OPTIONAL FOR MUMUPLAYER ON LOCAL

Android uses its own Wi-Fi proxy settings. Start the
program on Local. In MuMu's Android settings, edit the connected Wi-Fi
network, expand Advanced options, then select Proxy Auto-Config and enter
  http://10.0.2.2:18768/mumu.pac
Use this only if your MuMu build exposes that option and 10.0.2.2 reaches
Windows loopback. To check the address, open it in the emulator browser;
it should return a small configuration script. An older global/manual
proxy in Android may take precedence; record it before changing it.

If your instance cannot reach 10.0.2.2, use Android platform-tools with
the instance's own ADB port from MuMu. In the commands below, replace
16384 with the port displayed for that particular instance:
  adb connect 127.0.0.1:16384
  adb -s 127.0.0.1:16384 reverse tcp:18768 tcp:18768
Then use http://127.0.0.1:18768/mumu.pac for Proxy Auto-Config. Reapply
the reverse mapping after an emulator restart if needed.

The Android script keeps the literal exception and other schemes direct.
Ordinary web requests use Local's helper. Start sends them to the Host;
Stop gives those requests Local's own connection. Keep the program open
while that Android Wi-Fi profile is selected. To return the emulator
entirely to its prior configuration, restore its original Wi-Fi proxy
setting before exiting the program. If you used the ADB fallback, remove
the mapping with:
  adb -s 127.0.0.1:16384 reverse --remove tcp:18768
Test using https://api.ipify.org in the emulator. Each app must support the
Android system proxy/PAC for the rule to apply.

References
Chromium proxy support: https://chromium.googlesource.com/chromium/src/+/HEAD/net/docs/proxy.md
Android system proxy: https://developer.android.com/studio/run/emulator-networking-proxy
WinINet connection options: https://learn.microsoft.com/windows/win32/wininet/setting-and-retrieving-internet-options

PROXY

Use this role with a proxy provider. You need the server address, port
and any login the provider supplied. No Host PC or pairing code is needed.

1. Run Open-Proxy.cmd as administrator for All programs. Choose Proxy,
   then Edit proxy. The editor opens automatically on first use.
2. Under Proxy protocol, choose the option your provider supports.

   HTTP             Uses HTTP CONNECT for TCP, including HTTPS. Choose
                    Browsers to use the Windows browser proxy setting
                    or All programs to route eligible public IPv4 traffic.
   SOCKS5           Selects All programs. Supports TCP and, if the server
                    provides a compatible UDP relay, UDP.
   HTTP or SOCKS5   Selects All programs and TCP only. Use this when both
                    protocols work on the same server and port. The app
                    tries HTTP CONNECT first. A timeout, interrupted setup
                    or temporary gateway failure can trigger one SOCKS5
                    retry before application data is sent. Login failures
                    and explicit denials stop the request.

3. Enter the proxy address, port and login. Direct IP entries are optional,
   one IPv4 address per line, and separate from Local's list. Click Save
   proxy. The app saves the server details encrypted for this Windows user.
   Leave Password empty when editing to keep a saved password.
4. For All programs, set the program and IP filters to All. Choose Windows
   routing and Application traffic as described below. Click Start proxy.
   Stop proxy before switching methods. The app remembers the last
   successful choice. Reopen apps to make fresh connections.

Windows routing

  Packet routing (WinDivert) is the default. It uses the signed WinDivert
  driver to capture eligible traffic without a virtual Ethernet adapter.

  Virtual Ethernet (persistent) uses a dedicated TAP-Windows6 adapter.
  Starting this method installs it if missing. Later starts reuse it.
  The adapter handles traffic Windows already sends to it. WinDivert
  handles other eligible traffic. Stop proxy and Exit program both keep
  the adapter installed.

  Neither All programs method rewrites Windows routes, DNS, adapter
  properties or the Windows browser proxy setting. There is no need to
  edit your network settings to switch methods.

Application traffic

  TCP only supports web browsing, HTTPS and Check exit IP. With SOCKS5
  you can also select TCP + UDP or UDP only. UDP requires UDP ASSOCIATE
  and a relay on the proxy server IP. UDP only blocks web browsing and
  Check exit IP. DNS over HTTPS and SOCKS5 control still use TCP.

  All programs handles new public IPv4 connections. The proxy server,
  LAN destinations, Direct IPs, existing TCP connections, RDP ports and
  existing Astrill UDP ports stay outside packet capture. Captured DNS
  queries use HTTPS through the proxy. Unsupported application UDP and
  new global IPv6 TCP and UDP connections are blocked. ICMP follows
  Windows routes. Stop or a router exit ends packet capture.

The proxy provider can see connection destinations. The app sends the
proxy login over the provider's HTTP or SOCKS5 connection without extra
encryption. HTTPS remains encrypted between your app and the website.
Some HTTP proxies accept CONNECT only on port 443, which can prevent plain
HTTP or other services from working.

For automatic startup, the optional --start-proxy argument to runtime/app.py
starts the saved proxy in All programs mode with the remembered Windows
routing choice when launching a new copy.

HOST PROXY

Use this role to let someone far away use this PC's Internet connection
from any app that supports a SOCKS5 or HTTP proxy, or from Local Proxy in
this program.

1. Choose Host Proxy. On first use the editor opens with a random
   port and a random login. Change them if you like: Generate random login
   and Random port make new ones. Click Save port and login.
2. Allow that port inbound: in Windows Defender Firewall with Advanced
   Security, create an inbound rule for the port, for TCP and for UDP,
   ideally limited to the other person's public IP under Scope. If a router
   is in front of this PC, forward the port to it for TCP and UDP. UDP is
   used only by Local Proxy; without it, Local Proxy still works, slower
   for games and calls.
3. Click Start proxy, then Check exit IP: it shows this PC's public IPv4
   address. Click Show login to share and send the address, port, user name
   and password privately. In their app they choose SOCKS5 (or HTTP) and
   enter those four values.

Every connection needs the login. A wrong password is answered after a
one-second delay, and an address that gets the login wrong 10 times in a
minute is cut off for the rest of that minute. A long random password is
what really keeps guessers out. The proxy reaches only public IPv4 Internet
addresses, never this PC or your LAN. It carries TCP: websites, HTTPS and
most apps. Ordinary SOCKS5 apps can't send UDP (some games and voice calls)
through it; Local Proxy can. Sites see this PC's public IP.

SOCKS5 and HTTP proxies send the login without encryption. HTTPS pages stay
encrypted, but anyone on the network path can see the login and which sites
are visited. Generate a new login if it may have leaked, and stop the proxy
when it is not needed. This PC runs one role at a time: while it is a Host
Proxy it is not a Host or Local. Local Proxy of this version never sends
the password: it proves it knows it instead.

If it does not work:
* To test on this PC, use 127.0.0.1 or this PC's LAN IP as the address.
  Many routers do not let a computer inside the LAN reach their own public
  IP.
* If a VPN is on, Check exit IP shows the VPN's address, and others cannot
  connect to it. Turn the VPN off.
* If the router's own WAN address differs from Check exit IP, the Internet
  provider shares one public IP among many customers (carrier-grade NAT).
  Port forwarding cannot work then; ask the provider for a public IP.
* Some apps look up website names themselves and send an IPv6 address,
  which this proxy refuses. Turn on remote DNS in the app (in Firefox:
  Proxy DNS when using SOCKS v5; in curl: socks5h://).

LOCAL PROXY

Use this role on the PC that uses a far PC's Host Proxy. Both PCs need this
version of the program.

1. On the far PC, start Host Proxy and send yourself the text from Show
   login to share.
2. Here, choose Local Proxy. The editor opens: paste that text into the
   first box, and the address, port, user name and password fill in. If the
   address is missing, ask for the far PC's public IP (Check exit IP shows
   it there). Add Direct IPs if some addresses should stay on this PC's own
   connection. Click Save Host Proxy.
3. Choose a Route and click Start proxy:
   HTTP            Windows and browsers use the far PC. Nothing to set.
   All programs    (run as administrator) every program, games and calls
                   included. Nothing to set.
   SOCKS5 per app  no administrator rights. In each app choose SOCKS5,
                   server 127.0.0.1, port 1080, with the user name and
                   password left empty (HTTP only: 127.0.0.1, port 18768).

No login window: the ! button next to Edit Host Proxy explains this. Never
enter the far PC's address, user name or password in Windows or in an app.
A proxy that needs a login is what makes Windows and browsers ask for it.
This program logs in for you, and apps only talk to this program on
127.0.0.1, which needs no login for programs of your Windows user.

Speed and poor connections:
* Games, calls and other UDP go to the far PC as encrypted UDP packets on
  the Host Proxy's port. If UDP is blocked or stops getting through, they
  continue inside the TCP connection and switch back when UDP answers again.
  Start shows a note when UDP did not get through.
* Logged-in connections wait ready, so a new connection costs one round
  trip to the far PC instead of three. A failed connection is retried once
  on a fresh connection; the app is never left waiting more than 20
  seconds.
* Accelerated HTTPS downloads (below the panel) fetch large files over
  several connections at once.

The Program filter and IP filter (under TCP, UDP and traffic filters) work
as with Proxy, with two differences:
- "Proxy only listed IPs" also sends a site through the Host Proxy when you
  ask for it by name and its address is listed. Local Proxy looks the name
  up on this PC to check. Other sites use this PC's own connection.
- All programs applies the IP filter as well. It can't filter by program,
  because Windows hands the router packets, not program names: set Program
  filter to All there, or use HTTP or SOCKS5 per app for a Program filter.
  With the IP filter on, choose Packet routing (not Virtual Ethernet).
Start says which traffic the filters leave on this PC's own connection.
With an IP filter, Check exit IP goes through the Host Proxy directly, so it
shows the far PC's address even when the check site is not listed.

An older Host Proxy still works for websites, but it gets the login
unencrypted and carries no UDP. Start says so; update the far PC. Once the
secure login has worked with a saved Host Proxy, Local Proxy refuses to
send the login unencrypted to that address, so a fake server can't ask for
it. If the far PC really went back to an older version, save the Host Proxy
again under Edit Host Proxy.

CHANGING ADDRESSES

On Local, stop the proxy and click Edit addresses. Enter the Host IP and add
or remove Direct IP addresses (one per line). Click Save addresses, then
Start proxy. Settings are saved on this computer. Use the pairing code of
that Host. Existing routed terminals keep the old environment; close and
reopen them after a change.

HTTPS AND TCP STARTUP

For All programs, the router checks DNS over HTTPS through the saved
proxy before starting capture. If that check fails, normal Windows routing continues.
A stalled proxy handshake can retry once within a shared 20-second budget.
Application requests are never replayed. The program prepares up to three
short-lived SOCKS5 sessions as traffic arrives. Stop closes unused sessions.
An HTTP or SOCKS5 server can still impose delays or deny specific sites.
