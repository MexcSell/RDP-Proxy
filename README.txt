START / STOP PROXY     Windows 10 or 11, x64

Extract the ZIP and double-click Open-Proxy.cmd. Python is included.
Use the same ZIP on both PCs, and update both: the Host and Local must run
the same version. Exit an older copy first so the new one can use its ports.

Three choices under "This computer":
  Host           shares its Internet connection. It needs no address
                 settings.
  Local          uses the Host's connection. You enter the Host IP here.
  Proxy server   uses a SOCKS5 or HTTP proxy server instead of a Host. You
                 enter the proxy's address, port, user name and password.
                 See PROXY SERVER below.

FIRST USE

No addresses are built into the program. Below, <Host IP> means the Host's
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
Local initiates the connection. Ports 1080 and 18768 on Local stay on its
loopback interface. Port 1080 is used only by the program itself, with a
password that changes at every launch. Port 18768 accepts only programs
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

Edge & Chrome
  Switches the current user's Windows proxy setting. Browsers and other
  programs that use it go through the Host; everything else stays on
  Local's own connection. No administrator rights are needed.

  HTTP or HTTPS to an Internet site     Through the Host
  http(s)://<Direct IP> on any port     Direct from Local
  Other URL schemes, SSH, UDP, ping     Local's own connection

All programs
  Every program on Local goes through the Host, including UDP (games, voice
  calls, DNS). Windows shows an administrator prompt at every Start, because
  this mode creates a virtual network adapter (sing-box with Wintun).
  Stop or Exit program turns the mode off. The adapter is never deleted: it
  stays as a hidden device and is used again at the next Start (not yet
  verified on Windows).
  If runtime\sing-box\sing-box.exe is missing or wrong (for example in a
  copy downloaded from GitHub without Git LFS), the first Start downloads
  it (about 32 MB) through the Host and checks it before use.

  TCP and UDP to Internet addresses     Through the Host
  <Direct IP>, the Host IP itself       Local's own connection
  LAN addresses (10.x, 172.16-31.x,
  192.168.x, 169.254.x, 100.64-127.x)   Local's own connection
  Name lookups (DNS)                    Through the Host (to 1.1.1.1) *
  ping                                  Local's own connection
  HTTP/3 (QUIC)                         Refused, so browsers use HTTPS over
                                        TCP, which the tunnel carries better
  IPv6                                  Blocked, so programs use IPv4 *

  * With Strict routing on (the default). Designed this way but not yet
    verified on Windows. On the first run, open a DNS leak test and an IPv6
    test site to confirm.

  Strict routing (a check box under Route, All programs only)
    On:  Windows blocks name lookups that bypass the adapter, and IPv6 is
         blocked, so nothing leaks past the Host. Some programs that run
         their own network engine, such as VirtualBox-based emulators like
         MuMu Player, may lose their network.
    Off: such programs can look up names again, but Windows may send some
         lookups, and all IPv6 traffic, over Local's own connection.
    The choice is remembered.

  Other VPN programs (Astrill and others): this program never deletes a
  network adapter. All programs mode uses the Wintun driver inside
  sing-box, and Wintun deletes other programs' Wintun adapters that are
  disabled or hidden whenever an adapter is created or closed. So:
  - Start checks first. If another program's Wintun adapter is disabled,
    Start is refused and names it. Enable it (Device Manager > Network
    adapters) or connect that VPN, then Start again, or use Edge & Chrome.
  - Stop and Exit program never let Wintun close the adapter, so nothing
    is swept away at the end.
  - If an adapter disappears anyway, the panel names it after Start or
    Stop.
  - Not avoidable: creating the adapter at Start still removes other
    programs' hidden Wintun adapters (ones Device Manager shows only under
    View > Show hidden devices). If that VPN needs it, use Edge & Chrome.
  None of this has been verified on Windows yet.

Enter the literal IP in the app or URL for a Direct IP rule. A hostname that
resolves to the same IP has its own routing decision. The tunnel supports
public IPv4 destinations; the Host refuses LAN addresses on its own side.
A separately configured VPN may have its own rules.

In Edge & Chrome mode, Firefox needs "Use system proxy settings" if you set
a manual proxy before. For curl or other command-line tools, press Open
routed terminal on Local and enter commands in that new Command Prompt.
Pre-existing terminals keep their environments. In All programs mode every
terminal is already routed.

STOP AND QUICK CHECK

Stop restores Local's previous network settings. In Edge & Chrome mode, a
previously configured company proxy or automatic script resumes. Start a new
request after switching. If the program closed unexpectedly while running,
reopen Open-Proxy.cmd: it restores the Windows proxy setting, and an All
programs mode ends as soon as the program is gone (its adapter stays,
hidden, for the next Start).

With Start on, open https://api.ipify.org in Edge or Chrome. It should show
the Host's public exit IP. The Check exit IP button checks the tunnel
separately. For a direct exception, make a new request to the literal
<Direct IP>. If its server logs are available, they should show Local's
public exit IP. The website must have a valid TLS certificate for an HTTPS
request to that IP to succeed.

SPEED

A new connection now starts in about one network round trip between Local
and the Host (it was about five). Download speed through the tunnel is
capped by the Host's UPLOAD speed and by the distance between the two PCs:
a page that Local downloads is uploaded by the Host. A home connection with
20 Mbit/s upload gives Local at most about 20 Mbit/s, whatever this program
does. Commercial VPNs use data-centre servers with far more upload capacity.
To see what limits you, run a speed test on the Host (look at upload) and
ping the Host IP from Local.

OPTIONAL FOR MUMUPLAYER ON LOCAL

In All programs mode MuMu's traffic should go through the Host with
everything else, but this is untested. If MuMu has no network there, turn
Strict routing off (see above; also untested for MuMu). If MuMu shows
Local's own IP, check that MuMu's network bridging is off: in bridge mode
MuMu bypasses Windows routing, and no setting of this program can catch it.

In Edge & Chrome mode, Android uses its own Wi-Fi proxy settings. Start the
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
sing-box (All programs mode): https://github.com/SagerNet/sing-box

PROXY SERVER

Use this instead of a Host when you have a SOCKS5 or HTTP proxy server
(for example from a proxy provider). No Host PC and no pairing code are
needed.

1. Choose Proxy server. The proxy editor opens on first use.
2. Choose the Type (SOCKS5 or HTTP) and enter the proxy's IP or name, its
   Port, and the User name and Password if it needs them. Add any Direct IP
   addresses that should not go through the proxy (one per line,
   optional; this list is separate from Local's). Click Save proxy.
3. Choose the Route and click Start proxy. Start checks that the proxy
   answers and accepts the user name and password.

Settings are saved encrypted on this computer. The password is never shown
again; to keep it, leave the Password field empty when you edit the proxy.
Check exit IP shows the address that websites see.

Things to know:
  * The connection to the proxy is not encrypted by this program (unlike
    the Host tunnel). HTTPS sites stay encrypted end to end, but the proxy
    provider, and anyone on the way to it, can see which sites you visit,
    and an HTTP proxy can read the user name and password.
  * UDP (games, voice calls) only works with a SOCKS5 proxy that supports
    UDP. HTTP proxies carry TCP only. The panel says so after Start.
  * HTTP proxies: all traffic is tunnelled with CONNECT. Some HTTP proxies
    allow CONNECT only to port 443 (HTTPS); then plain http:// sites and
    other ports do not work through them. In All programs mode, name lookups
    use DNS over HTTPS (port 443) so that they work with such proxies.
  * A proxy program running on this same PC (address 127.0.0.1 or one of
    this PC's own addresses) works with Edge & Chrome only. All programs
    mode refuses it, because that program's own traffic would loop back
    into it.

CHANGING ADDRESSES

On Local, stop the proxy and click Edit addresses. Enter the Host IP and add
or remove Direct IP addresses (one per line). Click Save addresses, then
Start proxy. Settings are saved on this computer. Use the pairing code of
that Host. Existing routed terminals keep the old environment; close and
reopen them after a change.
