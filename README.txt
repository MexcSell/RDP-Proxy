START / STOP PROXY     Windows 10 or 11, x64

Extract the ZIP and double-click Open-Proxy.cmd. Python is included.
Use the same ZIP on both PCs, and update both: the Host and Local must run
the same version. Exit an older copy first so the new one can use its ports.

Two roles:
  Host    shares its Internet connection. It needs no address settings.
  Local   uses the Host's connection. You enter the Host IP here.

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
   Local. Closing the browser tab leaves the program running. Opening the
   launcher again returns you to the controls. Exit program stops routing
   and the local helpers on that PC.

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
  Stop or Exit program removes the adapter again.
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

  * Designed this way but not yet verified on Windows. On the first run,
    open a DNS leak test and an IPv6 test site to confirm.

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
programs adapter is removed as soon as the program is gone.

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

In All programs mode MuMu needs no setting: its traffic goes through the
Host with everything else.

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

CHANGING ADDRESSES

On Local, stop the proxy and click Edit addresses. Enter the Host IP and add
or remove Direct IP addresses (one per line). Click Save addresses, then
Start proxy. Settings are saved on this computer. Use the pairing code of
that Host. Existing routed terminals keep the old environment; close and
reopen them after a change.
