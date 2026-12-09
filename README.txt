START / STOP PROXY     Windows 10 or 11, x64

Extract the ZIP and double-click Open-Proxy.cmd. Python is included.
Use the same ZIP on both PCs. If the earlier Paired App Proxy is already
running on Main, leave it running and use this ZIP only on End. Exit the
older end-PC program first so the new one can use its local port.

FIRST USE

No addresses are built into the program. Below, <main IP> means the main
computer's public IPv4 address and <direct IP> means an address you want
the end PC to reach directly. You enter both yourself.

1. On both PCs, the control panel opens the address editor on first use.
   Enter <main IP>, and on End any <direct IP> addresses (one per line,
   optional). Click Save addresses.
2. On the Windows PC that owns <main IP>, choose Main computer and
   click Start proxy. Click Show pairing code and copy it privately to End.
3. On the end PC, choose End computer, paste the code and click Start
   proxy. A previously saved pairing code is picked up automatically.
4. Leave Main running. From then on, use Start proxy or Stop proxy on End.
   Closing the browser tab leaves the program running. Opening the launcher
   again returns you to the controls. Exit program stops both routing and
   the local helpers on that PC.

Main must be reachable from End on TCP 8443. If your earlier paired setup
already connects, its firewall and pairing settings are sufficient. For a new
setup, allow inbound TCP 8443 on Main from the end site's PUBLIC IPv4 only.
In Windows Defender Firewall with Advanced Security, create an inbound Custom
TCP rule with local port 8443 and that remote IP under Scope. The administrator
of a router in front of Main may also need to forward this port to Main.
The end PC initiates the connection. Ports 1080 and 18768 stay on its
loopback interface. Port 1080 is used only by the program itself, with a
password that changes at every launch. Port 18768 accepts only programs
running as the same Windows user, so other users on the end PC cannot use
the connection. Keep both computers awake while using the connection.

WHAT START DOES ON END

  HTTP or HTTPS to an Internet site     Uses the main PC's Internet connection
  http://<direct IP> on any port        Direct from the end PC
  https://<direct IP> on any port       Direct from the end PC
  Other URL schemes and ordinary
  SSH, UDP, ping and other traffic      Use the end PC's normal network path

Enter the literal IP in the messaging app or URL. A hostname that resolves
to the same IP has its own routing decision. A page may also request content
from other hosts. Local loopback stays direct so the controls remain usable.
The tunnel supports public IPv4 destinations. A previously configured VPN,
an app-specific proxy or a separately managed VPN profile has its own rules.

Edge or Chrome on the normal Windows LAN/Wi-Fi connection can use the
Windows system proxy. In Firefox, select "Use system proxy settings" if you
previously set a manual proxy. Apps with independent networking may ignore
the Windows setting. The switch configures the current user's default LAN
connection. It does not intercept arbitrary packets or change the gateway.

For curl or another command-line tool that reads proxy environment variables,
press Open routed terminal on End. Enter commands in that new Command Prompt.
Pre-existing terminals retain their environments. Leave the control program
open for routed terminals. Stop switches this local helper to the end PC's
normal egress. Exit the routed terminal before exiting the program.

STOP AND QUICK CHECK

Stop restores the previous Windows proxy settings. If the end PC previously
used a direct connection, new web requests go directly again. A previously
configured company proxy or automatic script resumes. The program closes the
tunnels it opened. Start a new request after switching. If the program closed
unexpectedly while running, reopen Open-Proxy.cmd to recover its saved settings.

With Start on, open https://api.ipify.org in Edge or Chrome. It should show
<main IP> when that is Main's public exit IP. The Check exit IP button
checks the paired tunnel separately. For a direct exception, make a
new request to the literal <direct IP>. If its server logs are available,
they should show the end site's public exit IP. The website must have a
valid TLS certificate for an HTTPS request to that IP to succeed.

OPTIONAL FOR MUMUPLAYER ON THE END PC

Android has its own Wi-Fi proxy settings. Start the program on End.
In MuMu's Android settings, edit the connected Wi-Fi network, expand
Advanced options, then select Proxy Auto-Config and enter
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
Ordinary web requests use the end PC's local helper. Start sends them to
Main; Stop gives those requests the end PC's normal Internet egress. Keep
the program open while that Android Wi-Fi profile is selected. To return
the emulator entirely to its prior configuration, restore its original Wi-Fi
proxy setting before exiting the program. If you used the ADB fallback, remove
the mapping with:
  adb -s 127.0.0.1:16384 reverse --remove tcp:18768
Test using https://api.ipify.org in the emulator. Each app must support the
Android system proxy/PAC for the rule to apply.

References
Chromium proxy support: https://chromium.googlesource.com/chromium/src/+/HEAD/net/docs/proxy.md
Android system proxy: https://developer.android.com/studio/run/emulator-networking-proxy
WinINet connection options: https://learn.microsoft.com/windows/win32/wininet/setting-and-retrieving-internet-options

CHANGING ADDRESSES

Stop the proxy and click Edit addresses in the control panel. Enter the
main computer IPv4 address and add or remove direct-connection IPv4
addresses (one per line). Click Save addresses, then Start proxy. Settings
are saved on this computer. Set the same main IP on both computers, and
use the pairing code for that main computer. Existing routed terminals
retain the old environment; close and reopen them after a change.
