# Windows amd64 packet router

Use Go 1.27.5 in this directory. Run `go test ./...` and
`go build -trimpath -ldflags="-s -w" -o route.exe .` to rebuild.
Review the binary and update its SHA-256 in desktop_tunnel.py.

The check argument validates the filter without opening the driver.
The real packet path reads a local SOCKS login from stdin.

For offline checks use `go test -run '^Test(ExistingSessions|Tap|Ethernet|Capture)' .`.
These tests use synthetic frames, the filter compiler and a local named pipe.
They do not open a network device or contact a proxy.

In Virtual Ethernet mode the router uses an additional TCP/IP stack for
frames sent to the app's own TAP interface. The WinDivert filter excludes
that interface's IPv4 traffic to avoid duplicate processing. The same
destination and port rules apply to both paths. Neither path writes IP
routes or sets DNS servers, addresses, metrics or adapter bindings.

The driver files, license and corresponding source are in `../tap`.
See [SOURCES.txt](../tap/SOURCES.txt) for versions and checksums.

The bundled WinDivert files are from the x64 directory of the
[2.2.2-A release](https://github.com/basil00/WinDivert/releases/tag/v2.2.2).
See LICENSE and [source](https://github.com/basil00/WinDivert/tree/v2.2.2).
Go module versions and hashes are in go.mod and go.sum.
