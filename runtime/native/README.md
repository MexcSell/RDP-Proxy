# Windows process matcher

This is a standalone derivative of [the Windows process searcher](https://github.com/SagerNet/sing-box/blob/b5576563db0e9cd475f2140d40c269e99dab0085/common/process/searcher_windows.go) and [the executable path rule](https://github.com/SagerNet/sing-box/blob/b5576563db0e9cd475f2140d40c269e99dab0085/route/rule/rule_item_process_path.go) from the upstream v1.14.8 source tree. See [the license and additional term](../sing-box/LICENSE).

The included Go files are the complete source for `programs.exe`. Build from this folder on 64-bit Windows with the Go standard library. The packaged binary was built using Go 1.27.5.

```powershell
$env:CGO_ENABLED = "0"
go build -trimpath -ldflags="-s -w" -o programs.exe searcher_windows.go rule_item_process_path_windows.go
```

Running without arguments emits the current user's accessible executable paths as a JSON array. In `--filter` mode the controller sends an array of paths once, then one PID per line over inherited pipes. The matcher checks the process owner's Windows SID and compares normalized full paths. It returns true for a match, false for a verified different path and null for unavailable ownership. The controller blocks unknown ownership when a program filter applies. Closing the input pipe exits the worker.

The helper has no network listener or TUN management code. Socket ownership, the configured traffic policy, and the transport remain in the desktop controller.
