# Frida Server Manager (`startfrida.ps1`)

> One-shot deployment of a **Frida server** on any Android device/emulator — it fetches the right build for your frida version and device architecture, handles USB & Wi-Fi ADB, verifies the connection, and cleans up when you're done. No manual downloads, no `fuser`, no third-party installs required.

![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-blue) ![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-lightgrey) ![Version](https://img.shields.io/badge/version-3.1-green) ![License](https://img.shields.io/badge/License-MIT-yellow)

---

## What it does

- **Zero-config dependency handling** — on every run it verifies and auto-installs:
  - `adb` — Google platform-tools downloaded to `.\tools\` and added to the session PATH
  - `frida` + `frida-tools` — auto-installed via `pip` when a download is needed
  - `.xz` extraction — native `tar` on Linux; `system32\tar.exe` on Windows, falling back to the official 7-Zip standalone `7zr.exe`, then the OS Python runtime's stdlib `lzma` (no third-party installs)
- **Version-matched server download** — fetches the `frida-server-android-<arch>` build matching your PC's installed frida version directly from the [frida/frida](https://github.com/frida/frida) GitHub releases (or pin any version with `-FridaVersion`)
- **Auto architecture detection** — `arm64` / `arm` / `x86_64` / `x86` from `ro.product.cpu.abi`
- **Multi-device support** — picks your device interactively or via `-Serial`
- **ADB over Wi-Fi** — `-Wifi` enables `adb tcpip` and reconnects over the network; `-PairIp/-PairPort/-PairCode` handles Android 11+ **wireless debugging pairing**
- **Auto Wi-Fi discovery** — when no device is connected: mDNS (`_adb-tls-connect`) → mask-aware ARP sweep → parallel port-5555 probe → `adb connect`
- **SELinux aware** — checks `getenforce`, tries enforcing first, auto-flips to permissive only if the start actually fails (and restores it in cleanup)
- **Real verification** — `adb forward` + live `frida-ps -H 127.0.0.1:<port>` process list
- **Cleanup mode** — `-Cleanup` stops the server, restores SELinux, removes the port forward, optionally deletes the device binary
- **State file** (`frida_state.json`) — remembers the last-used binary/arch for fast re-runs
- **Cross-platform** — Windows PowerShell 5.1+ **and** PowerShell Core on Linux (OS-specific commands selected automatically)

## Requirements

| Dependency | How it's satisfied |
|---|---|
| PowerShell 5.1+ (Windows) or PowerShell Core (Linux) | Your shell |
| `adb` | **Auto-downloaded** (Google platform-tools) if missing |
| Python 3 (recommended) | Needed only to install the PC-side `frida`/`frida-tools` — **auto-installed via pip** |
| Rooted Android device / emulator | `frida-server` needs root on production builds |

Everything else (`.xz` extractor, frida-server binary) is fetched automatically.

## Installation

```powershell
# 1. Clone
git clone https://github.com/<your-username>/frida-server-manager.git
cd frida-server-manager

# 2. (Windows) Allow scripts for this process only — or set your preferred
#    ExecutionPolicy in an elevated shell:
Set-ExecutionPolicy -Scope Process Bypass

# 3. Run
.\startfrida.ps1
```

> Windows may warn about the script being unsigned — that's normal for a repo script. Use the one-liner below to run without touching your global policy:
>
> ```powershell
> powershell -ExecutionPolicy Bypass -File .\startfrida.ps1
> ```

### Linux (PowerShell Core)

```bash
pwsh ./startfrida.ps1          # interactive
pwsh ./startfrida.ps1 -Force   # non-interactive
```

## Usage

```
.\startfrida.ps1 [options]
```

| Option | Description |
|---|---|
| `-DevicePath <path>` | Device directory holding frida-server (default `/data/local/tmp`) |
| `-FridaPort <port>` | frida-server listen port (default `27042`) |
| `-Timeout <sec>` | Seconds to wait for the server to start/verify (default 15) |
| `-Serial <serial>` | adb device serial (required when multiple devices; can be `ip:port` for Wi-Fi) |
| `-FridaVersion <X.Y.Z>` | Pin the frida-server version, e.g. `-FridaVersion 17.9.1` |
| `-Wifi` | Connect the device over Wi-Fi (`adb tcpip` + reconnect) |
| `-WifiPort <port>` | `adb tcpip`/connect port for `-Wifi` (default 5555) |
| `-Force` | Skip all menus; auto-select/download without prompts |
| `-Cleanup` | Stop frida-server, restore SELinux, remove forward, optionally delete the binary |
| `-Permissive` | Force `setenforce 0` before starting (rare locked-down builds) |
| `-NoDownload` | Never download; fail if no suitable binary is on the device |
| `-NoAutoDiscover` | Disable automatic Wi-Fi device discovery |
| `-ConnectIp <ip[:port]>` | Direct-connect to known device IPs (tried before discovery) |
| `-PairIp / -PairPort / -PairCode` | Android 11+ wireless debugging pairing (`adb pair`) |
| `-SkipDeps` | Skip the automatic dependency check/install |
| `-h`, `-Help` | Show full help and exit |

### Examples

```powershell
.\startfrida.ps1                                    # interactive deploy over USB
.\startfrida.ps1 -Force                             # non-interactive, auto-select
.\startfrida.ps1 -FridaVersion 16.2.1 -Force        # pin a specific server build
.\startfrida.ps1 -Wifi                              # switch the device to Wi-Fi ADB
.\startfrida.ps1 -Serial 192.168.1.50:5555 -Force   # connect to a known Wi-Fi endpoint
.\startfrida.ps1 -PairIp 100.0.22.32 -PairPort 37000 -PairCode 123456   # Android 11+ pairing
.\startfrida.ps1 -Cleanup                           # stop and clean up
```

### After it starts

```powershell
adb forward tcp:27042 tcp:27042        # already done automatically
frida-ps -H 127.0.0.1:27042           # live process list (auto-verified by the script)
```

## How it works (flow)

1. Verify/install dependencies (`adb`, xz extractor, PC frida tools)
2. Detect the device: USB → `-Serial` → `-ConnectIp` → Android 11+ pairing → mDNS/ARP Wi-Fi discovery
3. Read device architecture (`ro.product.cpu.abi`) and check root
4. Stop any existing frida-server (toybox-safe kill chain — no `fuser`)
5. Find a server binary on the device, or download the version-matched build and push it
6. Start it (SELinux-aware), forward the port, verify with `frida-ps`

## Troubleshooting

- **`frida-ps` can't connect** — version mismatch between device server and PC tools is the usual cause; align with `pip install frida==<version> frida-tools==<version>` or use `-FridaVersion`
- **Server won't start** — check arch match, `adb shell getenforce`, and `adb shell mount | grep /data/local/tmp` for a `noexec` mount (pick a different `-DevicePath`)
- **Manual test** — `adb shell su -c 'cd /data/local/tmp && ./frida-server-<arch>'`
- **Emulator/ADB mismatch** — if another emulator (MEmu/BlueStacks) ships its own `adb.exe`: `adb kill-server` and re-run with the adb that owns the device

## Security & ethics

This tool is intended for **authorized security testing only** — use it exclusively on devices you own or have explicit permission to test. The authors are not responsible for misuse.

## License

[MIT](LICENSE) © 2026

---

*Made for mobile app security researchers who are tired of downloading frida-server builds by hand.*
