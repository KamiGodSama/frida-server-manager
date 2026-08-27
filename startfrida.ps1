<#
.SYNOPSIS
    Advanced Frida Server Deployment Script (v3.1)
.DESCRIPTION
    Deploys, starts, and verifies Frida server on Android devices.
    - No frida-server on device? Downloads the build matching your PC's frida version + device arch.
    - No frida on PC? Installs frida + frida-tools via pip automatically.
    - No more `fuser` (not available in toybox) - portable kill logic instead.
    - Auto-selects real frida binaries only (never offers `free`/logs again).
    - Auto port-forward + live verification via frida-ps.
    - Multi-device support, ADB over Wi-Fi mode, version pinning, cleanup mode.
.NOTES
    Requires: ADB in PATH. Runs on Windows PowerShell 5.1+ and PowerShell Core
    on Linux (OS-specific commands are selected automatically).
    .xz extraction is native: GNU tar on Linux; system32 tar.exe on Windows
    (falls back to the OS Python runtime's stdlib lzma on Windows builds whose
    tar.exe lacks working xz - no third-party installs required).
    Run .\startfrida.ps1 -h for full usage.
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    [string]$DevicePath   = "/data/local/tmp",   # device dir that holds frida-server
    [int]   $FridaPort    = 27042,               # frida-server listen port
    [int]   $Timeout      = 15,                  # seconds to wait for the server to come up
    [string]$Serial       = "",                  # adb device serial (needed when multiple devices)
    [string]$FridaVersion = "",                  # pin frida-server version, e.g. 17.9.1 (overrides PC version)
    [int]   $WifiPort     = 5555,                # adb tcpip/connect port for -Wifi
    [switch]$Wifi,                               # connect the device over Wi-Fi (adb tcpip + connect)
    [switch]$Force,                              # skip menus; auto-select/download without prompts
    [switch]$Cleanup,                            # stop frida-server, restore SELinux, remove binary
    [switch]$Permissive,                         # opt-in: setenforce 0 before starting (rare locked-down builds)
    [switch]$NoDownload,                         # never download; fail if nothing suitable is found
    [switch]$NoAutoDiscover,                     # disable automatic Wi-Fi device discovery
    [string[]]$ConnectIp = @(),                  # direct-connect: ip[:port] targets tried before discovery
    [string]$PairIp = "",                        # Android 11+ wireless debugging: adb pair <ip>
    [int]   $PairPort = 0,                       # adb pair port (shown on the device screen)
    [string]$PairCode = "",                      # adb pair 6-digit code (shown on the device screen)
    [switch]$SkipDeps,                           # skip the automatic dependency check/install
    [Alias('h')]
    [switch]$Help                                # show usage and exit
)

#region Config
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$Host.UI.RawUI.WindowTitle = "Frida Server Manager v3.1"
$Script:StateFile = Join-Path $PSScriptRoot "frida_state.json"   # remembers last-used binary/arch
$Script:WasPermissive = $false
# Neutralize the PS5.1 NativeCommandError noise for adb stderr
if ($PSVersionTable.PSVersion.Major -ge 7) { $PSNativeCommandUseErrorActionPreference = $false }

# OS detection - native commands differ per platform
$Script:IsWindows = $true
$Script:IsLinux = $false
if ($PSVersionTable.PSEdition -eq "Core") {
    try {
        $Script:IsWindows = [System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform([System.Runtime.InteropServices.OSPlatform]::Windows)
        $Script:IsLinux   = [System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform([System.Runtime.InteropServices.OSPlatform]::Linux)
    } catch { }
} else {
    $Script:IsWindows = ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT)
    $Script:IsLinux = $false
}
#endregion

#region Helper Functions
function Write-Banner {
    Write-Host "`n================================`n  Frida Server Manager v3.1`n================================" -ForegroundColor Cyan
}

function Write-Status {
    param([string]$Message, [string]$Type = "Info")
    $color = @{ Info = "Cyan"; Success = "Green"; Warning = "Yellow"; Error = "Red" }[$Type]
    $symbol = @{ Info = "[*]"; Success = "[+]"; Warning = "[!]"; Error = "[-]" }[$Type]
    Write-Host "$symbol $Message" -ForegroundColor $color
}

function Show-Usage {
    Write-Host @'
================================
  Frida Server Manager v3.1
================================

USAGE:
    .\startfrida.ps1 [options]

OPTIONS:
    -DevicePath <path>    Device directory holding frida-server.
                          Default: /data/local/tmp
    -FridaPort <port>     frida-server listen port.
                          Default: 27042
    -Timeout <sec>        Seconds to wait for the server to start / verify.
                          Default: 15
    -Serial <serial>      adb device serial (required when multiple devices).
                          Can also be an ip:port when using -Wifi.
    -FridaVersion <X.Y.Z> Pin the frida-server version to download/use,
                          e.g. -FridaVersion 17.9.1
    -Wifi                 Connect the device over Wi-Fi instead of USB.
                          Requires a one-time USB connection to enable
                          'adb tcpip'. Disconnect USB afterwards and
                          keep using the same ip:port via -Serial.
    -WifiPort <port>      adb tcpip/connect port for -Wifi. Default: 5555
    -Force                Skip all menus and auto-select the recommended
                          binary.
    -Cleanup              Stop frida-server, restore SELinux to enforcing
                          (only if -Permissive was used), remove the adb
                          forward, optionally delete the device binary.
    -Permissive           Force SELinux to permissive BEFORE starting.
                          Normally NOT needed: the script checks getenforce,
                          tries enforcing first, and auto-flips to permissive
                          only if the start actually fails.
    -NoDownload           Never download. Fail if no suitable binary exists
                          on the device.
    -NoAutoDiscover       Disable the automatic Wi-Fi discovery that runs
                          when no device is connected (mDNS + ARP sweep +
                          port 5555 probe + adb connect).
    -ConnectIp <ip[:port]>
                          Direct-connect to known device IPs (any routable
                          address - e.g. -ConnectIp 100.0.22.32 or
                          100.0.22.32:41023). Tried before auto-discovery.
    -PairIp/-PairPort/-PairCode
                          Android 11+ wireless debugging pairing:
                          -PairIp 100.0.22.32 -PairPort 37000 -PairCode 123456
                          (port + code shown in Developer options >
                          Wireless debugging on the device).
    -SkipDeps             Skip the automatic dependency check/install.
    -h, -Help             Show this help and exit.

DEPENDENCIES (auto-verified and auto-installed on every run):
    adb        missing? -> Google platform-tools downloaded to .\tools\ and
                          added to the session PATH
    xz support Linux: GNU tar (native). Windows: system32 tar, else the
                          official 7-Zip standalone 7zr.exe (downloaded to
                          .\tools\), else the OS Python runtime (stdlib lzma)
    frida      missing? -> pip install frida frida-tools (auto)

EXAMPLES:
    .\startfrida.ps1                              # interactive deploy over USB
    .\startfrida.ps1 -Force                       # non-interactive, auto-select
    .\startfrida.ps1 -FridaVersion 16.2.1 -Force  # pin a specific server build
    .\startfrida.ps1 -Wifi                        # switch the device to Wi-Fi adb
    .\startfrida.ps1 -Serial 192.168.1.50:5555 -Force
    .\startfrida.ps1 -Cleanup                     # stop and clean up

AFTER START:
    adb forward tcp:<port> tcp:<port>
    frida-ps -H 127.0.0.1:<port>
'@
}

function Invoke-Adb {
    # adb wrapper: always captures output, never throws NativeCommandError,
    # coerces every output object (including ErrorRecords) to strings, and
    # enforces a HOST-side timeout so a dead/sleeping emulator can never
    # hang the script (the device-side `timeout` only guards su prompts).
    param([string[]]$AdbArgs, [int]$HostTimeoutSec = 25)
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $adbExe = (Get-Command adb -ErrorAction SilentlyContinue).Source
        if (-not $adbExe) { return @("adb not found on this PC") }
        $full = @()
        # avoid double "-s" when the caller already passed its own target
        if ($Serial -and $AdbArgs.Count -gt 0 -and $AdbArgs[0] -ne "-s") { $full += @("-s", $Serial) }
        $full += $AdbArgs
        $quoted = @()
        foreach ($a in $full) {
            if ($a -match '[\s"]') { $quoted += '"' + ($a -replace '"', '\"') + '"' }
            else { $quoted += $a }
        }
        $tmpOut = [System.IO.Path]::GetTempFileName()
        $tmpErr = [System.IO.Path]::GetTempFileName()
        $p = Start-Process -FilePath $adbExe -ArgumentList ($quoted -join " ") -NoNewWindow -PassThru -RedirectStandardOutput $tmpOut -RedirectStandardError $tmpErr
        $timedOut = $false
        if (-not $p.WaitForExit($HostTimeoutSec * 1000)) {
            try { $p.Kill() } catch { }
            $timedOut = $true
        }
        $out = @()
        if (Test-Path $tmpOut) { $out += Get-Content $tmpOut -ErrorAction SilentlyContinue }
        if (Test-Path $tmpErr) { $out += Get-Content $tmpErr -ErrorAction SilentlyContinue }
        Remove-Item $tmpOut, $tmpErr -Force -ErrorAction SilentlyContinue
        if ($timedOut) { return @("ERROR: adb timed out after ${HostTimeoutSec}s - device unresponsive? (wake the emulator)") }
        return @($out | ForEach-Object { [string]$_ })
    } finally {
        $ErrorActionPreference = $old
    }
}

function Invoke-AdbShell {
    # adb shell wrapper with a timeout so `su` prompts can never hang the script.
    # Single quotes inside $Command are POSIX-escaped so the su/sh -c wrapper survives.
    # Falls back to a no-timeout call on devices whose toybox lacks `timeout`.
    param([string]$Command, [bool]$AsRoot = $false, [int]$TimeoutSec = 10)
    $safe = $Command.Replace("'", "'\''")
    if ($AsRoot) { $wrapped = "timeout $TimeoutSec su -c '$safe'" }
    else         { $wrapped = "timeout $TimeoutSec sh -c '$safe'" }
    $res = Invoke-Adb -AdbArgs @("shell", $wrapped)
    if (($res -join " ") -match "timeout: (not found|inaccessible)") {
        # device lacks `timeout` - retry without it
        if ($AsRoot) { $plain = "su -c '$safe'" }
        else         { $plain = "sh -c '$safe'" }
        $res = Invoke-Adb -AdbArgs @("shell", $plain)
    }
    return $res
}

function Save-State {
    param([string]$Key, [string]$Value)
    $state = @{}
    if (Test-Path $Script:StateFile) {
        try { $state = Get-Content $Script:StateFile -Raw | ConvertFrom-Json -AsHashtable } catch { $state = @{} }
    }
    $state[$Key] = $Value
    try { $state | ConvertTo-Json | Set-Content $Script:StateFile } catch { }
}

function Get-State {
    param([string]$Key)
    if (-not (Test-Path $Script:StateFile)) { return $null }
    try {
        $state = Get-Content $Script:StateFile -Raw | ConvertFrom-Json -AsHashtable
        if ($state.ContainsKey($Key)) { return $state[$Key] }
    } catch { }
    return $null
}
#endregion

#region Dependency Manager
$Script:ToolsDir = Join-Path $PSScriptRoot "tools"

function Add-SessionPath {
    param([string]$Dir)
    if (-not (Test-Path $Dir)) { New-Item -ItemType Directory -Force -Path $Dir | Out-Null }
    if ($env:PATH -notlike "*$Dir*") {
        $env:PATH = "$Dir;$env:PATH"
        Write-Status "Added to session PATH: $Dir" "Info"
    }
}

function Install-AdbTools {
    $osName = if ($Script:IsLinux) { "linux" } else { "windows" }
    $zip = Join-Path $Script:ToolsDir "platform-tools.zip"
    Write-Status "adb missing - downloading Google platform-tools ($osName)..." "Warning"
    try {
        Invoke-WebRequest -Uri "https://dl.google.com/android/repository/platform-tools-latest-$osName.zip" -OutFile $zip -UseBasicParsing -TimeoutSec 300
        Expand-Archive -Path $zip -DestinationPath $Script:ToolsDir -Force
        $dest = Join-Path $Script:ToolsDir "platform-tools"
        $adbExe = Join-Path $dest $(if ($Script:IsLinux) { "adb" } else { "adb.exe" })
        if (-not (Test-Path $adbExe)) {
            Write-Status "platform-tools download did not contain adb" "Error"
            return $false
        }
        if ($Script:IsLinux) { sh -c "chmod +x `"$adbExe`"" | Out-Null }
        Add-SessionPath $dest
        Write-Status "adb installed: $adbExe" "Success"
        return $true
    } catch {
        Write-Status "platform-tools download failed: $_" "Error"
        return $false
    }
}

function Install-XzTool {
    if (-not $Script:IsWindows) {
        Write-Status "No xz extractor on this Linux box - install xz-utils: sudo apt install xz-utils" "Error"
        return $false
    }
    $xzTool = Join-Path $Script:ToolsDir "7zr.exe"
    if (Test-Path $xzTool) {
        Add-SessionPath $Script:ToolsDir
        return $true
    }
    Write-Status "Downloading the official 7-Zip standalone extractor (7zr.exe)..." "Info"
    try {
        Invoke-WebRequest -Uri "https://www.7-zip.org/a/7zr.exe" -OutFile $xzTool -UseBasicParsing -TimeoutSec 120
    } catch {
        Write-Status "7zr.exe download failed: $_" "Error"
        return $false
    }
    if (-not (Test-Path $xzTool) -or (Get-Item $xzTool).Length -lt 100000) {
        Write-Status "7zr.exe download looks invalid (size: $((Get-Item $xzTool).Length))" "Error"
        return $false
    }
    Add-SessionPath $Script:ToolsDir
    Write-Status "7zr.exe ready: $xzTool" "Success"
    return $true
}

function Assert-Dependencies {
    Write-Status "Verifying dependencies..." "Info"
    $ok = $true

    # 1. adb
    if (Get-Command adb -ErrorAction SilentlyContinue) {
        Write-Status "adb: $((Get-Command adb).Source)" "Success"
    } else {
        if (-not (Install-AdbTools)) { $ok = $false }
    }

    # 2. xz extractor
    $py = $null
    foreach ($cand in @("python", "py")) { if (Get-Command $cand -ErrorAction SilentlyContinue) { $py = $cand; break } }
    if ($Script:IsLinux) {
        if (Get-Command tar -ErrorAction SilentlyContinue) { Write-Status "extractor: GNU tar (native xz)" "Success" }
        elseif ($py) { Write-Status "extractor: python lzma" "Success" }
        else {
            Write-Status "no extractor available - run: sudo apt install xz-utils" "Error"
            $ok = $false
        }
    } else {
        if ($py) {
            Write-Status "extractor: python lzma available" "Success"
        } elseif (Install-XzTool) {
            Write-Status "extractor: 7zr.exe (auto-downloaded)" "Success"
        } else {
            $ok = $false
        }
    }

    # 3. PC frida tools (auto-installed via pip later when needed)
    $pcVer = Get-PcFridaVersion
    if ($pcVer) { Write-Status "frida tools: $pcVer" "Success" }
    else { Write-Status "PC frida tools missing - will auto-install via pip if a download is needed" "Warning" }

    if (-not $ok) {
        Write-Status "Dependency check failed - resolve the errors above and re-run" "Error"
        return $false
    }
    Write-Status "All dependencies ready" "Success"
    return $true
}
#endregion

#region PC-side Frida Tooling
function Get-PcFridaVersion {
    $v = (Get-Command frida -ErrorAction SilentlyContinue)
    if ($v) {
        $out = (& frida --version 2>&1 | Select-Object -First 1)
        if ($out -match "^\s*(\d+\.\d+\.\d+)\s*$") { return $Matches[1] }
    }
    return $null
}

function Install-PcFridaTools {
    Write-Status "frida not found on this PC - installing frida + frida-tools..." "Warning"
    $python = $null
    foreach ($cand in @("python", "py")) {
        if (Get-Command $cand -ErrorAction SilentlyContinue) { $python = $cand; break }
    }
    if (-not $python) {
        Write-Status "No Python found on this PC. Install Python 3 first (python.org), then re-run." "Error"
        return $false
    }
    try {
        & $python -m pip install --upgrade pip 2>&1 | Out-Null
        & $python -m pip install --upgrade frida frida-tools 2>&1 | Select-Object -Last 3 | ForEach-Object { Write-Host "    $_" -ForegroundColor Gray }
    } catch {
        Write-Status "pip install failed: $_" "Error"
        return $false
    }
    if (Get-PcFridaVersion) {
        Write-Status "frida tools installed: $(Get-PcFridaVersion)" "Success"
        return $true
    }
    Write-Status "Install reported success but `frida` is still not on PATH. Check your Python Scripts dir." "Error"
    return $false
}
#endregion

#region Frida-server Download
function Get-FridaReleaseInfo {
    # returns hashtable: Tag, Assets (array of name+url)
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/frida/frida/releases/latest" -UseBasicParsing -TimeoutSec 30
        $assets = @($rel.assets | ForEach-Object { @{ name = $_.name; url = $_.browser_download_url } })
        return @{ Tag = $rel.tag_name; Assets = $assets }
    } catch {
        Write-Status "Could not reach GitHub API: $_" "Error"
        return $null
    }
}

function ConvertTo-FridaArch {
    param([string]$Abi)
    switch -Regex ($Abi.Trim().ToLower()) {
        "^arm64"           { return "arm64" }
        "^armeabi"         { return "arm" }
        "^armv7"           { return "arm" }
        "^armv8l"          { return "arm" }
        "^x86_64|^amd64"   { return "x86_64" }
        "^x86|^i686|^i386" { return "x86" }
        default            { return $null }
    }
}

function Download-FridaServer {
    param([string]$Arch, [string]$PinVersion = "")

    $pcVer = Get-PcFridaVersion
    $targetVer = $pcVer

    if ($PinVersion) {
        if ($PinVersion -notmatch "^\d+\.\d+\.\d+$") {
            Write-Status "Invalid -FridaVersion format: '$PinVersion' (expected X.Y.Z, e.g. 17.9.1)" "Error"
            return $null
        }
        $targetVer = $PinVersion
        if ($pcVer -and $pcVer -ne $PinVersion) {
            Write-Status "Pinned server $PinVersion differs from PC tools $pcVer - expect a version mismatch (pip install frida==$PinVersion frida-tools==$PinVersion to align)" "Warning"
        } elseif (-not $pcVer) {
            Write-Status "No frida tools on this PC - only downloading the server binary (install PC tools later to use it)" "Warning"
        }
    }

    if (-not $targetVer) {
        if (-not (Install-PcFridaTools)) { return $null }
        $targetVer = Get-PcFridaVersion
        if (-not $targetVer) { return $null }
    }

    # Prefer the exact target version; fall back to latest with a warning.
    $rel = $null
    foreach ($tag in @($targetVer, "v$targetVer")) {
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/frida/frida/releases/tags/$tag" -UseBasicParsing -TimeoutSec 20
            if ($rel) { break }
        } catch { $rel = $null }
    }
    $warnMismatch = $false
    if (-not $rel) {
        $info = Get-FridaReleaseInfo
        if (-not $info) { return $null }
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/frida/frida/releases/tags/$($info.Tag)" -UseBasicParsing -TimeoutSec 20
        } catch {
            Write-Status "Could not fetch release $($info.Tag): $_" "Error"
            return $null
        }
        $warnMismatch = $true
    }
    $tag = $rel.tag_name.TrimStart('v')
    $asset = $rel.assets | Where-Object {
        $_.name -eq "frida-server-$tag-android-$Arch.xz" -or
        $_.name -match "^frida-server-$([regex]::Escape($tag))-android-$Arch\.xz$"
    } | Select-Object -First 1
    if (-not $asset) {
        Write-Status "No frida-server asset for arch '$Arch' in release '$tag'" "Error"
        return $null
    }
    if ($warnMismatch) {
        Write-Status "Requested version $targetVer is not on GitHub - using latest $tag instead (pip install frida==$tag frida-tools==$tag to align)" "Warning"
    }

    $work = Join-Path $env:TEMP "frida-dl"
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    $xzPath = Join-Path $work $asset.name
    $binPath = $xzPath -replace "\.xz$", ""
    Write-Status "Downloading $($asset.name) ..." "Info"
    try {
        # native .NET downloader - no curl dependency on any platform
        Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $xzPath -UseBasicParsing -TimeoutSec 180
    } catch {
        Write-Status "Download failed: $_" "Error"
        return $null
    }
    if (-not (Test-Path $xzPath) -or (Get-Item $xzPath).Length -eq 0) {
        Write-Status "Download produced no file" "Error"
        return $null
    }
    # Integrity gate: a real .xz starts with FD 37 7A 58 5A 00
    # (this catches corporate-proxy HTML pages saved with HTTP 200)
    $magicBytes = [System.IO.File]::ReadAllBytes($xzPath)
    if ($magicBytes.Length -lt 6 -or ($magicBytes[0..5] -join ",") -ne "253,55,122,88,90,0") {
        Write-Status "Downloaded file is not a valid .xz archive (proxy/HTML response?). Size: $($magicBytes.Length) bytes" "Error"
        return $null
    }
    Write-Status "Extracting..." "Info"
    $extracted = $false
    # every native extractor call is EAP-wrapped: an expected tar failure must
    # never kill the script before the fallback ladder can run
    $oldEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        if ($Script:IsLinux) {
            # GNU tar on Linux always supports xz - fully native
            $null = tar -xf $xzPath -C $work 2>&1
            $extracted = Test-Path $binPath
        } else {
            # Windows: system32 bsdtar first (native - supports xz on builds where
            # liblzma is functional); on broken builds fall back to the OS Python
            # runtime (stdlib lzma - no third-party installs required)
            $null = & "$env:SystemRoot\System32\tar.exe" -xf $xzPath -C $work 2>&1
            $extracted = Test-Path $binPath
            if (-not $extracted) {
                # 7zr.exe (official 7-Zip standalone, auto-downloaded by the
                # dependency manager) - handles .xz natively
                $sevenzr = Join-Path $Script:ToolsDir "7zr.exe"
                if (Test-Path $sevenzr) {
                    Write-Status "Windows tar.exe failed - extracting with 7zr.exe..." "Warning"
                    $null = & $sevenzr x $xzPath "-o$work" -y 2>&1
                    $extracted = Test-Path $binPath
                }
            }
            if (-not $extracted) {
                Write-Status "Windows tar.exe cannot read .xz on this build - using the OS Python runtime (stdlib lzma)..." "Warning"
                $python = $null
                foreach ($cand in @("python", "py")) {
                    if (Get-Command $cand -ErrorAction SilentlyContinue) { $python = $cand; break }
                }
                if ($python) {
                    $null = & $python -c "import lzma,sys;open(sys.argv[2],'wb').write(lzma.open(sys.argv[1],'rb').read())" $xzPath $binPath 2>&1
                    $extracted = Test-Path $binPath
                }
            }
        }
    } finally {
        $ErrorActionPreference = $oldEap
    }
    if (-not $extracted) {
        Write-Status "Extraction failed. Windows ships no working native .xz tool on this build - install Python (python.org) or 7-Zip (winget install 7zip.7zip), then re-run." "Error"
        return $null
    }
    # Final integrity gate: extracted file must be an ELF binary
    $elfBytes = [System.IO.File]::ReadAllBytes($binPath)
    if ($elfBytes.Length -lt 4 -or ($elfBytes[0..3] -join ",") -ne "127,69,76,70") {
        Write-Status "Extracted file is not a valid ELF binary" "Error"
        return $null
    }
    Write-Status "Ready: $binPath" "Success"
    return @{ LocalPath = $binPath; DeviceName = ($asset.name -replace "\.xz$", ""); Version = $tag }
}
#endregion

#region Device Layer
function Get-AdbDevices {
    # Returns a real array (comma prevents single-element unrolling, which
    # would turn $devs[0] into the first CHARACTER of the serial).
    $out = Invoke-Adb -AdbArgs @("devices")
    $devs = @()
    foreach ($line in $out) {
        if ($line -match "^\s*(\S+)\s+device\s*$") { $devs += $Matches[1] }
    }
    return , @($devs)
}

function Test-ADBConnection {
    $devs = Get-AdbDevices
    if ($devs.Count -eq 0) {
        # Distinguish "no adb" from "device unauthorized"
        $raw = (Invoke-Adb -AdbArgs @("devices")) -join "`n"
        if ($raw -match "doesn't match|version.*match") {
            Write-Status "adb server/client version mismatch - an emulator (MEmu/BlueStacks) is using its own adb.exe" "Error"
            Write-Host "  Fix: adb kill-server  (then re-run with the adb that owns the device)" -ForegroundColor Gray
        } elseif ($raw -match "unauthorized") {
            Write-Status "Device connected but UNAUTHORIZED - accept the USB debugging prompt on the device" "Error"
        } elseif (-not (Get-Command adb -ErrorAction SilentlyContinue)) {
            Write-Status "adb not found on this PC - install platform-tools and add it to PATH" "Error"
        } else {
            Write-Status "No device/emulator connected" "Error"
            Write-Host "  - Enable USB debugging / authorize the prompt on the device" -ForegroundColor Gray
            Write-Host "  - Check: adb devices" -ForegroundColor Gray
        }
        return $false
    }
    if ($devs.Count -gt 1 -and -not $Serial) {
        if ($Force) {
            # autonomous mode: no menu - take the first device
            $Script:Serial = $devs[0]
            Write-Status "Multiple devices - using first (autonomous): $($devs[0])" "Info"
        } else {
            Write-Status "Multiple devices detected:" "Warning"
            for ($i = 0; $i -lt $devs.Count; $i++) { Write-Host "  $($i+1). $($devs[$i])" -ForegroundColor Gray }
            do {
                $sel = Read-Host "Select device (1-$($devs.Count))"
                if ([int]::TryParse($sel, [ref]$null)) {
                    $idx = [int]$sel - 1
                    if ($idx -ge 0 -and $idx -lt $devs.Count) { $Script:Serial = $devs[$idx]; break }
                }
            } while ($true)
        }
    } elseif ($devs.Count -eq 1) {
        if (-not $Serial -or $devs -contains $Serial) {
            $Script:Serial = $devs[0]
        } else {
            Write-Status "Requested serial $Serial is not connected - using $($devs[0]) instead" "Warning"
            $Script:Serial = $devs[0]
        }
    }
    Write-Status "Device connected: $Script:Serial" "Success"
    return $true
}

function Connect-AdbWifi {
    param([string]$DeviceSerial, [int]$Port)

    # If the serial is already an ip:port, it is already a Wi-Fi session - nothing to do.
    if ($DeviceSerial -match "^\d+\.\d+\.\d+\.\d+:\d+$") {
        Write-Status "Serial is already a Wi-Fi endpoint: $DeviceSerial" "Info"
        return $true
    }

    Write-Status "Enabling ADB over Wi-Fi (adb tcpip $Port)..." "Info"
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $null = & adb -s $DeviceSerial tcpip $Port 2>&1
    $ErrorActionPreference = $old
    Start-Sleep -Seconds 2

    # Device IP: dhcp prop first (most reliable), then ip route, then ip addr
    $ip = ([string]((Invoke-Adb -AdbArgs @("-s", $DeviceSerial, "shell", "getprop dhcp.wlan0.ipaddress")) -join "")).Trim()
    if (-not $ip -or $ip -match "adb|error|not found") {
        $route = (Invoke-Adb -AdbArgs @("-s", $DeviceSerial, "shell", "ip route")) -join " "
        if ($route -match "src\s+([\d.]+)") { $ip = $Matches[1] }
    }
    if (-not $ip) {
        $addr = (Invoke-Adb -AdbArgs @("-s", $DeviceSerial, "shell", "ip -4 addr show wlan0 2>/dev/null || ip -4 addr show eth0 2>/dev/null")) -join " "
        if ($addr -match "inet\s+([\d.]+)") { $ip = $Matches[1] }
    }
    if (-not $ip) {
        Write-Status "Could not determine the device Wi-Fi IP. Get it from Settings > About phone > IP address, then run: adb connect <ip>:$Port" "Error"
        return $false
    }

    if ($ip -match "^10\.0\.2\.") {
        Write-Status "Detected QEMU NAT address ($ip) - this is typical for emulators (MEmu/AVD). adb connect to it will only work in bridged network mode; check the emulator's network settings." "Warning"
    }

    Write-Status "Device Wi-Fi IP: $ip (connecting on port $Port)..." "Info"
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $null = & adb connect "${ip}:$Port" 2>&1
    $ErrorActionPreference = $old
    Start-Sleep -Seconds 2

    $devs = Get-AdbDevices
    if ($devs -contains "${ip}:$Port") {
        $Script:Serial = "${ip}:$Port"
        Write-Status "Connected over Wi-Fi: $Script:Serial (USB can be unplugged now)" "Success"
        return $true
    }
    Write-Status "adb connect did not register the device - check firewall, port $Port and that the device is on the same network" "Warning"
    return $false
}

function Get-LocalSubnetInfo {
    if ($Script:IsLinux) {
        # Linux: parse `ip -o -4 addr show` for the first non-loopback interface
        try {
            $ipOut = (ip -o -4 addr show 2>$null | ForEach-Object { [string]$_ }) -join "`n"
            foreach ($m in [regex]::Matches($ipOut, "inet\s+([\d.]+)/(\d+)\s+")) {
                $ip = $m.Groups[1].Value
                $cidr = [int]$m.Groups[2].Value
                if ($ip -like "127.*" -or $ip -like "169.254.*") { continue }
                # cidr -> dotted mask
                $octets = @()
                for ($i = 0; $i -lt 4; $i++) {
                    $bits = [Math]::Max(0, [Math]::Min(8, $cidr - ($i * 8)))
                    $octets += (256 - [Math]::Pow(2, (8 - $bits))) % 256
                }
                return @{ Ip = $ip; Mask = ($octets -join ".") }
            }
        } catch { }
        return $null
    }
    # Windows: first adapter with an IP + default gateway (skips APIPA/VPN-only ifaces)
    try {
        $ad = Get-WmiObject Win32_NetworkAdapterConfiguration -ErrorAction SilentlyContinue |
              Where-Object { $_.IPAddress -and $_.DefaultIPGateway -and ($_.IPAddress[0] -notlike "169.254.*") } |
              Select-Object -First 1
        if ($ad) { return @{ Ip = $ad.IPAddress[0]; Mask = $ad.IPSubnet[0] } }
    } catch { }
    return $null
}

function Sweep-SubnetArp {
    param([string]$Ip, [string]$Mask)
    # Sweep every /24 inside the local subnet (mask-aware), capped at 8 ranges
    # (full /21). Wider masks sweep only the 8 /24s around the host.
    $ipb = [int[]]($Ip -split '\.')
    $mb  = [int[]]($Mask -split '\.')
    $bits = 0
    foreach ($o in $mb) { $bits += [Convert]::ToString($o, 2).PadLeft(8, '0').ToCharArray() | Where-Object { $_ -eq '1' } | Measure-Object | Select-Object -ExpandProperty Count }
    $rangeCount = [Math]::Pow(2, [Math]::Max(0, 24 - $bits))
    if ($rangeCount -gt 8) {
        $rangeCount = 8
        Write-Status "Subnet wider than /21 - sweeping only 8 /24 ranges around the host" "Warning"
    }
    $startC = [Math]::Max(0, [Math]::Min(255, $ipb[2] - [int]($rangeCount / 2)))
    $bases = @()
    for ($r = 0; $r -lt $rangeCount; $r++) {
        $c = $startC + $r
        if ($c -le 255) { $bases += "$($ipb[0]).$($ipb[1]).$c" }
    }

    # Fast sweep: parallel pings per range, then read the neighbour table
    if ($Script:IsWindows) {
        foreach ($base in $bases) {
            cmd.exe /c "for /L %i in (1,1,254) do @start /b ping -n 1 -w 300 $base.%i > nul" | Out-Null
        }
        Start-Sleep -Seconds 5
        $arp = (& arp -a 2>&1 | ForEach-Object { [string]$_ }) -join "`n"
    } else {
        foreach ($base in $bases) {
            sh -c "for i in \$(seq 1 254); do ping -c 1 -W 1 $base.\$i &>/dev/null & done; wait" | Out-Null
        }
        Start-Sleep -Seconds 4
        $arp = ((ip neigh show 2>/dev/null) -join "`n") + "`n" + ((arp -n 2>/dev/null) -join "`n")
    }
    $ips = @()
    # Windows arp -a format:  100.0.164.5  aa-bb-cc-dd-ee-ff  dynamic
    foreach ($m in [regex]::Matches($arp, "(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(-[0-9a-fA-F]{2}){5})")) {
        $found = $m.Groups[1].Value
        # keep only hosts inside one of the swept ranges - this drops
        # multicast, broadcast, gateways and stale ARP entries
        $inRange = $false
        foreach ($base in $bases) { if ($found -like "$base.*") { $inRange = $true; break } }
        if (-not $inRange) { continue }
        if ($found -eq $Ip -or $found -match "\.(1|254|255)$") { continue }
        $ips += $found
    }
    # Linux ip neigh format:  100.0.164.5 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
    foreach ($m in [regex]::Matches($arp, "(\d+\.\d+\.\d+\.\d+)\s+dev\s+\S+\s+lladdr\s+([0-9a-fA-F:]{17})")) {
        $found = $m.Groups[1].Value
        $inRange = $false
        foreach ($base in $bases) { if ($found -like "$base.*") { $inRange = $true; break } }
        if (-not $inRange) { continue }
        if ($found -eq $Ip -or $found -match "\.(1|254|255)$") { continue }
        $ips += $found
    }
    return @($ips | Select-Object -Unique)
}

function Find-OpenAdbPorts {
    # Fire TCP probes in parallel batches of 64 (WaitAll limit) - seconds, not minutes.
    param([string[]]$Ips, [int]$Port = 5555, [int]$TimeoutMs = 800)
    $open = @()
    $ipList = @($Ips)
    for ($b = 0; $b -lt $ipList.Count; $b += 64) {
        $batch = $ipList[$b..([Math]::Min($b + 63, $ipList.Count - 1))]
        $clients = @()
        foreach ($ip in $batch) {
            try {
                $c = New-Object Net.Sockets.TcpClient
                $r = $c.BeginConnect($ip, $Port, $null, $null)
                $clients += @{ Ip = $ip; C = $c; R = $r }
            } catch { }
        }
        if ($clients.Count -eq 0) { continue }
        try {
            $handles = @($clients | ForEach-Object { $_.R.AsyncWaitHandle })
            [System.Threading.WaitHandle]::WaitAll($handles, $TimeoutMs) | Out-Null
        } catch {
            Start-Sleep -Milliseconds $TimeoutMs
        }
        foreach ($cl in $clients) {
            try {
                if ($cl.C.Connected) { $open += $cl.Ip }
                $cl.C.Close()
            } catch { }
        }
    }
    return @($open)
}

function Connect-AdbAutoDiscover {
    param([int]$Port = 5555)
    Write-Status "No device found - starting automatic Wi-Fi discovery..." "Warning"

    # Pass 1: mDNS (Android 11+ wireless debugging advertises _adb-tls-connect)
    $mdns = (Invoke-Adb -AdbArgs @("mdns", "services")) -join "`n"
    if ($mdns -match "\d+\.\d+\.\d+\.\d+:\d+") {
        foreach ($m in [regex]::Matches($mdns, "(\d+\.\d+\.\d+\.\d+:\d+)")) {
            $ep = $m.Groups[1].Value
            Write-Status "mDNS ADB service found: $ep - connecting..." "Info"
            $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
            $null = & adb connect $ep 2>&1
            $ErrorActionPreference = $old
        }
        Start-Sleep -Seconds 2
        $devs = Get-AdbDevices
        if ($devs.Count -gt 0) {
            $Script:Serial = $devs[0]
            Write-Status "Connected via mDNS: $Script:Serial" "Success"
            return $true
        }
    }

    # Pass 2: subnet sweep -> ARP cache -> probe port 5555 -> adb connect
    $net = Get-LocalSubnetInfo
    if ($net) {
        Write-Status "Sweeping subnet for Android devices (mask-aware ARP sweep)..." "Info"
        $candidates = Sweep-SubnetArp -Ip $net.Ip -Mask $net.Mask
        Write-Status "ARP candidates found: $($candidates.Count)" "Info"
        $open = @(Find-OpenAdbPorts -Ips $candidates -Port $Port)
        foreach ($ip in $open) {
            Write-Status "ADB port open: ${ip}:$Port" "Info"
        }
        foreach ($ip in $open) {
            $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
            $null = & adb connect "${ip}:$Port" 2>&1
            $ErrorActionPreference = $old
        }
        if ($open.Count -gt 0) { Start-Sleep -Seconds 2 }
        $devs = Get-AdbDevices
        if ($devs.Count -gt 0) {
            $Script:Serial = $devs[0]
            Write-Status "Connected over Wi-Fi: $Script:Serial" "Success"
            return $true
        }
    }

    Write-Status "Auto-discovery found nothing. Connect the device via USB once (or enable ADB over Wi-Fi on the device), then re-run." "Error"
    return $false
}

function Get-DeviceArchitecture {
    $abi = (Invoke-Adb -AdbArgs @("shell", "getprop ro.product.cpu.abi")) | Select-Object -First 1
    $abi = ([string]$abi).Trim()
    # Some devices return a comma-separated ABI list - take the first
    if ($abi -match ",") { $abi = ($abi -split ",")[0].Trim() }
    if ($abi) { return $abi }
    $uname = (Invoke-Adb -AdbArgs @("shell", "uname -m")) | Select-Object -First 1
    if ($uname) { return $uname.Trim() }
    return "unknown"
}

function Test-RootAccess {
    $res = Invoke-AdbShell -Command "id" -AsRoot $true -TimeoutSec 6
    foreach ($line in $res) { if ($line -match "uid=0") { return $true } }
    return $false
}

function Get-SelinuxState {
    # Returns Enforcing | Permissive | Disabled | "" (unknown/unavailable)
    $s = ([string]((Invoke-AdbShell -Command "getenforce 2>/dev/null") -join "")).Trim()
    if ($s -match "^(Enforcing|Permissive|Disabled)$") { return $s }
    return ""
}

function Get-DeviceFridaCandidates {
    param([string]$Path)
    $lines = Invoke-Adb -AdbArgs @("shell", "ls $Path 2>/dev/null")
    $candidates = @()
    foreach ($line in $lines) {
        $name = $line.Trim()
        if (-not $name) { continue }
        if ($name -match "^frida") {
            $candidates += $name
            continue
        }
        # Renamed frida-server? Must be a real ELF AND big enough to be a
        # frida build (>2MB). This rejects toybox utilities like `free`,
        # which are also ELF files but only a few hundred KB.
        $magic = (Invoke-Adb -AdbArgs @("shell", "head -c 4 '$Path/$name' 2>/dev/null | od -An -tx1")) -join " "
        if ($magic -match "7f 45 4c 46") {
            $sizeStr = ((Invoke-Adb -AdbArgs @("shell", "wc -c < '$Path/$name' 2>/dev/null")) -join "").Trim()
            $size = 0
            if ([int]::TryParse($sizeStr, [ref]$size) -and $size -gt 2097152) {
                $candidates += $name
            }
        }
    }
    return @($candidates | Select-Object -Unique)
}
#endregion

#region Process Management
function Repair-AdbLink {
    # Stale emulator connections wedge the host adb server even though the
    # emulator process is fine - kill-server + reconnect self-heals this.
    Write-Status "adb link unresponsive - restarting the adb server..." "Warning"
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $null = & adb kill-server 2>&1
        Start-Sleep -Seconds 2
        $null = & adb start-server 2>&1
        Start-Sleep -Seconds 1
        if ($Serial -match "^\d+\.\d+\.\d+\.\d+:\d+$") {
            $null = & adb connect $Serial 2>&1
            Start-Sleep -Seconds 2
        }
    } finally {
        $ErrorActionPreference = $old
    }
    return (Get-AdbDevices).Count -gt 0
}

function Stop-ExistingFrida {
    param([bool]$HasRoot)
    Write-Status "Stopping any existing Frida server..." "Info"

    # toybox-safe kill chain (no `fuser` - it does not exist on Android):
    $cmds = @(
        'pkill -9 -f frida-server 2>/dev/null',
        'killall -9 frida-server 2>/dev/null',
        'for p in $(pidof frida-server 2>/dev/null); do kill -9 $p 2>/dev/null; done'
    )
    foreach ($c in $cmds) {
        $res = Invoke-AdbShell -Command $c -AsRoot $HasRoot -TimeoutSec 8
        if (($res -join " ") -match "adb timed out") {
            if (Repair-AdbLink) {
                Write-Status "adb server restarted - retrying the kill chain once..." "Info"
                $res = Invoke-AdbShell -Command $c -AsRoot $HasRoot -TimeoutSec 8
                if (($res -join " ") -match "adb timed out") {
                    Write-Status "Device still unresponsive - skipping the remaining kill attempts" "Warning"
                    return
                }
            } else {
                Write-Status "Device unresponsive after adb restart - skipping the remaining kill attempts" "Warning"
                return
            }
        }
    }
    Start-Sleep -Seconds 2

    # Fallback: kill whatever still LISTENS on the frida port (by /proc scan, hex of $FridaPort).
    # NOTE: built with .Replace() instead of -f because String.Format chokes on
    # the shell's ${p#/proc/} braces ("Input string was not in a correct format").
    $hexPort = "{0:X4}" -f $FridaPort
    $procKill = 'for p in /proc/[0-9]*; do if [ -r "$p/net/tcp" ] && grep -qi ":HEXPORT" "$p/net/tcp"; then kill -9 ${p#/proc/} 2>/dev/null; fi; done'.Replace("HEXPORT", $hexPort)
    $null = Invoke-AdbShell -Command $procKill -AsRoot $HasRoot -TimeoutSec 10
    Start-Sleep -Seconds 1

    $still = (Invoke-AdbShell -Command "netstat -tuln 2>/dev/null | grep $FridaPort") -join " "
    # Only treat as busy when the output actually contains the port number -
    # devices without netstat return an error string that must not count.
    if ($still -match "adb timed out") {
        Write-Status "Cannot verify port state - device unresponsive" "Warning"
    } elseif ($still -match "\b$FridaPort\b") {
        Write-Status "Port $FridaPort still busy after kill attempts - the new server may fail to bind" "Warning"
    } else {
        Write-Status "Port $FridaPort is free" "Success"
    }
}

function Start-FridaServer {
    param(
        [string]$Binary,
        [bool]$HasRoot,
        [bool]$ForcePermissive
    )

    Write-Status "Starting $Binary..." "Info"

    $selinux = ""
    if ($HasRoot) {
        $selinux = Get-SelinuxState
        if ($selinux) { Write-Status "SELinux state: $selinux" "Info" }
    }

    if ($ForcePermissive -and $HasRoot) {
        $null = Invoke-AdbShell -Command "setenforce 0" -AsRoot $true -TimeoutSec 6
        $Script:WasPermissive = $true
        Write-Status "SELinux set to permissive (-Permissive forced)" "Warning"
    }

    $attempt = 1
    while ($true) {
        # POSIX-safe redirection (> /dev/null 2>&1) - `&>` is not guaranteed on toybox sh
        $launch = "cd $DevicePath && chmod 755 ./$Binary && nohup ./$Binary -l 0.0.0.0:$FridaPort > /dev/null 2>&1 &"
        $null = Invoke-AdbShell -Command $launch -AsRoot $HasRoot -TimeoutSec 10

        # Poll for the process (pidof/pgrep are precise - no grep-matches-itself false positives)
        $deadline = (Get-Date).AddSeconds($Timeout)
        $svrPid = $null
        $repaired = $false
        while ((Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 500
            $out = Invoke-AdbShell -Command "pidof $Binary 2>/dev/null || pgrep -f $Binary 2>/dev/null" -AsRoot $HasRoot -TimeoutSec 6
            if ((($out -join " ") -match "adb timed out") -and -not $repaired) {
                $null = Repair-AdbLink
                $repaired = $true
                continue
            }
            $first = ($out | Where-Object { $_ -match "^\s*\d" } | Select-Object -First 1)
            if ($first) { $svrPid = ([string]$first).Trim().Split(' ')[0]; break }
        }

        if ($svrPid) {
            Write-Status "Frida server started (PID: $svrPid)" "Success"
            $devVer = (Invoke-AdbShell -Command "cd $DevicePath && ./$Binary --version" -AsRoot $HasRoot -TimeoutSec 8) -join " "
            if ($devVer) { Write-Status "Device frida-server version: $($devVer.Trim())" "Info" }
            return $true
        }

        # Auto SELinux handling: if the first attempt failed while enforcing,
        # flip to permissive ONCE and retry (frida normally needs no SELinux
        # change - this covers locked-down vendor builds only).
        if ($attempt -eq 1 -and $HasRoot -and $selinux -eq "Enforcing" -and -not $ForcePermissive) {
            Write-Status "Start failed under enforcing SELinux - switching to permissive and retrying once..." "Warning"
            $null = Invoke-AdbShell -Command "setenforce 0" -AsRoot $true -TimeoutSec 6
            $Script:WasPermissive = $true
            $attempt = 2
            continue
        }
        break
    }

    Write-Status "Server did not start. Check arch match and /data/local/tmp exec permission (noexec mounts need a different DevicePath)." "Error"
    return $false
}

function Confirm-ServerWorks {
    # adb forward + real verification via frida-ps
    $null = Invoke-Adb -AdbArgs @("forward", "tcp:$FridaPort", "tcp:$FridaPort")
    Write-Status "Port forwarded: adb forward tcp:$FridaPort tcp:$FridaPort" "Info"
    if (-not (Get-PcFridaVersion)) { Write-Status "PC frida missing - install via: python -m pip install frida frida-tools" "Warning"; return }
    Write-Status "Verifying with frida-ps -H 127.0.0.1:$FridaPort ..." "Info"
    $deadline = (Get-Date).AddSeconds($Timeout)
    $ok = $false
    while ((Get-Date) -lt $deadline) {
        # wrap native call so a frida-ps failure can never kill the script
        $old = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $procs = (& frida-ps -H "127.0.0.1:$FridaPort" 2>&1 | ForEach-Object { [string]$_ })
        $code = $LASTEXITCODE
        $ErrorActionPreference = $old
        if ($code -eq 0 -and $procs) {
            $ok = $true; break
        }
        Start-Sleep -Seconds 1
    }
    if ($ok) {
        Write-Status "Connection verified - live process list:" "Success"
        $procs | Select-Object -First 12 | ForEach-Object { Write-Host "    $_" -ForegroundColor Gray }
    } else {
        Write-Status "frida-ps could not connect. Version mismatch is the usual cause - check device vs PC frida versions above." "Warning"
    }
}

function Invoke-Cleanup {
    param([bool]$HasRoot)
    Write-Status "Cleanup mode..." "Info"
    $null = Invoke-AdbShell -Command "pkill -9 -f frida-server 2>/dev/null" -AsRoot $HasRoot -TimeoutSec 8
    if ($Script:WasPermissive -and $HasRoot) {
        $null = Invoke-AdbShell -Command "setenforce 1" -AsRoot $true -TimeoutSec 6
        Write-Status "SELinux restored to enforcing" "Success"
    }
    $null = Invoke-Adb -AdbArgs @("forward", "--remove", "tcp:$FridaPort")
    $bin = Get-State "DeviceBinary"
    if ($bin -and -not $Force) {
        $ans = Read-Host "Remove $DevicePath/$bin from device? (y/N)"
        if ($ans -eq "y") { $null = Invoke-AdbShell -Command "rm -f $DevicePath/$bin" -AsRoot $HasRoot -TimeoutSec 6 }
    }
    Write-Status "Done" "Success"
}
#endregion

#region Main
Clear-Host
Write-Banner

if ($Help) {
    Show-Usage
    exit 0
}

if (-not $SkipDeps) {
    if (-not (Assert-Dependencies)) {
        Read-Host "`nPress Enter to exit"
        exit 1
    }
}

# Android 11+ wireless debugging pairing (adb pair) - run before detection
if ($PairIp -and $PairPort -gt 0 -and $PairCode) {
    Write-Status "Pairing with wireless debugging endpoint ${PairIp}:$PairPort ..." "Info"
    $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    $pairOut = (& adb pair "${PairIp}:$PairPort" $PairCode 2>&1 | ForEach-Object { [string]$_ }) -join "`n"
    $ErrorActionPreference = $old
    Write-Status "adb pair result: $pairOut" "Info"
    # After pairing, the device may appear via mDNS - give discovery a chance to see it
    Start-Sleep -Seconds 2
}

# Direct-connect targets the user already knows about (any routable IP)
foreach ($ep in $ConnectIp) {
    if ($ep -notmatch ":\d+$") { $ep = "${ep}:$WifiPort" }
    Write-Status "Direct connect attempt: $ep" "Info"
    $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    $null = & adb connect $ep 2>&1
    $ErrorActionPreference = $old
}
if ($ConnectIp.Count -gt 0) { Start-Sleep -Seconds 2 }

if (-not (Test-ADBConnection)) {
    if ($NoAutoDiscover) {
        Read-Host "`nPress Enter to exit"
        exit 1
    }
    if (-not (Connect-AdbAutoDiscover -Port $WifiPort)) {
        Read-Host "`nPress Enter to exit"
        exit 1
    }
} elseif ($ConnectIp.Count -gt 0) {
    # prefer the explicitly requested target when multiple devices are listed
    foreach ($ep in $ConnectIp) {
        if ($ep -notmatch ":\d+$") { $ep = "${ep}:$WifiPort" }
        $devs = Get-AdbDevices
        if ($devs -contains $ep) { $Script:Serial = $ep; Write-Status "Using requested target: $ep" "Info"; break }
    }
}

if ($Wifi) {
    if (-not (Connect-AdbWifi -DeviceSerial $Script:Serial -Port $WifiPort)) {
        Write-Status "Wi-Fi setup failed - continuing over USB" "Warning"
    }
}

$arch = Get-DeviceArchitecture
Write-Status "Architecture: $arch" "Info"

$hasRoot = Test-RootAccess
if ($hasRoot) { Write-Status "Root access: Available" "Success" }
else { Write-Status "Root access: Not available (frida-server needs root on production builds)" "Warning" }

if ($Cleanup) {
    Invoke-Cleanup -HasRoot $hasRoot
    Read-Host "`nPress Enter to exit"
    exit 0
}

Stop-ExistingFrida -HasRoot $hasRoot

$candidates = @(Get-DeviceFridaCandidates -Path $DevicePath)
if ($candidates.Count -eq 0) {
    Write-Status "No frida-server binary found on device" "Warning"
    if ($NoDownload) {
        Write-Status "NoDownload flag set - push one manually: adb push frida-server-<arch> $DevicePath/" "Error"
        Read-Host "`nPress Enter to exit"
        exit 1
    }
    $fridaArch = ConvertTo-FridaArch -Abi $arch
    if (-not $fridaArch) {
        Write-Status "Unsupported architecture: $arch (map: arm64-v8a->arm64, armeabi-v7a->arm, x86_64->x86_64, x86->x86)" "Error"
        Read-Host "`nPress Enter to exit"
        exit 1
    }
    Write-Status "No binary on device - fetching frida-server for android-$fridaArch..." "Info"
    $dl = Download-FridaServer -Arch $fridaArch -PinVersion $FridaVersion
    if (-not $dl) {
        Read-Host "`nPress Enter to exit"
        exit 1
    }
    $null = Invoke-Adb -AdbArgs @("push", $dl.LocalPath, "$DevicePath/$($dl.DeviceName)")
    $null = Invoke-AdbShell -Command "chmod 755 $DevicePath/$($dl.DeviceName)" -AsRoot $hasRoot -TimeoutSec 6
    Save-State -Key "DeviceBinary" -Value $dl.DeviceName
    Save-State -Key "DeviceArch"   -Value $fridaArch
    $selected = $dl.DeviceName
    Write-Status "Pushed $($dl.DeviceName) (v$($dl.Version)) to $DevicePath" "Success"
} else {
    # Prefer the binary matching the pinned/PC frida version; otherwise the remembered one; otherwise ask
    $wantVer = $FridaVersion
    if (-not $wantVer) { $wantVer = Get-PcFridaVersion }
    $preferred = $null
    if ($wantVer) {
        $preferred = $candidates | Where-Object { $_ -match [regex]::Escape($wantVer) } | Select-Object -First 1
    }
    if (-not $preferred) {
        $remembered = Get-State "DeviceBinary"
        if ($remembered -and ($candidates -contains $remembered)) { $preferred = $remembered }
    }
    if ($preferred -and ($Force -or ($candidates.Count -eq 1))) {
        $selected = $preferred
        Write-Status "Using frida-server: $selected" "Info"
    } else {
        Write-Status "Frida binaries on device:" "Info"
        for ($i = 0; $i -lt $candidates.Count; $i++) {
            $mark = ""
            if ($preferred -eq $candidates[$i]) { $mark = "  (recommended)" }
            Write-Host "  $($i+1). $($candidates[$i])$mark" -ForegroundColor Gray
        }
        do {
            $sel = Read-Host "`nSelect file number (1-$($candidates.Count))"
            if ([int]::TryParse($sel, [ref]$null)) {
                $idx = [int]$sel - 1
                if ($idx -ge 0 -and $idx -lt $candidates.Count) { $selected = $candidates[$idx]; break }
            }
            Write-Status "Invalid selection" "Warning"
        } while ($true)
    }
    Save-State -Key "DeviceBinary" -Value $selected
}

$started = Start-FridaServer -Binary $selected -HasRoot $hasRoot -ForcePermissive $Permissive

if ($started) {
    Confirm-ServerWorks
} else {
    Write-Host "`nTroubleshooting steps:" -ForegroundColor Yellow
    Write-Host "  1. Verify binary matches device architecture: $arch" -ForegroundColor Gray
    Write-Host "  2. Check SELinux: adb shell getenforce" -ForegroundColor Gray
    Write-Host "  3. Check mount: adb shell mount | grep $DevicePath  (look for noexec)" -ForegroundColor Gray
    Write-Host "  4. Manual run: adb shell su -c 'cd $DevicePath && ./$selected'" -ForegroundColor Gray
}

if (-not $Force) { Read-Host "`nPress Enter to exit" }
#endregion