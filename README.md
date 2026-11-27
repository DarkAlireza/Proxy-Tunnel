# Proxy Tunnel v0.1

A Windows desktop proxy tunneling application built with **C# / .NET 10 WPF**, featuring per-executable and running-process tunneling, local proxy auto-detection, a live proxy traffic meter, direct vs. proxied IP and ping diagnostics, clickable **Windows Notification Area (System Tray)** access when minimized, and defense-in-depth security.

## Features
- **Tunnel Any Executable or Running Process**
  - **Add Executable**: Register `.exe` paths/names to route through your active proxy.
  - **Launch & Tunnel App**: Start executables directly with loopback proxy environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`) and automatic Chromium/Electron proxy flags.
  - **Attach Running Process**: Pick any currently running process by PID, name, window title, or executable path.
- **Auto-Detect Running Proxies on This PC**
  - Scans local listening TCP ports (`GetExtendedTcpTable`), Windows System Proxy settings, and environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`).
  - Probes candidate loopback endpoints for SOCKS5 and HTTP proxies, detects authentication requirements, and lets you select and activate one in one click.
- **Live Proxy Traffic Meter**
  - Real-time upload/download throughput (`B/s`, `KB/s`, `MB/s`), cumulative bytes sent/received through the active proxy, peak speeds, a rolling 60-second sparkline chart, and a Reset control.
- **IP Detection & Ping Comparison**
  - **Public IP Detection**: Measures your direct public IP alongside your proxied exit IP (over SOCKS5, HTTP, HTTPS, or Shadowsocks AEAD) and reports masking status.
  - **Direct vs. Proxied Ping**: Compares latency (Avg / Min / Max ms) directly from your network vs. routed through the active proxy, displaying the proxy latency delta.
- **Windows Notification Area Integration**
  - Minimizing or closing hides Proxy Tunnel cleanly to the Windows Notification Area (System Tray).
  - Displays clickable Windows notifications (`ShowBalloonTip`); clicking the notification or tray icon immediately restores the app.
- **Upstream Proxy Protocols**
  - **SOCKS5** (RFC 1928 / RFC 1929 username & password authentication, remote DNS via `ATYP 0x03`)
  - **HTTP CONNECT** (RFC 9110, optional Basic authentication)
  - **HTTPS CONNECT** (TLS 1.2 / TLS 1.3 with strict certificate & hostname verification enabled by default)
  - **Shadowsocks AEAD** (SIP004: `aes-256-gcm`, `aes-128-gcm`, `chacha20-poly1305` with salt replay protection)

## Security Architecture
- **Encrypted Credential Storage**: Proxy passwords and Shadowsocks keys are encrypted with **Windows DPAPI (`CurrentUser`)** + per-user random entropy (`%LOCALAPPDATA%\SecureProxy\entropy.bin`) and saved atomically with restrictive user-only NTFS ACLs. Plaintext secrets are never written to disk.
- **Loopback-Only Local Proxy (`127.0.0.1`)**: The local proxy never listens on LAN/external interfaces and identifies the exact calling Windows PID via `iphlpapi.dll` (`GetExtendedTcpTable`).
- **Fail-Closed Kill-Switch**: If the upstream proxy fails or is unreachable, connections for targeted processes are terminated rather than falling back to direct internet access.
- **Native Windows WFP Kernel Kill-Switch (Optional Admin)**: When running as Administrator, Proxy Tunnel opens a dynamic Windows Filtering Platform (`fwpuclnt.dll`) session (`FWPM_SESSION_FLAG_DYNAMIC`) that permits targeted executables to reach only `127.0.0.1:<localPort>` and blocks direct TCP/UDP/DNS leaks at the Windows kernel level—auto-cleaned by Windows even on unexpected exit.
- **DLL Search-Order Hardening**: Calls `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)` on startup.
- **Deterministic Zero-PDB Release Builds**: Release builds enable `<Deterministic>true</Deterministic>`, `<PathMap>`, and `<DebugType>none</DebugType>` so no debug symbols or local filesystem paths are shipped in release artifacts.
- **Optional WinDivert 2.2 Kernel Mode**: If you place Authenticode-verified `WinDivert.dll` and `WinDivert64.sys` in the application directory (e.g., via `scripts/fetch-windivert.ps1`), Proxy Tunnel verifies signatures before allowing kernel packet redirection.

## Build, Test & Publish
```powershell
dotnet build SecureProxy.sln -c Release
dotnet test SecureProxy.sln -c Release --no-build --verbosity normal
dotnet publish src\SecureProxy.App\SecureProxy.App.csproj -c Release -r win-x64 --self-contained false -o publish\win-x64
```
