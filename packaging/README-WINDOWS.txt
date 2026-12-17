RustBox 0.2.0-pre.4 for Windows (x86_64) — standalone build
============================================================

System requirements
-------------------
- Windows 10 or Windows 11, 64-bit (x86_64).
- No Rust, Cargo, or development tools required.
- No Npcap required: this build does not link Packet.dll/wpcap.dll
  (no packet-capture driver binding), so it starts without
  Packet.dll/wpcap.dll present.

What works without Npcap
------------------------
- Full MDI management UI (all 21 windows).
- Native Winbox (M2/JG) connections: discovery by IP, typed
  management views, strict catalog resolution.
- RouterOS API connections and word-query fallback.
- UDP-based neighbor discovery (MNDP) and gateway RoMON lookup.

What is unavailable in this build
---------------------------------
Raw Layer-2 features that need packet capture are compiled out of
the Windows build: MAC-Telnet/MAC-Winbox L2 sessions, raw RoMON
listening, and NIC enumeration for L2 connect. The application
reports these as unavailable and keeps IP mode fully usable.
Linux builds retain full packet capture (CAP_NET_RAW or root).

If you previously hit "Packet.dll was not found": that error came
from statically importing the Npcap/Wpcap DLLs via the packet
capture library. This build no longer imports them (verified in
the PE import table), so the error cannot occur.

Installation
------------
1. Extract the ZIP anywhere (e.g. Desktop or `%LOCALAPPDATA%\Programs`).
2. Run `rustbox.exe`.
Optional: `rustbox.ico` is cosmetic only (shortcut icon); `rustbox.exe`
does not need the `.ico` file beside it to run.

From source instead:
  powershell -ExecutionPolicy Bypass -File packaging\install-windows.ps1
builds and installs to `%LOCALAPPDATA%\Programs\RustBox` with a
Start Menu shortcut. It does not require Npcap.

Uninstall
---------
Delete the extracted folder (portable) or `%LOCALAPPDATA%\Programs\RustBox`
plus the Start Menu shortcut (script install). No services or
drivers are installed by RustBox.

Feedback
--------
Please report your OS build, RouterOS version/model, connection
method (Winbox or API), and steps to reproduce — with credentials,
private keys, and tokens removed from any logs you share.
