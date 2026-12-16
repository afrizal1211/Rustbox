# RustBox 0.2.0 Pre-release 1

- **Product:** RustBox
- **Version:** 0.2.0-pre.1 (Git tag `v0.2.0-pre.1`)
- **Date:** 2026-12-16
- **Type:** GitHub Pre-release — early external testing and feedback
- **Status:** PRE-RELEASE — FOR TESTING — NOT A STABLE 1.0 RELEASE

## Overview

RustBox is a native Rust desktop application for managing MikroTik
RouterOS devices, with a WinBox-like MDI interface. It supports two
connection methods:

1. **Native Winbox (M2/JG)** — EC-SRP5 authentication, native typed
   domain listings resolved through a strict catalog resolver.
2. **RouterOS API** — word-query transport with API fallback for
   management views.

## Features

21 MDI management windows, typed end-to-end on native sessions:

- Interfaces, IP Addresses, IP Routes, Firewall (filter/NAT/mangle/
  address lists), DHCP Leases, Bridge and Bridge Ports
- Files (flat list + generation-aware directory tree), Log
  (typed, paginated, 1 s polling), Routing (BGP/OSPF/RIB)
- CapsMAN (wave2 manager/radio/provisioning/registration/remote CAP),
  WiFi/Wireless, IPv6, ARP/DNS static
- WireGuard interfaces and peers (peer private/preshared keys and
  generated client config are redacted before display)
- Queues (Simple Queues, typed poller with live rates)
- Backup files and Packages; RouterBOARD firmware singleton
  (native), word-query via API sessions
- Tools: Torch, Ping/Traceroute, Terminal, Batch Script, Config Diff

## Installation

### Linux portable archive (validated in the release environment)

Download `RustBox-0.2.0-pre.1-linux-x86_64.tar.gz`, extract it, and run
`./rustbox` from the extracted directory. Desktop integration files
(`packaging/rustbox.desktop`, `packaging/rustbox.svg`) are included;
copy them to `~/.local/share/applications/` /
`~/.local/share/icons/hicolor/scalable/apps/` if desired. Layer-2
(MAC-Telnet) discovery additionally needs `CAP_NET_RAW`
(`packaging/setup-l2-caps.sh`) and/or Npcap on Windows.

### Linux from source

```sh
git clone https://github.com/afrizal1211/Rustbox.git
cd Rustbox
git checkout v0.2.0-pre.1
cargo build --release --workspace
./target/release/rustbox
```

Arch Linux packaging is described by `packaging/PKGBUILD`
(package version `0.2.0.pre.1` maps to this SemVer prerelease tag;
Arch pkgver cannot contain `-`). It was not assembled for this
pre-release — see Known limitations.

### Windows

Build from source on Windows with
`powershell -ExecutionPolicy Bypass -File packaging\install-windows.ps1`
(see README). No prebuilt Windows artifact is attached to this
pre-release.

## Connection requirements

- **Native Winbox:** RouterOS Winbox service reachable (TCP 8291 or
  your configured port); a user with read access is sufficient for
  most views. Some views need additional permissions.
- **RouterOS API:** API service reachable (TCP 8728 or API-SSL 8729).
  API sessions use word queries and do not require JG metadata.
- Use only routers you are authorized to administer. Prefer an
  isolated lab/test router for evaluation. Back up router
  configuration before testing.

## Suggested tester workflow

1. Launch RustBox; add and connect to an authorized RouterOS test
   device (try both Winbox and API transports).
2. Open Interfaces; verify names/MACs/status against WinBox or CLI.
3. Inspect IP Addresses and Routes; open Firewall, DHCP, and DNS.
4. Open Queues, Files (try Flat/Tree), and Log (watch live entries).
5. Open Routing (BGP/OSPF), WireGuard, and IPv6.
6. Try search, column sorting, selection, and the typed inspector.
7. Open several windows at once; disconnect and reconnect.
8. Report crashes, incorrect values, and unsupported behavior.

## Known limitations

- **Physical wireless hardware not validated.** No wave2 AP was
  available during development; CapsMAN/WiFi modules were verified
  against a CHR lab (empty/TimedOut states preserved honestly) and
  catalog schemas. Non-empty radio/client behavior may differ.
- **RouterBOARD firmware values not device-validated.** Typed
  singleton `[24,17]` is catalog-verified; a physical RouterBOARD
  device was not available to compare values.
- `/ip/rule` and `/ipv6/firewall/filter` remain unsupported/
  ambiguous (catalog ties) and are reported as unsupported rather
  than guessed.
- Simple Queue typed records were validated against one lab-created
  queue; other RouterOS versions may encode fields differently.
- GUI smoke testing was performed headless (no desktop session in
  the build environment); manual GUI testing remains outstanding.
- No Arch package or Windows installer is attached: packaging
  scripts are included and the release binary builds, but package
  assembly/install validation was not executed for this pre-release.
- Hardware-specific results depend on device model and RouterOS
  version.

## Feedback

Please report issues with:

- RustBox version (`0.2.0-pre.1`) and OS/architecture
- RouterOS version and device model
- Connection method (Winbox native or API)
- Steps to reproduce, expected vs actual result
- Sanitized logs — **remove credentials, private/preshared keys,
  tokens, and sensitive network information first**

## Warning

```text
This is an early testing pre-release.
It is not a stable 1.0 release.
Use an authorized test router.
Back up router configuration before testing.
Report issues before relying on the application for important
administration.
```
