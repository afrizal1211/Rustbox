# RustBox 0.2.0 Pre-release 3

- **Product:** RustBox
- **Version:** 0.2.0-pre.3 (intended Git tag `v0.2.0-pre.3`, pending publication authorization)
- **Date:** TBD (pending publication authorization)
- **Type:** GitHub Pre-release — early external testing and feedback
- **Status:** DRAFT — UNPUBLISHED — FOR TESTING — NOT A STABLE 1.0 RELEASE

> DRAFT: unpublished, for review only. The workspace version is bumped to
> `0.2.0-pre.3` locally; no `v0.2.0-pre.3` tag or release exists yet, and no
> artifact below is attached to a release yet.

## Overview

RustBox is a native Rust desktop application for managing MikroTik RouterOS devices,
with a WinBox-like MDI interface. It supports two connection methods:

1. **Native Winbox (M2/JG)** — EC-SRP5 authentication, native typed domain listings
   resolved through a strict catalog resolver.
2. **RouterOS API** — word-query transport with API fallback for management views.

This pre-release adds RouterOS 6 support, shortens cold connections, hardens secret
scrubbing, and completes the Arch and Windows packaging.

## Changes since 0.2.0-pre.2

### RouterOS 6 support

- Live-validated against RouterOS 6.49.24 (CHR lab) and 7.20.8: native Winbox EC-SRP5
  authentication works on both generations, the RouterOS API works fully, and the
  7.20.8 regression remains clean. JG catalog: 379 entries on 6.49.24 vs 368 on 7.20.8.
- Catalog caches are version-scoped per RouterOS generation (v6/v7 files, generation
  detected before load). A foreign-generation cache no longer seeds a session or skips
  refresh, and an unknown generation never reuses any cached catalog.
- Queue/DHCP aliases cover ROS 6 catalog labels: the Simple Queue alias also accepts
  the v6 qualified label `[20,9]`, and the DHCP lease alias `/dhcp/lease` `[23,1]`
  covers the v6 strict tie.
- ROS 6 probes complete on the lab device: DNS static `[14,3]`, Bridge Port `[16,2]`,
  OSPF instance/area/neighbor, legacy CAPsMAN manager/radio/provisioning, BGP peer
  `[44,102]`, and RouterBOARD `[61,1]`.

### Connection lifecycle

- Parallel catalog download (4-way concurrent, identical merged catalog): cold download
  ~52 s → ~20 s on ROS 6 (52.6 s → 20.4 s measured) and ~47 s → ~22 s on ROS 7
  (46.9 s → 22.4 s measured).
- Typed-first version detection against a generation-validated scoped cache (mismatch
  discarded), word query only as fallback (5 s cap), re-detected after a fresh fetch.
- Cold-path gate: the word-query version fallback is skipped on cold connects with an
  empty catalog (that path measured ~22 s returning empty on both generations);
  post-fetch typed detection still fixes generation and scoped cache.
- 30 s connect/login timeouts bound connection attempts.
- Stage toasts surface connect progress (e.g. "Authenticating…", detecting version,
  loading JG catalog).
- The connect task is tracked in the tab JoinSet, so Disconnect cancels in-flight
  connect/catalog work.

### Reliability and security

- WireGuard secrets are scrubbed from typed *interface* records as well as peer records
  (backend ingestion plus a central inspector scrub before rendering), closing a
  peer-only gap: private keys, preshared keys, and generated client config cannot reach
  any typed inspector.
- RoMON discovery failure clears the discovering spinner/button instead of leaving it running.
- IPv6 address rows are family-filtered (IPv6 literals only), so IPv4 rows
  returned by ROS 6's Info-wrapped handler cannot render as IPv6 addresses.

### Packaging

- Real `packaging/PKGBUILD`: deterministic local snapshot source with a real SHA-256 sum
  (no `SKIP` placeholder); Arch `makepkg` assembly validated in a Distrobox Arch environment.
- L2 setup script path fix: `packaging/setup-l2-caps.sh` defaults to `target/release/rustbox`,
  the binary the PKGBUILD ships, so a no-argument invocation works.
- CI Npcap step removal: no Npcap installation step; the Windows build links no
  packet-capture driver binding, so there is nothing for the SDK to provide.
- Windows ZIP contents completed for publication. Canonical artifact names only
  (no duplicate lowercase-named assets as in pre.2).

### Windows

- Npcap-free build maintained (feature-gated): the executable imports only system DLLs,
  needs no `Packet.dll` at startup, and reports Layer-2 features unavailable instead of
  blocking launch. Linux builds keep full packet capture.
- The GNU-toolchain Windows executable is PE import-verified (no `Packet.dll`/`wpcap.dll`).
- **Not done, stated plainly:** a clean-Windows launch test has NOT been performed, and an
  MSVC build has NOT been performed. PE verification is not launch acceptance.

## Features

21 MDI management windows, typed end-to-end on native sessions:

- Interfaces, IP Addresses, IP Routes, Firewall (filter/NAT/mangle/address lists),
  DHCP Leases, Bridge and Bridge Ports
- Files (flat list + generation-aware directory tree), Log (typed, paginated,
  1 s polling), Routing (BGP/OSPF/RIB)
- CapsMAN (wave2 manager/radio/provisioning/registration/remote CAP), WiFi/Wireless,
  IPv6, ARP/DNS static
- WireGuard interfaces and peers (private/preshared keys and generated client config
  are redacted before display)
- Queues (Simple Queues, typed poller with live rates); Backup files and Packages;
  RouterBOARD firmware singleton (native), word-query via API sessions
- Tools: Torch, Ping/Traceroute, Terminal, Batch Script, Config Diff

## Installation

- **Linux portable (recommended on Bazzite):** download `RustBox-0.2.0-pre.3-linux-x86_64.tar.gz`,
  extract, run `./rustbox`. Desktop files (`packaging/rustbox.desktop`, `packaging/rustbox.svg`)
  are included; Layer-2 discovery needs `CAP_NET_RAW` (`packaging/setup-l2-caps.sh`).
- **Arch Linux:** install `RustBox-0.2.0-pre.3-linux-x86_64.pkg.tar.zst` with pacman.
  pkgver `0.2.0.pre.3` maps to tag `v0.2.0-pre.3` (Arch pkgver cannot contain `-`).
  Built from a deterministic local snapshot — see Known limitations.
- **Windows:** download `RustBox-0.2.0-pre.3-windows-x86_64.zip`, extract, run `rustbox.exe`.
  **Npcap is not required** (no packet-capture driver binding is linked). Raw Layer-2 features are unavailable;
  Winbox, API, and UDP neighbor discovery work normally. See `README-WINDOWS.txt` in the archive.
- **From source (after publication):** `git clone https://github.com/afrizal1211/Rustbox.git`,
  `git checkout v0.2.0-pre.3`, `cargo build --release --workspace`, `./target/release/rustbox`.

## Intended artifacts

Canonical names only (to be attached at publication; hashes in SHA256SUMS):

- `RustBox-0.2.0-pre.3-windows-x86_64.zip`
- `RustBox-0.2.0-pre.3-linux-x86_64.tar.gz`
- `RustBox-0.2.0-pre.3-linux-x86_64.pkg.tar.zst`
- `SHA256SUMS`

## Connection requirements

- **Native Winbox:** Winbox service reachable (TCP 8291 or your port); read access suffices
  for most views. RouterOS 6 and 7 devices are both supported.
- **RouterOS API:** API service reachable (TCP 8728 or API-SSL 8729); word queries, no
  JG metadata required.
- Use only routers you are authorized to administer. Prefer an isolated lab/test router.
  Back up router configuration before testing.

## Suggested tester workflow

1. Launch RustBox; connect to an authorized test device (try Winbox and API; try ROS 6 if available).
2. Open Interfaces; verify names/MACs/status against WinBox or CLI. Check IP/Routes, Firewall, DHCP, DNS.
3. Open Queues, Files (Flat/Tree), and Log. Open Routing (BGP/OSPF), WireGuard, and IPv6.
4. Try search, sorting, selection, and the typed inspector; open several windows at once.
5. Disconnect and reconnect. Report crashes, incorrect values, and unsupported behavior.

## Known limitations

- **Windows Layer-2 unavailable:** MAC-Telnet, raw RoMON listening, and NIC enumeration are
  unavailable (no packet capture). MNDP over UDP and gateway (word-query) RoMON remain available.
- **Clean-Windows acceptance not performed:** the build is PE import-verified, but no launch
  test on a clean Windows machine (without Npcap) has been performed.
- **MSVC build not performed:** the Windows executable is GNU-built; no MSVC build was produced.
- **Physical hardware validation blocked:** no physical wave2 AP or RouterBOARD device was
  available; CapsMAN/WiFi and RouterBOARD values remain lab/catalog-verified only.
- **RouterOS 6 gaps:** IPv6 neighbor and CAPsMAN registration are unsupported on ROS 6 and are
  reported as unsupported, not shown as empty success. ROS 6 IPv6 address/route hits are
  Info-wrapped handlers identical to IPv4 and are not claimed as IPv6 coverage; route-type
  semantics on ROS 6 are unverified (no records in the lab).
- `/ip/rule` and `/ipv6/firewall/filter` remain unsupported/ambiguous (catalog ties), reported
  as unsupported rather than guessed.
- **Arch snapshot semantics:** the package was built from a deterministic local pre-tag snapshot
  (real SHA-256 in the PKGBUILD). After the `v0.2.0-pre.3` tag is pushed, the PKGBUILD source
  switches to that tag's GitHub archive URL with its real SHA-256, as documented in the PKGBUILD
  comment. On Bazzite, use the portable tar.gz.
- GUI-level lifecycle smoke testing remains outstanding; manual GUI testing is welcome.
- Hardware-specific results depend on device model and RouterOS version.

## Feedback

Report RustBox version (`0.2.0-pre.3`), OS/architecture, RouterOS version and device model,
connection method (Winbox native or API), steps to reproduce, and expected vs actual result.
Sanitize logs first — **remove credentials, private/preshared keys, tokens, and sensitive
network information**.

## Warning

```text
This is an early testing pre-release.
It is not a stable 1.0 release.
Use an authorized test router.
Back up router configuration before testing.
Report issues before relying on the application for important administration.
```
