# RustBox 0.2.0 Pre-release 4

- **Product:** RustBox
- **Version:** 0.2.0-pre.4 (Git tag `v0.2.0-pre.4`)
- **Date:** 2026-12-17
- **Type:** GitHub Pre-release — early external testing and feedback
- **Status:** FOR TESTING — NOT A STABLE 1.0 RELEASE

## Overview

RustBox is a native Rust desktop application for managing MikroTik RouterOS devices,
with a WinBox-like MDI interface. It supports two connection methods:

1. **Native Winbox (M2/JG)** — EC-SRP5 authentication, native typed domain listings
   resolved through a strict catalog resolver.
2. **RouterOS API** — word-query transport with API fallback for management views.

This pre-release adds RouterOS 6 support, shortens cold connections, hardens secret
scrubbing, and completes the Arch and Windows packaging.

## Changes since 0.2.0-pre.3

### Release engineering (this cycle)

- The GitHub Actions release workflow was repaired (Option B): CI now builds and
  prepares canonical artifacts plus checksums as workflow artifacts only, and
  publication is a single explicitly approved manual step. This eliminates the
  duplicate-asset uploads that affected pre.2 and pre.3 (the duplicate assets on
  pre.3 were removed with this release). The repaired workflow was validated by
  both a dry-run dispatch and a real temporary-tag run, neither of which mutated
  any release.
- A validation dry-run path (`workflow_dispatch` with `dry_run_packaging=true`)
  exercises the full packaging pipeline with `validation-*` artifact names.
- Windows platform policy is now documented in the README and changelog:
  Windows builds are CI-verified for compilation/packaging/PE imports but remain
  **not technically tested on Windows** (see the Windows testing notice below).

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

- Real `packaging/PKGBUILD`: canonical `v0.2.0-pre.4` tag archive source with a pinned real SHA-256 sum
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

- **Linux portable (recommended on Bazzite):** download `RustBox-0.2.0-pre.4-linux-x86_64.tar.gz`,
  extract, run `./rustbox`. Desktop files (`packaging/rustbox.desktop`, `packaging/rustbox.svg`)
  are included; Layer-2 discovery needs `CAP_NET_RAW` (`packaging/setup-l2-caps.sh`).
- **Arch Linux:** build from `packaging/PKGBUILD` (`makepkg`), which fetches the canonical
  `v0.2.0-pre.4` tag archive from GitHub with a pinned SHA-256, then install the result
  with pacman. (No prebuilt .pkg.tar.zst is attached to this release.)
  pkgver `0.2.0.pre.4` maps to tag `v0.2.0-pre.4` (Arch pkgver cannot contain `-`).
- **Windows:** download `RustBox-0.2.0-pre.4-windows-x86_64.zip`, extract, run `rustbox.exe`.
  **Npcap is not required** (no packet-capture driver binding is linked). Raw Layer-2 features are unavailable;
  Winbox, API, and UDP neighbor discovery work normally. See `README-WINDOWS.txt` in the archive.
- **From source (after publication):** `git clone https://github.com/afrizal1211/Rustbox.git`,
  `git checkout v0.2.0-pre.4`, `cargo build --release --workspace`, `./target/release/rustbox`.

## Intended artifacts

Canonical names only (attached to this release; hashes in SHA256SUMS):

- `RustBox-0.2.0-pre.4-windows-x86_64.zip` (CI MSVC build)
- `RustBox-0.2.0-pre.4-linux-x86_64.tar.gz`
- `RELEASE_NOTES_v0.2.0-pre.4.md`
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
- **MSVC runtime not tested on Windows:** the Windows executable in this release is the
  CI-built MSVC build (PE-inspected; imports `VCRUNTIME140.dll`). Whether that runtime is
  present on a clean Windows installation is unverified — see the Windows testing notice.
- **Physical hardware validation blocked:** no physical wave2 AP or RouterBOARD device was
  available; CapsMAN/WiFi and RouterBOARD values remain lab/catalog-verified only.
- **RouterOS 6 gaps:** IPv6 neighbor and CAPsMAN registration are unsupported on ROS 6 and are
  reported as unsupported, not shown as empty success. ROS 6 IPv6 address/route hits are
  Info-wrapped handlers identical to IPv4 and are not claimed as IPv6 coverage; route-type
  semantics on ROS 6 are unverified (no records in the lab).
- `/ip/rule` and `/ipv6/firewall/filter` remain unsupported/ambiguous (catalog ties), reported
  as unsupported rather than guessed.
- **Arch source:** the PKGBUILD (in a follow-up commit after the tag, since a recipe cannot
  contain its own source archive's checksum) fetches the canonical `v0.2.0-pre.4` GitHub
  archive with a pinned real SHA-256; the tag itself is immutable. On Bazzite, use the
  portable tar.gz directly (the Arch package is for Arch-based systems / Distrobox).
- GUI-level lifecycle smoke testing remains outstanding; manual GUI testing is welcome.
- Hardware-specific results depend on device model and RouterOS version.

## Feedback

Report RustBox version (`0.2.0-pre.4`), OS/architecture, RouterOS version and device model,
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
