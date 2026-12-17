# Changelog

All notable changes to RustBox are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Windows Platform Testing Status

- Windows x86_64 build artifacts are generated through CI.
- GNU and MSVC build configurations are retained where supported by the CI toolchain.
- Build and packaging checks do not establish native Windows runtime compatibility.
- The project is currently developed and verified from Linux.
- No native Windows machine or Windows VM was available for runtime acceptance.
- Windows startup, GUI rendering, runtime dependency behavior, and RouterOS connectivity remain untested.
- The MSVC executable imports `VCRUNTIME140.dll`; whether the required runtime is present on a clean Windows installation is unverified.
- Future releases containing Windows binaries include this testing-status notice in their release notes.

### Known limitations

- Winbox `.jg` catalog retrieval through mproxy `[2, 2]` returned M2 status
  `0xFE0006` on RouterOS 7.20.8 for `interface.jg` and `dhcp.jg`; the mepty
  `as-value` fallback is the working path.
- Raw L2 RoMON capture and multi-hop forwarding are implemented as codecs and
  mesh tables, but have not been validated on a hardware RoMON mesh.
- API-TLS TOFU has unit coverage; live RouterOS certificate rotation was not
  exercised in the CHR lab.

## [0.2.0] - 2026-12-15

### Added

- **Version-aware schema adapter.** `RouterVersion::{V6,V7}` in
  `crates/rustbox-protocol/src/version.rs`, detected from
  `/system/resource/print` and exposed through
  `RouterBackend::router_version` (`transport.rs`).
- **Routing window (BGP & OSPF).** `routing.rs` provides `UnifiedRoute`,
  `RouteFlags`, `BgpSession`, `OspfInstance`, `OspfArea` and `OspfNeighbor`.
  - Unified RIB: `/routing/route/print` on v7, `/ip/route/print` on v6.
  - BGP: `/routing/bgp/session` + `/routing/bgp/connection` on v7,
    `/routing/bgp/peer` on v6, with `bgp_reset_words` / `bgp_resend_words`.
  - OSPF: `/routing/ospf/instance`, `/area`, `/neighbor`.
  - UI: All/BGP/OSPF/Static filters, CIDR search, coloured session state,
    OSPF areas and neighbours (`crates/rustbox-ui/src/main.rs`).
- **CapsMAN wireless manager.** `capsman.rs` selects
  `/interface/wifi/capsman` (v7 `wifi`) with `/caps-man/manager` fallback,
  plus radios, provisioning and registration tables
  (`/interface/wifi/registration-table` or
  `/caps-man/registration-table`), `kick_client_words` and
  `provision_radio_words`. UI shows controller status, dBm signal colours,
  Kick and Provision.
- **Config Diff and snapshot persistence.**
  - `config_diff.rs`: `normalize_rsc_export` strips timestamp/model comments,
    unfolds `\` continuations and tracks `/menu/path` sections; `diff_rsc`
    computes LCS diffs (`Added`, `Removed`, `Modified`, `Unchanged`);
    `generate_patch` emits a `.rsc` remediation patch.
  - `crates/rustbox-storage/src/snapshots.rs`: `SnapshotStore` persists
    gzip-compressed TOML `RscSnapshot` records per profile id, timestamp and
    RouterOS version, lists newest-first and prunes old entries.
  - UI: Left/Right sources (live router, saved snapshot, another open tab),
    unified/side-by-side views, Save Snapshot and Export/Apply Patch with a
    Safe Mode option.
- **Winbox `mepty` terminal channel** (`m2_session.rs`):
  - `MEPTY_TO = [76]`, login `MEPTY_LOGIN = 0x000A_0065`, data/ACK
    `MEPTY_DATA = 0x000A_0067`.
  - Wide terminal (`key_5 = 512`, `key_6 = 64`), `vt102`, embedded
    `key_11`, cumulative send/receive counters and per-chunk ACKs.
  - Split-sentinel `as-value` execution, ANSI stripping, and concatenated
    `.id=` row splitting.
- **M2 request multiplexing.** `M2Multiplexer` assigns `SYS_REQID`, routes
  replies by request id, maps `SYS_STATUS`/`SYS_ERRNO`/`SYS_ERROR_STR` to
  traps, and sends `SYS_CMD_CANCEL` on cancel/drop.
- **M2 catalog framework.** `M2Catalog`, `M2HandlerSpec`, `M2Verb`,
  `M2Plan` translate API paths/verbs/attributes to `SYS_TO`, `SYS_CMD` and
  field TLVs; `JgCatalog` uses the `RBJG1` cache codec with
  `rustbox-storage::CatalogCache`.

### Fixed

- **M2 cryptography and framing** verified against RouterOS 7.20.8:
  - 20-byte HMAC-SHA1 key (was truncated to 16).
  - HMAC covers the plaintext M2 message only; no sequence/IV/ciphertext.
  - Random 16-byte IV; AES-128-CBC; `pad+1` bytes of `pad`.
  - `u8` `SYS_REQID` and `u8` small `SYS_CMD`.
  - Idle completion for non-streaming M2 replies; streaming verbs stay open
    until cancelled.
- **Empty API boolean flags** (`=dynamic=`, `=established=`, `=active=`) are
  treated as `true` in `commands.rs`, `diagnostics.rs`, `routing.rs`,
  `capsman.rs` and `rustbox-ui/src/model.rs`.
- **`/export` over API.** RouterOS returns no rows for `/export`; RustBox
  now exports to a temporary `.rsc` file, reads `/file/print` `contents`,
  and removes the file (`export_via_file` in `rustbox-ui/src/backend.rs`).
- **`packaging/install-linux.sh`:** builds as `$SUDO_USER` under sudo,
  resolves `setcap`/`getcap` via `/usr/sbin:/sbin`, applies and verifies
  `cap_net_raw+ep`, removes a shadowing `~/.local/bin/rustbox`, and refreshes
  desktop/icon caches.

### Tests

- `cargo test --workspace`: **185 passed, 9 ignored**.
  - `rustbox-discovery`: 43
  - `rustbox-protocol`: 110
  - `rustbox-storage`: 8
  - `rustbox-ui`: 24
  - `chr_live` integration: 9 ignored (require the QEMU CHR lab).
- `crates/rustbox-protocol/tests/chr_live.rs` covers API login/resource/Safe
  Mode/RoMON, all MDI query paths, firewall CRUD/move, streaming cancellation,
  BGP/OSPF/CapsMAN, Config Diff/snapshots and Winbox 8291.

## [0.1.0] - 2026-12-14

### Added

- **Cargo workspace:** `rustbox-protocol`, `rustbox-discovery`,
  `rustbox-storage`, `rustbox-ui`.
- **Unified backend abstraction:** `RouterBackend` / `BackendStream`
  (`rustbox-protocol/src/transport.rs`), with `Arc<dyn RouterBackend>` in the
  UI so API and Winbox sessions are interchangeable.
- **RouterOS API (8728) and API-TLS (8729):** tagged request multiplexing,
  `.tag` correlation, `!re`/`!done`/`!trap`/`!fatal` handling, `/cancel`,
  plaintext v6.43+ login and MD5 challenge-response. TLS uses trust-on-first-use
  SHA-256 certificate pinning (`TlsPolicy::Tofu`, `TofuCertificate`) with
  `tls_fingerprint_sha256` and `ca_cert_path` in `RouterProfile`.
- **Winbox 8291 foundations:** M2 TLV codec (`m2.rs`), chunk framing, EC-SRP5
  Curve25519-Weierstrass handshake (`winbox.rs`), AES-128-CBC/HMAC-SHA1
  encrypted stream, `M2Transport` and EC-SRP5/m2 tests.
- **MNDP discovery (UDP 5678):** `mndp.rs` parses the 4-byte header and TLVs
  (MAC, identity, version, platform, uptime LE, board, IPv6, interface,
  IPv4), with unknown-TLV safety and neighbour aggregation/pruning.
- **MAC-Telnet:** 22-byte header codec, control packets
  (`0x563412FF`), reliable counters/ACKs/retransmission, `MacTelnetSession`,
  UDP 20561 and NIC-bound raw Ethernet transport.
- **Raw L2 and RoMON:** `pnet` Ethernet frames (`0x8822` MAC-Telnet,
  `0x88BF` RoMON), privilege degradation, `RomonPacket`, `MultiHopRomonFrame`,
  `RomonMeshTable` with Dijkstra pathing, and a gateway SSH bridge using
  `/tool/romon/ssh`.
- **Credential storage:** `keyring` for OS secrets with `secrecy::SecretString`
  and `zeroize::Zeroizing`; TOML metadata only, no passwords.
- **MDI desktop UI:** `eframe`/`egui` with multi-router tabs, draggable
  windows, Interfaces, IP Addresses, Routes, Firewall, DHCP, Bridge, Files,
  Log, Queues, WireGuard, ARP/DNS, Backup, IPv6, WiFi, Torch, Ping,
  Traceroute, Batch Script and Terminal windows, per-router geometry,
  Ctrl+K palette and Ctrl+B Safe Mode.
- **Packaging and CI:** Linux install script, Arch `PKGBUILD`, Windows
  installer and Npcap notes, `.desktop` entry, SVG/ICO icons, QEMU CHR lab
  scripts, and GitHub Actions release builds.

[Unreleased]: https://github.com/afrizal1211/Rustbox/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/afrizal1211/Rustbox/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/afrizal1211/Rustbox/releases/tag/v0.1.0
