# RustBox v0.2.0

RustBox is a native, lightweight MikroTik Winbox-style desktop client written
in Rust. It targets RouterOS v6.43+ and v7 on Linux and Windows and combines a
multi-router MDI workspace with RouterOS API, TLS, Winbox M2, MNDP,
MAC-Telnet and RoMON transports.

> **Vibecoded.** RustBox was built through iterative AI-assisted pair
> programming: each protocol slice was designed, implemented, reviewed and
> corrected in conversation. Correctness is backed by automated tests and a
> QEMU RouterOS CHR lab harness rather than by the absence of mistakes.

## v0.2.0 highlights

- **Routing window (BGP & OSPF):** version-aware unified RIB, BGP sessions with
  state badges and Reset/Resend, OSPF instances, areas and neighbours.
- **CapsMAN:** RouterOS v7 `wifi` CAPsMAN with legacy `caps-man` fallback,
  radios, provisioning, live registrations, dBm colouring, Kick and Provision.
- **Config Diff & snapshots:** normalized `.rsc` exports, LCS diffs,
  side-by-side/unified views, gzip snapshot persistence and patch
  export/application with an optional Safe Mode step.
- **Winbox 8291 `mepty` channel:** `SYS_TO = [76]`, login `0x0A0065`,
  data/ACK `0x0A0067`, flow control, sentinel `as-value` execution and
  concatenated-row parsing.
- **Version-aware schema adapter:** `RouterVersion::{V6,V7}` exposed through
  `RouterBackend::router_version`.
- **Multi-router tabs:** each router keeps its own session, windows, geometry,
  terminal, Safe Mode state and reconnect supervisor.

## Verification & Evidence Matrix

| Check | Command | Result |
|---|---|---|
| Formatting | `cargo fmt --all -- --check` | Clean |
| Lints | `cargo clippy --workspace --all-targets -- -D warnings` | 0 warnings |
| Tests | `cargo test --workspace` | **185 passed, 9 ignored** |
| Release build | `cargo build --release --bin rustbox` | Clean, `target/release/rustbox` |
| Test inventory | `cargo test --workspace -- --list` | 194 listed test entries |

Per-crate unit results from the same run: `rustbox-discovery` 43,
`rustbox-protocol` 110, `rustbox-storage` 8, `rustbox-ui` 24. The 9 ignored
tests are the live CHR suite in
`crates/rustbox-protocol/tests/chr_live.rs`.

### Live QEMU RouterOS 7.20.8 CHR checks

The lab runs `chr-gw` and `chr-leaf`. API endpoints are `127.0.0.1:18728` and
`127.0.0.1:28728`; Winbox is `127.0.0.1:18291` and `127.0.0.1:28291`.

| Area | Live evidence | Result |
|---|---|---|
| API login, resource, version, Safe Mode rollback, RoMON discover | `chr_api_login_resource_safe_mode_and_romon` | **PASS** |
| All MDI query paths over API | `live_chr_all_mdi_query_paths` | **PASS** |
| Firewall CRUD and `move` ordering | `live_chr_firewall_crud_and_move` | **PASS** |
| Ping / Torch / Log-follow streaming and `/cancel` | `live_chr_streaming_and_cancel_cleanup` | **PASS** |
| BGP AS65001/65002, OSPF Area `0.0.0.0`, learned RIB prefix, CapsMAN | `live_chr_bgp_ospf_area0_and_capsman` | **PASS** |
| Config Diff, `SnapshotStore` save/load/prune, patch generation | `live_chr_config_diff_and_snapshot` | **PASS** |
| Winbox 8291 EC-SRP5, catalog cache, interface query | `chr_winbox_ec_srp5_catalog_and_interface_query` | **PASS** |
| Winbox 8291 resource/identity/interface/address queries | `winbox_wire_probe_known_handlers` | **PASS** |
| API-TLS TOFU pinning and certificate rotation | Unit test `tofu_pins_first_certificate_and_rejects_rotation` | Unit **PASS**; live rotation not run |
| Raw L2 RoMON mesh / multi-hop forwarding | `romon_mesh` unit tests | Codec **PASS**; hardware mesh not validated |

## Documented scope & known boundaries

- On RouterOS 7.20.8, the mproxy file handler `[2, 2]` with `SYS_CMD = 3` and
  `key_1 = <name>.jg` returned M2 status `0xFE0006` for `interface.jg` and
  `dhcp.jg`. `.jg` catalog population is therefore not wired; RustBox uses
  its built-in catalog plus the mepty `as-value` fallback.
- Direct M2 handler ids are router/version-specific. `/system/identity`,
  `/interface` and `/ip/address` are served live through mepty; only
  `/system/resource` uses a direct handler in the verified path.
- The offline M2 crypto regression vector is reference-generated from the
  public protocol implementation, not captured RouterOS ciphertext. A live
  capture with recoverable session keys is not committed.
- Raw L2 RoMON capture, multi-hop encapsulation and `/tool/romon/ssh` are
  implemented at the codec/mesh/UI level, but a real multi-hop RoMON mesh was
  not available for hardware validation.
- API-TLS certificate rotation was not exercised against a live CHR; TOFU
  acceptance and mismatch rejection are unit-tested.
- The CHR lab used for this audit runs RouterOS **7.20.8**; the audit target
  mentioned 7.18.2.
- RouterOS interface naming in QEMU is driver-dependent; the live test detects
  the transit NIC instead of assuming `ether2`.

## Installation

### Linux

```sh
./packaging/install-linux.sh --system --setcap
```

This builds as `$SUDO_USER` when run under sudo, installs to
`/usr/local/bin/rustbox`, installs the desktop entry and icon, and applies and
verifies `cap_net_raw+ep` for Layer 2 access. Without `--setcap`, RustBox still
works in IP-only mode.

### Windows

1. Install [Npcap](https://npcap.com) for Layer 2 discovery.
2. Build or download `rustbox.exe`, then run:

```powershell
powershell -ExecutionPolicy Bypass -File packaging\install-windows.ps1
```

Raw MAC-layer features need Npcap and Administrator; without them the UI shows
an IP-only hint. Arch users can use `packaging/PKGBUILD`.

## Credits

Built with `eframe`/`egui` and `egui_plot`; `tokio`; `pnet`; `rustls` and
`tokio-rustls`; `russh`; RustCrypto `aes`, `cbc`, `sha1`, `sha2`, `hmac` and
`md-5` (plus the HKDF construction); `num-bigint`/`num-traits`; `zeroize`;
`secrecy`; `keyring`; `serde`/`toml`; `rfd`; `winresource`; `flate2`.

Protocol knowledge comes from MikroTik RouterOS documentation and the
community reverse-engineering ecosystem, including MAC-Telnet, RoMON
documentation, Margin Research's MikroTik authentication research, tik4net's
Winbox findings, and the winbox-terminal-protocol project.

## License

MIT. See [LICENSE](LICENSE).
