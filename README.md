# RustBox

Native, lightweight MikroTik Winbox-style desktop client written in Rust,
targeting RouterOS v6.43+ and v7.

RustBox is a multi-router MDI workspace: every router gets its own tab with
independent windows, geometry, terminal, Safe Mode state and reconnect
supervisor. It speaks several MikroTik transports:

- **RouterOS API / TLS (8728/8729):** length-prefixed API words, plaintext
  login for v6.43+ and MD5 challenge-response for older builds, with
  Trust-On-First-Use SHA-256 certificate pinning for TLS.
- **Winbox M2 (8291):** chunked M2 TLV framing, EC-SRP5 authentication, an
  AES-128-CBC + HMAC-SHA1 encrypted session, handler-catalog translation and
  an `as-value` terminal fallback for paths the catalog does not know.
  Winbox coverage is experimental and validated against the CHR lab.
- **MNDP (UDP 5678):** live neighbor discovery with interface, identity,
  version, platform, board, MAC, IPv4/IPv6 and uptime.
- **MAC-Telnet (raw Ethernet 0x8822 / UDP 20561):** 22-byte MAC-Telnet
  header, control packets, cumulative counters, ACKs, retransmission and
  keepalive, over a NIC-bound raw `pnet` path when permitted.
- **RoMON (0x88BF):** multicast discovery, source-routed multi-hop frames,
  a Dijkstra mesh table, gateway discovery and an SSH-based gateway bridge.

The application runs on Linux and Windows (macOS builds are also produced).
Layer 2 features need `CAP_NET_RAW` on Linux or Npcap + Administrator on
Windows; without those RustBox degrades cleanly to IP-only mode.

## Build

```sh
cargo build --release --bin rustbox
```

The binary is `target/release/rustbox` (`rustbox.exe` on Windows).

## Run

```sh
cargo run --bin rustbox
# or
target/release/rustbox
```

## Install

- Linux: `packaging/install-linux.sh` (add `--system` for `/usr/local`, `--setcap` for raw L2)
- Windows: `powershell -ExecutionPolicy Bypass -File packaging\install-windows.ps1`
- Arch: `packaging/PKGBUILD`

Layer 2 discovery (MAC-Telnet, raw RoMON) needs `CAP_NET_RAW` on Linux or
Npcap + Administrator on Windows. Without it RustBox stays in IP-only mode.

## Vibecoded

RustBox was **vibecoded**: it was built through iterative AI-assisted pair
programming, where each protocol slice was designed, implemented, reviewed
and corrected in conversation. Correctness is backed by 158 passing tests
(plus opt-in live tests) and a QEMU RouterOS CHR lab harness for integration
checks.

## Live CHR integration tests

The live tests are ignored by default. They need a two-node RouterOS CHR
lab reachable on localhost.

```sh
# Download a RouterOS CHR image, then:
CHR_IMG=/path/to/routeros-chr.img ./scripts/chr-lab.sh
# In another terminal:
cargo test --workspace -- --ignored
```

`scripts/chr-lab.ps1` is the Windows equivalent. Default endpoints:

| Service | Host |
|---|---|
| node1 API | `127.0.0.1:18728` |
| node1 Winbox | `127.0.0.1:18291` |
| node2 API | `127.0.0.1:18729` |
| node2 Winbox | `127.0.0.1:18292` |

Override with `CHR_API`, `CHR_WINBOX`, `CHR_USER`, `CHR_PASS`.

The Safe Mode rollback test needs RouterOS 7.18 or newer and takes
roughly ten seconds.

## Workspace

```
crates/rustbox-protocol   API words, sessions, M2/Winbox, MNDP, diagnostics
crates/rustbox-discovery  MNDP, MAC-Telnet, raw L2, RoMON mesh
crates/rustbox-storage    TOML config, keyring secrets, catalog cache
crates/rustbox-ui         eframe/egui MDI application
```

## Credits & Acknowledgments

RustBox stands on a large Rust ecosystem:

- **GUI:** `eframe` and `egui` (immediate-mode MDI windows, tables and
  plots), `egui_plot`.
- **Async runtime:** `tokio`, `tokio-rustls`, `tokio-util`.
- **Networking:** `pnet` / `pnet_packet` / `pnet_datalink` for raw Ethernet,
  `socket2`, and `rustls` for TLS.
- **Terminal:** `russh` for SSH PTY sessions.
- **Cryptography:** RustCrypto `aes`, `cbc`, `sha1`, `sha2`, `hmac`, plus
  `md-5`; the Winbox HKDF construction and EC-SRP5 curve arithmetic use
  `num-bigint` / `num-traits`.
- **Secret handling:** `zeroize` and `secrecy`.
- **Storage:** `keyring` for OS credentials, `serde` and `toml` for config.
- **Desktop integration:** `rfd` for file dialogs, `winresource` for the
  Windows icon and version resource.
- **Community MikroTik protocol documentation:** MikroTik's RouterOS API and
  RoMON manuals, the MAC-Telnet project, and public Winbox M2 / EC-SRP5
  research (including Margin Research's MikroTik authentication work,
  tik4net's Winbox findings and the winbox-terminal-protocol project).

## License

MIT. See [LICENSE](LICENSE).
