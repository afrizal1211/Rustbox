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

The application ships prebuilt releases for Linux and Windows. macOS is
unsupported in prebuilt releases but can be compiled locally from source.
Layer 2 features need `CAP_NET_RAW` on Linux or Npcap + Administrator on
Windows; without those RustBox degrades cleanly to IP-only mode.

## Building from Source

Prerequisites: Rust `stable` (via [rustup](https://rustup.rs)), Git, and a C
toolchain for your platform.

### Linux

Arch / EndeavourOS:

```sh
sudo pacman -S --needed base-devel pkgconf libxkbcommon libxkbcommon-x11 gtk3 dbus
```

Debian / Ubuntu:

```sh
sudo apt update
sudo apt install -y build-essential pkg-config libxkbcommon-dev \
    libxkbcommon-x11-dev libgtk-3-dev libdbus-1-dev
```

### Windows

Install Rust stable with the MSVC toolchain and the Visual Studio C++ build
tools, plus [Npcap](https://npcap.com) for Layer 2 access. For the Npcap SDK,
extract it and point `LIB` at the 64-bit libraries before building:

```powershell
$env:LIB = "C:\npcap-sdk\Lib\x64;$env:LIB"
```

### Build

```sh
git clone https://github.com/afrizal1211/Rustbox.git
cd Rustbox
cargo build --release --bin rustbox
```

The binary is `target/release/rustbox` (`rustbox.exe` on Windows).

### macOS

macOS is unsupported in prebuilt releases, but it can be compiled locally
from source with Xcode command-line tools and Rust stable:

```sh
xcode-select --install
cargo build --release --bin rustbox
```

Raw Layer 2 access may require elevated BPF permissions.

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
and corrected in conversation. Correctness is backed by 178 passing tests
(plus opt-in live tests) and a QEMU RouterOS CHR lab harness for integration
checks.

## v0.2.0 highlights

- **Version-aware schema adapter:** detects RouterOS v6 vs v7 at session
  init and selects the matching routing, BGP, OSPF and CapsMAN API paths.
- **Routing window:** unified RIB with BGP/OSPF/static filters and prefix
  search, BGP session state badges with reset, and OSPF instances, areas
  and neighbors.
- **CapsMAN window:** controller status, managed radios, provisioning rules
  and live registrations with signal quality colours, kick and provision
  actions.
- **Config Diff window:** live router, saved snapshot or another open tab
  on each side; unified or side-by-side diff; gzip snapshot persistence;
  export or apply the generated `.rsc` patch, optionally in Safe Mode.


## Live CHR integration tests

The live tests are ignored by default. They need a two-node RouterOS CHR
lab reachable on localhost.

```sh
# Download a RouterOS CHR image, then:
CHR_IMG=/path/to/routeros-chr.img ./scripts/chr-lab.sh
# In another terminal:
cargo test --workspace -- --ignored
```

Windows equivalent:

```powershell
# Download a RouterOS CHR image, then either:
$env:CHR_IMG = "C:\images\chr-7.20.8.img"
# or place images\chr-<version>.img and set the version (default 7.20.8):
$env:CHR_VER = "7.20.8"
.\scripts\chr-lab.ps1
```

Default endpoints:

| Service | Host |
|---|---|
| chr-gw API | `127.0.0.1:18728` |
| chr-gw Winbox | `127.0.0.1:18291` |
| chr-gw SSH | `127.0.0.1:12222` |
| chr-leaf API | `127.0.0.1:28728` |
| chr-leaf Winbox | `127.0.0.1:28291` |

Override with `CHR_API`, `CHR_WINBOX`, `RUSTBOX_CHR_LEAF_API`, `CHR_USER`,
`CHR_PASS`.

The Safe Mode rollback test needs RouterOS 7.18 or newer and takes
roughly ten seconds.

## Wire-level notes (RouterOS 7.20.8 CHR audit)

- API boolean attributes with an empty value mean true (`=dynamic=`).
  Parsers accept `""`, `"true"` and `"yes"`.
- `/export` over the API returns no rows. RustBox runs
  `/export file=<name>`, reads the `.rsc` contents from `/file/print`, and
  removes the temporary file.
- Winbox 8291: EC-SRP5 authentication completes against CHR, and encrypted
  M2 replies decode successfully. `SYS_REQID` is a `u8`, the HMAC key is
  20 bytes, and HMAC covers the plaintext M2 message only (random IV, no
  on-wire sequence). `/system/resource/print`, `/system/identity/print`,
  `/interface/print` and `/ip/address/print` have all been exercised live;
  the latter two run through the mepty terminal fallback. Static `.jg`
  catalog retrieval via mproxy `[2,2]` returned M2 status `0xFE0006` on
  7.20.8, so the catalog cache is not populated from the router yet.
- CHR NIC naming is driver-dependent; the live tests detect the transit
  interface instead of assuming `ether2`.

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

## Security

See [SECURITY.md](SECURITY.md) for supported versions, transport trust
boundaries and private vulnerability reporting, and
[SECURITY_AUDIT.md](SECURITY_AUDIT.md) for the audit findings and fixes.

## License

MIT. See [LICENSE](LICENSE).

## Changelog

See [CHANGELOG.md](CHANGELOG.md) and the
[v0.2.0 release notes](RELEASE_NOTES_v0.2.0.md).
