# RustBox

Native, lightweight MikroTik Winbox-style desktop client written in Rust.

- **UI:** eframe/egui MDI workspace with multi-router tabs
- **Protocols:** RouterOS API (8728/8729), Winbox M2 (8291), MNDP, MAC-Telnet, RoMON
- **Platforms:** Linux, macOS, Windows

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

## License

MIT. See [LICENSE](LICENSE).
