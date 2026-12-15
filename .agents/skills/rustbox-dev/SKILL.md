---
name: rustbox-dev
description: Develop RustBox, a native Rust/egui MikroTik Winbox-style desktop client. Use when working on RouterOS API words, MNDP discovery, MAC-Telnet Layer 2 frames, tokio/egui MDI architecture, or encrypted credential storage in this repository.
---

# RustBox development

RustBox is a cross-platform MikroTik management client written in Rust.
The UI is immediate-mode egui; all network work runs on tokio.

## Workspace layout

```
rustbox/
  Cargo.toml                 workspace root
  crates/
    rustbox-protocol/       RouterOS API words, MNDP, login handshakes
    rustbox-discovery/      MNDP listener + neighbor table, raw L2 access
    rustbox-storage/        TOML metadata + OS keychain secrets
    rustbox-ui/             eframe/egui MDI application
```

Keep protocol parsing free of UI and I/O. Keep tokio tasks out of the
egui render thread.

## Protocol notes (verified against RouterOS 6.49-7.26)

### RouterOS API word

A word is a variable-length byte count followed by that many bytes.
A sentence is words terminated by a zero-length word.

| Length range        | Prefix                                        |
|---------------------|-----------------------------------------------|
| `< 0x80`            | 1 byte: length                                |
| `< 0x4000`          | 2 bytes: `0x80 \| length` big-endian           |
| `< 0x200000`        | 3 bytes: `0xC0 \| length` big-endian           |
| `< 0x10000000`      | 4 bytes: `0xE0 \| length` big-endian           |
| `<= u32::MAX`       | 5 bytes: `0xF0` + 4-byte big-endian length     |

### MNDP (UDP 5678)

- 4-byte header first (announcement counter, sender byte order). Skip it.
- Then TLVs: `u16 type` big-endian, `u16 length` big-endian, value.
- A request has header `00 00 00 00` and/or an empty TLV 6.
- Never parse by TLV position; order changes between versions.

| Type | Field          | Encoding                     |
|------|----------------|------------------------------|
| 1    | MAC address    | 6 bytes                      |
| 5    | Identity       | UTF-8                        |
| 7    | Version        | UTF-8                        |
| 8    | Platform       | UTF-8                        |
| 10   | Uptime         | `u32` **little-endian**      |
| 11   | Software ID    | UTF-8                        |
| 12   | Board          | UTF-8                        |
| 15   | IPv6 address   | 16 bytes, may repeat         |
| 16   | Interface name | UTF-8                        |
| 17   | IPv4 address   | 4 bytes                      |
| 19   | TTL            | 1 byte                       |

Unknown TLV types must be skipped by length, never panic.

### Login

- RouterOS >= 6.43: send `/login` with `=name=` and `=password=`.
- Older: send `/login` with `=name=`, receive `=ret=<hex challenge>`,
  then send `/login` with `=name=` and
  `=response=00<md5(0x00 || password || challenge)>` as hex.

### Layer 2 (EtherType 0x8822)

MAC-Telnet payload header is 22 bytes:

```
0     version (1)
1     packet type (1): 0 session-start, 1 data, 2 ack, 4 ping, 5 pong, 255 end
2     source MAC (6)
8     destination MAC (6)
14    session key (u16 BE)      // client -> server
16    client type (2) = 00 15  // server -> client swaps 14 and 16
18    counter (u32 BE)
22    payload
```

Control payload: magic `56 34 12 FF`, type `u8`, length `u32` BE, data.

Raw sockets need root, `CAP_NET_RAW`, or Administrator. On failure the UI
must degrade to IP-only mode with an explicit warning.

## Architecture rules

- Network tasks send commands through bounded `tokio::sync::mpsc`.
- Telemetry snapshots go to the UI through `tokio::sync::watch` or
  `Arc<RwLock<AppState>>`; the render loop never awaits.
- Each MDI window has a stable unique id and persisted position/size.
- Passwords never enter TOML/JSON. Store only metadata in the config file
  and the secret in the OS keychain via `keyring`.

## Commands

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p rustbox-ui
```

## Slice 4 conventions

### Firewall move semantics

Firewall `move` sentences always carry object ids, never row numbers:

```text
/ip/firewall/filter/move
=numbers=<source_id>
=destination=before:<target_id>   // insert before
=destination=<target_id>          // place after (also the id form)
```

`move_up` inserts before the previous rule; `move_down` places after the
next rule. Builders live in `rustbox-protocol::commands`.

### Bounded telemetry buffers

Interface traffic history is a bounded `VecDeque` holding the last 60
one-second samples (`history::TrafficHistory`). Evict from the front once
capacity is exceeded; never grow without a cap. The same rule applies to
terminal scrollback.

### Destructive-action gates

Reboot, shutdown, removals, and other irreversible RouterOS commands must
pass through a modal confirmation dialog before anything is sent. Store
the pending action on the app and only execute it from the confirm handler.

## Slice 5 conventions

### Streaming `/cancel` lifecycle

Every streaming command (`/tool/torch`, `/ping`, `/tool/traceroute`)
returns an `ApiStream` with a tag. Stop, window close, and disconnect must
all send `/cancel` with `=tag=<id>` exactly once and drop the receiver.
`rustbox-ui::backend::spawn_stream` owns that lifecycle; the window only
sends a stop signal. A stream that finishes on its own must not be
cancelled afterwards.

### Reconnect backoff bounds

Unexpected L3 transport loss enters
`SessionState::Reconnecting { attempt, retry_after }`. Backoff starts at
500 ms and doubles (500 ms, 1 s, 2 s, 4 s, 8 s) capped at 15 s. Explicit
user disconnect cancels the loop. Pollers are re-spawned on reconnect.
The policy lives in `rustbox-protocol::backoff` with unit tests.

### Safe Mode

Safe Mode uses the RouterOS 7.18+ scriptable menu:
`/safe-mode/take`, `/safe-mode/release` (commit), `/safe-mode/unroll`
(rollback). The UI shows an amber badge while held. An unexpected
disconnect rolls back uncommitted changes by design.

### Window geometry persistence

`RouterProfile::windows` stores one `WindowGeometry` per MDI window:
open flag, `[x, y]`, `[width, height]`. Geometry is captured from each
`egui::Window` response rect and saved on disconnect, on reconnect, and
on exit. Restore applies position/size as `default_pos` / `default_size`.

## Slice 6 conventions

### Multi-tab isolation

Each router lives in its own `RouterTab`: session, supervisor, UI channel,
window flags, geometry, terminal and Safe Mode state. Only the active tab
is swapped into the workspace fields; parked tabs keep their own tokio
receiver so their supervisor events never leak into another tab. Closing a
tab cancels its supervisor, stops its pollers, closes its terminal, and
persists its geometry. `Ctrl+K`, `Ctrl+B` and `Esc` always act on the active
tab.

### Raw L2 transport fallback

`MacTelnetSession::connect_on_interface` first tries a `pnet` raw Ethernet
path bound to the ingress NIC. If raw-socket privileges are missing it
falls back to the ordinary UDP broadcast socket on port 20561 without
failing the connection. Raw framing lives in `rustbox-discovery::raw_l2`
and is covered by IPv4/UDP checksum tests. Never require CAP_NET_RAW for a
normal IP session.

### Streaming diagnostics

Torch, ping and traceroute streams must be cancelled with `/cancel` and
`=tag=<id>` when their window closes, when Stop is pressed, and when the
tab is parked or closed. Rows are bounded in the UI.

## Slice 7 conventions

### RouterBackend abstraction

`rustbox-protocol::transport::RouterBackend` is the common shape for
router connections: `execute(words) -> BackendStream`, `BackendStream::next`,
`cancel`, and `close`. `RouterOsSession` implements it today. New
transports must implement the trait instead of leaking socket details
into the UI.

### Winbox M2 framing

Winbox port 8291 carries chunked M2 messages:

```text
chunk: [len: u8][tag: u8][payload; len bytes]
       tag 0x01 = plain first chunk, 0x06 = encrypted first chunk,
       0xFF = continuation; len 0xFF = full chunk, fewer = last chunk
```

The assembled plain payload is `[body_len: u16 BE][M2 message]`.
M2 messages are `b"M2"` plus TLVs with a four-byte header
`[key_low, key_high, namespace, type]`. Namespaces: `0xFF` system,
`0xFE` session, `0x00` user. String/raw/message lengths are one byte when
the type's low bit is set, otherwise two-byte little-endian. Integer
values are little-endian.

### RoMON

RoMON uses EtherType `0x88BF` and destination MAC `01:80:C2:00:88:BF`.
The payload starts `[version][command][u16 BE length][body]`. RoMON ids
are displayed as MAC addresses. The loader's "Via RoMON" option marks the
router tab with a `RoMON` badge. Multi-hop forwarding must preserve the
hop vector and encapsulate the inner MAC-Telnet or Winbox M2 frame
unchanged.

### EC-SRP5 and encrypted M2

Winbox authentication is a Curve25519 handshake in Weierstrass form, not
plain X25519. Auth exchanges use `[len: u8][0x06][payload]`:

1. Client: `username\0 || public_x(32) || parity(1)`.
2. Server: `server_public_x(32) || parity(1) || salt(16)`.
3. Client: `SHA256(J || Z)` confirmation, where `J = SHA256(client_x || server_x)`.
4. Server: `SHA256(J || client_confirmation || Z)`.

The password verifier is `SHA256(salt || SHA256("user:password"))`; keep
all intermediate buffers in `Zeroizing`. Stream keys come from HKDF-SHA1
with the two documented direction magic strings.

Encrypted M2 payloads are `[enc_len: u16 BE][IV: 16][AES-128-CBC
ciphertext]`. The plaintext is `M2 message || HMAC-SHA1(message)`, padded
with `pad+1` bytes of value `pad`. The HMAC key is 20 bytes, the IV is
random per frame, and RouterOS does not put a sequence number on the wire;
the HMAC covers the plaintext only. `SYS_REQID` is a `u8`; small `SYS_CMD`
values are `u8`, larger ones `u32`. Reject bad HMACs and keep local
per-direction counters for diagnostics only.

### M2 catalog and `as-value` fallback

`JgCatalog` caches per-path handler data (`SYS_TO`, field id to name,
reverse map) in an `RBJG1` binary blob persisted by
`rustbox-storage::CatalogCache`. `M2Multiplexer` assigns a monotonic
`SYS_REQID`, routes replies from a background reader task into per-request
channels, maps `SYS_STATUS`/`SYS_ERRNO`/`SYS_ERROR_STR` to traps, and sends
`SYS_CMD_CANCEL` on stream cancel or drop. When a path is not cached,
RustBox falls back to the built-in terminal channel (`SYS_TO = [1, 4]`)
running `:put [<path>/<verb> as-value]` and parsing `;key=value` rows,
with `\;` escapes and `.id` keys preserved.

### mepty terminal details (verified on RouterOS 7.20.8)

- Open with `SYS_TO = [76]`, `SYS_CMD = 0x0A0065`, wide dimensions
  (`key_5` columns, `key_6` rows), `key_7 = "vt102"`, embedded
  `key_11 = M2{key_1=0}`, and `key_1 = password`. The reply carries
  `SESSION_ID` in namespace `0xFE`.
- Run commands with `SYS_CMD = 0x0A0067`, `SESSION_ID`, a cumulative
  `key_3` send counter, and `key_2` raw command bytes. ACK every output
  chunk with `key_3 = cumulative received bytes` and no `key_2`.
- Wrap fallback output in sentinels, but **split the sentinel literals in
  the command text** (`"<<<RB_BE" . "GIN>>>"`) so the echoed command line
  does not match the sentinel detector.
- `as-value` arrays are concatenated on one line; a new `.id=` starts a
  new object. A `print` reply may have no explicit `SYS_STATUS`, so idle
  completion is used for non-streaming requests while streaming verbs stay
  open until cancelled.
- The mproxy file handler `[2, 2]` with `SYS_CMD = 3` and `key_1 = <name>.jg`
  returned M2 status `0xFE0006` on RouterOS 7.20.8, so `.jg` catalog
  population is not wired; mepty is the working fallback.

### RoMON mesh

`MultiHopRomonFrame` is a source-routed `0x88BF` envelope:
`version(1) packet_type(1) ttl(1) hop_count(1) src(6) dst(6)
hops(6*N) inner_proto(2 BE) payload_len(4 BE) payload`, with
`hop_count <= 16` and inner protocols MAC-Telnet (`0x0001`) or Winbox M2
(`0x0002`). `RomonMeshTable` stores advertisements (id, identity, board,
cost, ingress NIC, last-seen) and resolves hop chains with Dijkstra,
pruning entries by age. Gateway `/tool/romon/discover` and
`/tool/romon/neighbor/print` rows are parsed into `RomonAgent` values.

## Slice 6/7 UI integration rules

### Transport selector

The Loader connection bar selects `Auto`, `API (8728)`, `API-TLS (8729)`,
`Winbox (8291)`, or `L2 MAC-Telnet`; the choice is stored on
`RouterProfile::protocol`. A `:8291` port forces Winbox mode. All MDI
queries go through `Arc<dyn RouterBackend>` so API and M2 transports are
interchangeable. Winbox connects with EC-SRP5, loads/saves the `RBJG1`
catalog cache, then runs through `M2Multiplexer`.

### RoMON gateway bridge

With `Via RoMON`, gateway discovery uses `/tool/romon/discover` and
`/tool/romon/neighbor/print` (10-second bound, then `/cancel`). A selected
agent is opened through the gateway SSH PTY with
`/tool/romon/ssh address=<romon_id> user=<login>`; the hop chain is shown
in the tab badge and telemetry bar. Raw L2 RoMON uses the ingress NIC.

### Windows specifics

The UI is built with `windows_subsystem = "windows"` in release and embeds
`packaging/rustbox.ico` through `winresource` in `build.rs`. Display Npcap
NIC names by their description, never the raw `\\Device\\NPF_{GUID}`.
Layer 2 needs Npcap and Administrator; otherwise stay IP-only and show
the Npcap hint. Keyring uses `windows-native` on Windows and
`sync-secret-service` + `linux-native` on Linux.

### Live CHR integration tests

`crates/rustbox-protocol/tests/chr_live.rs` holds `#[ignore]` tests for
API login, resource polling, Safe Mode rollback, RoMON discovery, Winbox
EC-SRP5 login, catalog-cache persistence, and an interface query. Start
the lab with `CHR_IMG=... ./scripts/chr-lab.sh`, then run
`cargo test --workspace -- --ignored`. Endpoints default to
`127.0.0.1:18728` (API) and `127.0.0.1:18291` (Winbox); override with
`CHR_API`, `CHR_WINBOX`, `CHR_USER`, `CHR_PASS`.

### Live-wire findings

- API boolean flags can arrive as an empty value (`=dynamic=`), which
  means true. Parsers accept `""`, `"true"`, and `"yes"`.
- `/export` returns no rows over the API. Export to a file and read
  `/file/print` `contents` instead, then remove the file.
- Winbox EC-SRP5 authentication completes against CHR. M2 `print`
  commands work through a direct handler or the mepty terminal fallback
  (`SYS_TO = [76]`, login `0x0A0065`, data/ACK `0x0A0067`).
- CHR interface names are driver-dependent; detect the transit NIC by
  the management address instead of hardcoding `ether2`.

## v0.2.0 architecture rules

- **Version first.** `RouterVersion::detect` reads the `/system/resource/print`
  `version` field and is exposed through `RouterBackend::router_version`.
  Every routing, BGP, OSPF, CapsMAN and WiFi path is selected from it; never
  hardcode a v7-only path.
- **Routing models** live in `rustbox-protocol::routing` (unified RIB, BGP
  sessions, OSPF instance/area/neighbor) and **CapsMAN** in
  `rustbox-protocol::capsman` (WiFi v7 with legacy wireless fallback).
  Parsers accept both generations' field spellings.
- **Config Diff** uses `rustbox-protocol::config_diff`: normalize the export
  (drop timestamp/model comments, unfold `\` continuations, track `/menu`
  sections), LCS diff, then generate a patch. Snapshots are gzip-compressed
  TOML stored by `rustbox-storage::SnapshotStore` and pruned newest-first.
- **Patch application** goes through the batch runner; Safe Mode must be
  taken before the patch when the user selects it.

## Security and lifecycle hardening

- **TLS is TOFU, never accept-any.** `TlsPolicy::Tofu` pins a SHA-256
  certificate fingerprint. Unknown or changed certificates surface a
  prompt; only an explicit user confirmation stores the fingerprint in
  `RouterProfile::tls_fingerprint_sha256`.
- **Secrets are typed.** Passwords crossing a module boundary use
  `secrecy::SecretString`; editable buffers use `zeroize::Zeroizing<String>`.
  Never put a password in `Debug`, logs, or TOML.
- **Tasks are owned.** Each `RouterTab` has a `CancellationToken` (with a
  `DropGuard`) and a `JoinSet`. Closing a tab cancels pollers, supervisors
  and streams, sends `/cancel` for active API streams, then aborts tasks.
- **Telemetry is a snapshot.** The 1-second resource poll writes through
  `tokio::sync::watch`; the egui loop only reads the latest value.

