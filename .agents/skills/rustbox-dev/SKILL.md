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

`JgCatalog` caches per-path handler data (`SYS_TO`, field id to
definition, reverse map) in an `RBJG6` binary blob persisted by
`rustbox-storage::CatalogCache` (RBJG1-RBJG5 still decode). `M2Multiplexer` assigns a monotonic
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
- mproxy `[2, 2]` protocol (verified on RouterOS 7.20.8):
  - `SYS_CMD = 7` opens a static file under `/home/web/webfig/`; user
    `key_1` is the file name. `SYS_CMD = 3` is the package-store variant.
  - The open reply carries `SESSION_ID` (namespace `0xFE`).
  - `SYS_CMD = 4` reads a chunk: include `SESSION_ID` and user `key_2 =
    32768`. Repeat until a short/empty chunk, then release with
    `SYS_CMD = 5`.
  - The `list` catalog is opened as `key_1 = "list"`. It is a JS object
    literal with `name: "..."` / `unique: "..."` per served plugin.
  - Bundles are opened as `<unique>.gz` (fallback `<unique>`), then read the
    same way. `.jg.gz` is gzip; `.jg` may be plain text.
  - Opening the stable plugin name instead of `unique` can stall the whole
    channel. Names must be validated as plain `.jg` filenames.
  - A resolved `path:[44,96]` is a handler address used as `SYS_TO`, not a
    command. Invoke it with `SYS_CMD = 0xFE0004` (getall) and session
    `RecordKey.Flags` (`0xFE000C`) = `0x10000005`.
  - Other verified commands: `0xFE0002` get-one, `0xFE0003` set,
    `0xFE0005` add, `0xFE0006` remove.
  - getall records are carried in the session-namespace message-array
    `0xFE0002`; continuation TLVs `0xFE0003` (u32) and `0xFE0015`
    (message-array) are echoed verbatim on the next request.
  - On 7.20.8 the `[44,96]` handler is inconsistent; the verified native
    interface enumeration path is `/interfaces → [20,0]` (below).
- Offline `.jg` bundle decoding accepts raw, gzip (`0x1f8b`) and zlib
  (`0x78`) data (a leading `true` reply flag is stripped) and extracts
  handler addresses from JS object literals: only `type:'map'` nodes
  register — direct ones carrying their own depth-1 `path:[ ... ]`,
  plus inherit-only references (`inherit:'iface'`, empty path).
  `path:` tokens inside `type:'dynamic'` enums do not register.
  Catalog construction is two-pass (`merge_parsed_bundles`): direct
  registrations first (a `generic:'<anchor>'` definition wins label
  conflicts such as `/interface` = `[20,0]` generic vs `[44,119]`
  PIM), then inheritance resolution against collected generic
  anchors. Unresolved references and conflicts are reported in
  `JgRefreshReport {unresolved, conflicts, complete, coverage,
  unresolved_dynamic}`, never guessed. Conflicts carry a category
  prefix (`[label-conflict-generic-wins|generic-retained|plain-first]`,
  `[anchor-conflict]`, `[schema-field-conflict]`,
  `[schema-enum-conflict]`, `[inherit-conflict]`) plus
  source/hierarchy provenance; losing handlers stay in the winner's
  `alternates`. `complete` tracks handler/inheritance completeness
  only — schema/enum coverage is reported separately.
  `resolve` prefers plural-normalized exact stems. Writes are
  `RBJG3`; `RBJG1`/`RBJG2` still decode. Live 7.20.8 refresh: 9 `.jg`
  bundles decode to 356 entries with `complete=true` (transitive
  anchors resolve, e.g. `ppp → iface → [20,0]`); non-`.jg`
  plugins (icons) are skipped by refresh; partial refresh merges into
  the last known-good catalog instead of replacing it. Empty-name
  maps are labelled by full handler (`/20/41`), never invented names.
- Generic command constants are `0x00FE0002` (get-one) … `0x00FE0006`
  (remove): the session namespace lives in bits 16–23, so the wire
  bytes are `04 00 FE 00`. The grouped literal `0xFE00_0004` =
  `0xFE000004` is a different command the router refuses with status
  `0xFE0009` (NotPermitted) — this typo, present in all five
  constants, was the entire generic-CRUD rejection (verified
  byte-for-byte against tik4net's PoC `NativeGetAll` on CHR 7.20.8).
- `execute()` dispatch: static `M2Catalog` first; on miss with a bare
  print command it resolves the JG catalog and runs a native getall
  (`jg_getall_message`: `SYS_CMD=0x00FE0004`, session `0xFE000C`
  flags), collecting eagerly. Empty/error replies fall back to mepty
  with `fallback_count` incremented; `last_execution_source()`
  reports `JgCatalog`/`M2Catalog`/`MeptyFallback` honestly. Live on
  7.20.8: `/interfaces → [20,0]` returns 6 records natively
  (`JgCatalog`, 0 fallbacks).
- JG field schemas: field declarations live inside map nodes'
  `c:[...]` trees as `{name:'MTU',type:'opt',c:[{type:'number',
  id:'u10064',...}]}`. The `id` string is ftype-prefix + hex full key
  (`id2int`: b/u/q/a/s/m/r + uppercase arrays; suffix parsed hex is
  `(namespace<<16)|key`, so `u10064`→ns1/key100, `r3e9`→ns0/key1001,
  `bfe0008`→FE/key8). Parser captures every `id:` node (name from
  nearest named ancestor or `title:`, ui `type:`, `ro:1`,
  `scale:`/`postfix:`/`relative:1`/`maskid:`/`highid:`) into
  `JgFieldDef`s attached to the map's parsed entry; subtype windows
  (`inherit:'iface'` + `typevalue`) union their fields into the
  generic handler entry. Map entries also capture `nameval:` (label
  field for referenced rows, API-normalized), `autorefresh:`,
  `refreshfilter:`, `typeon:`, ancestor hierarchy, and the source
  plugin `unique` as provenance.
  Record expansion includes **all** namespaces except system (0xFF):
  ns1 generic fields, ns0 subtype fields, FE keys (`.id` =
  FE0001 well-known, `comment` = FE0009). `macaddr` renders colon-hex,
  `flag` renders bool, static `enm` renders its label; unknown fields
  stay `key_<full>` numeric. `decode_jg_record`/`JgRecord` give the
  typed view. Persistence is RBJG6 (RBJG4 plus entry `type_value` and subtype
  labels; RBJG5 = +type_value). RBJG3 decodes with predicate
  expressions dropped to the legacy has-predicates bool, RBJG2 index
  labels decode as array-form variants, RBJG1 as name-only fields.
- JG enums (Milestone 5, verified on the 7.20.8 roteros/ppp bundles):
  array form `values:{type:'static',map:[...]}` (index = value, 416
  maps) and object form `values:{type:'static',map:{<key>:'<label>'}}`
  (key = value; 488 maps / 5530 pairs, all keys unsigned decimals in
  these bundles, 362 above `i32::MAX` — store exactly, match wire
  exactly with signed-`i32` wrap fallback). One model:
  `JgOptionSource::{Static(JgEnumDefinition), Dynamic, Unresolved}`,
  variants are `(JgEnumValue::{Number,Text}, label)` with raw labels
  kept (no case folding — DNS types stay `CNAME`). Unknown enum
  values decode as `JgValue::Enum{label:None}` with the raw value
  preserved. Dynamic form is `values:{type:'dynamic',path:[h,...]}`
  (639 occurrences; top targets `[20,0]`, `[20,90]`, `[88,27]`):
  option value = referenced row `.id` (`0xFE0001`), label = row
  `name`, else the target table's `nameval` field. Wrappers:
  `defenum{defid,defname}` adds one sentinel member (first-wins),
  `pair` carries several dynamic tables in order plus static
  sentinels (fallback variants), `pred:{...}` filters are recorded
  (`has_predicates`) but not evaluated during plain retrieval,
  `enumfilter` restricts a static map and is followed to it.
  `queryenum`/`offsetenum`/`slotenum`/`remapenum` are
  runtime-computed: mark `Unresolved` with the declared handler
  preserved — in the 7.20.8 roteros bundle they occur only inside
  wireless quickset `type:'item'` windows, not parsed map schemas.
  Resolution: `M2Multiplexer::dynamic_options(handler, max)` runs a
  native getall (5 s timeout, ≤4096 options, ≤32 cached tables,
  inflight dedupe, failures not memoized), and the JG-native
  `execute()` path resolves dynamic field values in collected rows;
  unknown values stay raw. Cache clears on catalog refresh.
- JG semantic types (canonical `JgValue` keeps the raw count;
  display is a separate def-driven layer in `format_semantic_value`):
  `dateandtime`/`clockdate`/`date` absolute = epoch seconds UTC
  (`yyyy-MM-dd HH:mm:ss`, verified against certificate epochs);
  `relative:1` = uptime-clock ticks at `scale` (interface
  last-link times, scale:100) — display converts only
  with the derived boot epoch (Milestone 6 clock context);
  otherwise raw, never an invented origin. `interval` = ticks in
  1/`scale` s rendered compactly (`1w`, `5m`, `1s500ms`; named
  static members win). `age` = uptime-clock stamp, NOT a duration —
  renders as a duration only with clock context. `fixedpoint` = signed scaled
  decimal (`raw/scale`, trailing zeros trimmed; postfix `s`/`ms`
  renders as duration). `bignumber`/`bigbytes`/`bigbitrate` =
  lossless decimal text; `bigdecimal` with postfix `us` = signed
  microseconds duration. `ipaddr` unpacks octet-LSB (`0x0101A8C0` →
  `192.168.1.1`), `netmask` renders prefix length, `network` and
  `numberrange` read `maskid`/`highid` siblings from the same
  record, `kbytes` wire is KiB (API prints bytes, ×1024),
  `timezone` = signed second offset ±HH:MM, `clocktime` = seconds
  of day. `set` = bitmask over numeric map keys (bit index).
- Domain layer (Milestone 7): `rustbox_protocol::domain` is the
  only management entry point above the multiplexer. Resolution
  order in `list_domain_records`: exact catalog entry
  (`get_exact`), then QuickSet item (`item_for_path`), then
  flexible `resolve`. The item step matters: `/system/identity`
  flexible-matched a wrong entry `[85,14]` before; the item
  `[24,1]` is correct. `resolve_all` tie-breaks deterministically
  (exact stem, suffix stem, plural, lexicographic) — HashMap order
  previously flipped `/ip/address` between `[20,1]` (correct,
  fields Address/Network/Interface) and `[20,37]` (IPv6 list).
  Raw typed collects (`collect_raw_getall/singleton`) read
  `M2Reply::RawRecord` and mirror `M2Stream` idle completion
  (2 s silence after first record = complete). `DomainResult`
  carries complete/source/handler/diagnostics; engine has no
  mepty path. `RouterBackend::list_domain_records` defaults to
  Unsupported (API sessions); `M2Multiplexer` overrides natively.
  UI `refresh_interfaces` tries the domain listing first and only
  falls back to the word query on `UnsupportedCommand` (API
  transport), never on a native read failure. Interface `type`
  codes relabel through catalog subtype windows (`typevalue` ->
  `subtype_label`; Bridge shares the `/interface` anchor label so
  labels are also merged onto the anchor entry, RBJG6).
  Live-verified: interfaces 6 native complete, resource version
  `7.20.8 (long-term)`, identity `MikroTik`, ip/address `[20,1]`
  3 records, dhcp leases `[23,1]` 1 record. Firewall nat and
  address-list labels do not resolve distinctly in 7.20.8
  (shared `[44,149]` family): inventory reports unsupported.
- Unified typed UI (Milestone 9): `model::TableRow` /
  `DomainViewState` / `ViewStatus` form the shared view-model;
  `visible_table_rows` applies search+type-aware sort locally
  (numeric, IPv4/IPv6, bool; missing last in both directions).
  `record_table` (click-to-sort headers, `.id` selection) and
  `record_inspector_typed` (field/value/semantic-type/numeric-key,
  unknown fields kept) in main.rs are the shared components.
  Interfaces keep their bespoke traffic grid + typed inspector;
  Addresses render through `record_table` over typed records
  with search/status/freshness and the typed inspector.
  `UiEvent::Interfaces`/`Addresses` carry typed `DomainRecord`s
  (empty on API sessions) plus completeness; `UiEvent::Routing`
  carries per-sub-path diagnostics (`native`/`word-query`/
  `unsupported`/`failed`). Bridge ports (`[16,2]`) and DNS static
  entries (`/dns/static/entry` `[14,3]`) migrated to the domain
  engine with the usual API-only fallback. At Milestone 9 the NAT
  tab showed an explicit unsupported banner on Winbox sessions
  (superseded by the Milestone 11 handler correction below). CapsMAN,
  files, backup and IPv6 windows remain word-query paths.
- Typed rendering completion (Milestone 10): Routes, Firewall
  filter/mangle, DHCP leases, Bridges, Bridge Ports, ARP, DNS
  static, Wireless interfaces and the Routing RIB render through
  `record_table` over `model::table_rows(typed_records)` when
  native records are present, with legacy-row `TableRow` mapping
  as the API-session fallback in the same table. Every migrated
  window owns a `DomainViewState` (search, sort, `.id` selection,
  completeness, freshness). `UiEvent::Routes`/`DhcpLeases` carry
  `complete`; Firewall records are keyed by `firewall_path(chain)`;
  `domain_or_word()` returns `(rows, typed_records, diagnostic)`
  for Routing. `model::reconcile_selection` keeps a selection only
  while its `.id` still exists. `record_inspector_typed` shows a
  Raw column and resolves exact `interface` references against
  loaded interface records and `bridge` references against loaded
  bridge records by `.id` or exact `name`; unresolved references
  never navigate. Synthesized flag/index/disabled cells are
  injected into `TableRow`s (`inject_cell`/`typed_flags`) so typed
  and legacy tables share columns. NAT stays unsupported in the
  JG catalog; Routing BGP/OSPF tabs and WiFi registrations remain
  legacy grids.
- Advanced domain completion (Milestone 11):
  - Routing BGP/OSPF tabs render through `record_table` +
    `record_inspector_typed` when `routing.typed` (`bgp`,
    `ospf-instance`, `ospf-area`, `ospf-neighbor`) is non-empty,
    with legacy-row `TableRow` fallback and per-sub-path
    `DomainViewState`s (`bgp_view`, `ospf_*_view`) marked from the
    backend diagnostics (`native JG` / `partial` / `unsupported` /
    `failed`). Live 7.20.8 discovery: BGP session `[29,1]`,
    connection `[96,1]` (0 records, incomplete collection with no
    peers configured); OSPF instance `[44,48]`, area `[44,113]`,
    neighbor `[44,110]` (1 complete record each).
  - WiFi registration resolves via a verified domain alias: the
    wave2 `Registration` map (`[138,4]`, hierarchy `WiFi`,
    nameval normalised `mac-address`) is catalogued as
    `/registration`; `/interface/wifi/registration-table` resolves
    only on that hierarchy/nameval match. Backend
    `refresh_wifi` uses the domain engine on JG sessions (typed
    `registration_records` + diagnostic) and the existing word
    query on API sessions. Live: handler `[138,4]`, 0 records,
    incomplete collection (no clients on the CHR).
  - `model::ReferenceResolver` (UI crate): exact `.id` primary,
    exact-name only (no substring), duplicate names =
    `Ambiguous` (never first-wins), bounded cache (128, FIFO
    eviction), per-router keys, generation-based stale rejection,
    in-flight deduplication. `backend::spawn_reference_lookup`
    fetches candidates asynchronously (10s timeout) through the
    domain engine or the API word query and returns
    `UiEvent::ReferenceResolved`; the inspector seeds navigation
    state from resolved candidates and always shows the outcome.
    Cache invalidation: Interfaces/Bridges refresh events and
    workspace reset.
  - Firewall handler correction (supersedes the Milestone 9/10
    shared-handler note): roteros bundle declares distinct IP
    nodes Filter `[20,3]`, NAT `[20,5]`, Mangle `[20,7]`, Address
    List `[20,35]` with no `typeon`; `[44,149]` is MPLS LDP Accept
    Filter. Truncated labels collide with the IPv6 bundle
    (`/firewall/rule` winner `[20,42]`, IP `[20,3]` alternate), so
    `merge_parsed_bundles_full` additionally preserves hierarchy-
    differing losers under qualified labels
    (`/firewall/firewall/rule` etc.) in the same RBJG6 format.
    `domain::firewall_entry` resolves the four IP paths only on
    label + observed handler + exact `Firewall` hierarchy, before
    flexible segment resolution. Live catalog: 368 entries;
    filter/nat/mangle/address-list resolve to the handlers above.
  - Wireless/PPP non-empty coverage is fixture-only: wave2
    subtype `typevalue:68` -> `wifi` (m2_session test, RBJG6
    round-trip) and `is_wireless_interface_type` /
    `is_ppp_interface_type` predicates (domain test). The CHR lab
    has no wireless/PPP interfaces; do not claim live non-empty
    coverage from fixtures.
  - Legacy audit decisions: CapsMAN deferred (wave2 Radio
    `[138,10]` / Provisioning `[138,18]` nodes exist; manager
    singleton mapping unresolved), Files deferred (file `[72]` /
    `[72,5]` `typeon:'type'` tree subtypes), Backup deferred
    (composite file/package/routerboard state, file subtypes),
    IPv6 deferred (address `[20,37]` / neighbor `[20,38]` maps;
    routes6 inherits `route` anchor by `typevalue:3` and needs
    subtype filtering before typed migration).
- Collection lifecycle and IPv6 integration (Milestone 12):
  - Lifecycle evidence: getall replies arrive as page messages
    whose session envelope may carry continuation cursors
    `FE0003` (u32) / `FE0015` (message-array); absence of both is
    the last-page signal (webfig / tik4net
    `WinboxM2Continuation`). `route_message` now emits
    `M2Reply::PageEnd{continuation}` for raw getall pages and
    does not treat a continuation-bearing page as terminal.
    `collect_raw_getall` follows the cursor verbatim (same
    request id, bounded pages = 256, overall budget 10s, idle
    2s) and ends with `RawGetallEnd` (Done / LastPage /
    IdleAfterRecords / TimedOut / ChannelClosed / FormattedRow /
    RecordLimit / PageLimit / Trap / Failed), preserving records
    on every non-confirmed end including traps.
  - `domain::CollectionStatus` (Complete / Partial / TimedOut /
    Unsupported / Failed / CompletionUnknown) is carried on
    `DomainResult` (`complete` mirrors Complete) with reason
    diagnostics. UI `DomainViewState` gained TimedOut and
    CompletionUnknown derivations: zero rows are Empty only when
    completion is confirmed. Backend events thread status for
    Addresses/Interfaces/Routes/Firewall/Leases/Bridges/Ports/
    ArpDns/WiFi/Routing diagnostics. Live: BGP session `[29,1]`
    and NAT `[20,5]` complete empty; BGP connection `[96,1]` and
    WiFi registration `[138,4]` time out with zero records on
    the CHR (handler sends no page) and stay TimedOut.
  - IPv6 typed windows: Addresses `[20,37]`, Neighbors `[20,38]`
    via generic domain listing; Routes are route anchor `[44,21]`
    filtered by `domain::filter_ipv6_routes` to `rtype == 3`
    (anchor `typeon:'rtype'`; IPv4 subtype `typevalue:2`, IPv6
    `typevalue:3`; unknown/missing never IPv6). Independent
    per-tab `DomainViewState`s in `Ipv6State`; API sessions keep
    word queries. Live CHR: 6 addresses, 1 neighbor, 6 filtered
    IPv6 routes (rtype distribution {missing:6, 2:9, 3:6} over
    the anchor's 21 records), all Complete.
  - CapsMAN investigation: wave2 Radio `[138,10]`, Provisioning
    `[138,18]`, Registration `[138,4]`, Remote CAP `[138,17]`
    exist under `WiFi`; no manager map node exists (manager
    state is configuration/singleton-shaped and unmapped), and
    legacy `/caps-man/*` has no bundle on v7 — deferred, UI
    stays legacy. Files investigation: generations `[72]`
    (`treeon:'container'`) and `[72,5]` (`treeon:'containerMsgId'`),
    both `typeon:'type'` with subtypes Text=0, Package=1,
    Backup=2, Script=3, Support=4, Directory=5, SSH Key=6,
    Store=9; generation selection and tree-parent semantics are
    unverified live — deferred, UI stays legacy. Only the
    verified subtype-label structure is unit-tested.
- Pagination validation, Files and CapsMAN (Milestone 13):
  - Collector instrumentation: `RawGetallOutcome` carries `pages`
    and `continuation_observed`; domain diagnostics emit an Info
    line for multi-page collections. Unit-proven with the duplex
    fake server: FE0003-only, FE0015-only and both-fields cursors
    forwarded verbatim (order preserved), three pages, empty
    intermediate page with cursor, duplicates preserved (no
    deduplication), malformed-typed cursor values forwarded
    byte-for-byte at the value level, channel-close after page
    one (records preserved, Trap/ChannelClosed), cancellation
    during follow-up (pending registration removed), concurrent
    correlation out-of-order, record/page limits.
  - Live multi-page remains **unverified**: the largest natural
    CHR datasets are single-page (`/log` `[3,1]`: 4 records,
    Complete, ~10 ms, no duplicates; routes: 21 records). Do not
    claim live pagination from the unit fixtures.
  - Files generation resolution (live 7.20.8): catalog `/file`
    winner `[72]` (alternates `[[72,5]]`, hierarchy
    `File List`) and qualified loser `/file-list/file` `[72,5]`
    both list the same 2 records Complete (type counts
    {Script=3:1, Directory=5:1}); `[72]` records carry
    `container` parents (2/2), `[72,5]` records carry no
    container-named attributes at root (`containerMsgId` is a
    message-typed parent, absent for top-level files). Typed
    Files UI uses the canonical `/file` listing with the winning
    handler preserved per record, subtype labels injected from
    verified typevalues (unknown values shown raw), API fallback
    unchanged. Nested-directory live rows beyond the one
    Directory record are not claimed.
  - CapsMAN manager resolved: wave2 manager is QuickSet item
    `[138,16]` (title CAPsMAN; fields Enabled/Interfaces/
    certificates), read as a singleton through
    `list_domain_records("/interface/wifi/capsman")` (live:
    1 record, Complete). Radio `[138,10]` (live 0, Complete)
    and Provisioning `[138,18]` (live 1, Complete) are typed
    collections; Remote CAP `[138,17]` exists in catalog but
    has no UI tab. `refresh_capsman` uses the typed manager for
    generation detection/status on JG sessions and falls back
    to the existing word probe only to classify legacy
    generations; Registrations remain word-query (same
    `[138,4]` handler as WiFi Registration, TimedOut empty on
    CHR). No CapsMAN writes added; Kick/Provision actions are
    pre-existing and untouched.
- Live pagination proof, Files tree and CapsMAN completion
  (Milestone 14):
  - Live multi-page **proven** on CHR 7.20.8: after 280 failed
    logins on the isolated lab (no config writes; volatile log
    buffer only), `/log` handler `[3,4]` returns 301 records
    over 2 pages, continuation observed, Complete, 0 duplicate
    ids, ~2.1 s. `RawGetallOutcome` carries `pages` +
    `continuation_observed`; domain Info diagnostics report
    them. Earlier `/log` probes hit Logging Actions `[3,1]`
    (4 records) — the real Log Entry node is `[3,4]`.
  - Routing alias corrections (supersede M11/M13 handler notes
    for these paths): `routing_entry` verified aliases —
    BGP Session `[44,33]`, BGP Connection `[44,34]` (flexible
    previously chose Web Proxy `[96,1]`, hence the false
    TimedOut), OSPF Instance `[44,109]` (previously BGP
    Instances `[44,48]`), `/log` → Log Entry `[3,4]`. Live:
    BGP session 1 Complete, BGP connection 1 Complete, OSPF
    instance 1 Complete. WiFi Registration `[138,4]` remains
    genuinely silent-empty → TimedOut; do not special-case it.
  - Files tree: `model::build_file_tree` over generation-aware
    inputs (`file_tree_inputs`): Legacy parents are numeric
    `container` ids (0/missing = root), File2 parents are
    `containerMsgId` identities (absent at root on CHR);
    same-generation resolution only, deterministic input order,
    orphans/cycles/duplicates reported (cycle descendants become
    orphans), unknown subtypes shown raw. UI: Flat default,
    Tree toggle renders roots+orphans with depth indent and
    cycle diagnostics; inspector/selection shared with flat.
    Live CHR files are top-level (Script + Directory), so
    nested rendering is fixture-verified only.
  - CapsMAN completion: Registrations tab now typed via the
    shared `[138,4]` listing (same handler as WiFi
    Registration; TimedOut status on CHR preserved honestly);
    Remote CAP tab added for `[138,17]` (live Complete empty,
    fields Address/Identity/Board/Serial/Version/Base
    MAC/Common Name/State). Legacy generation path and the
    pre-existing Kick/Provision actions unchanged; no writes.
- Files live hierarchy, hardware coverage, larger pagination
  and resolver hardening (Milestone 15):
  - Live pagination beyond two pages **proven** on CHR 7.20.8:
    640 failed logins (isolated lab, volatile buffer only), then
    `/log` `[3,4]` returns 651 records over 4 pages, continuation
    observed, Complete, 0 duplicate ids, ~2.1 s. Collector and
    bounds unchanged (10 s whole, 2 s idle, 4096 records,
    256 pages, 5 s singleton); FE0003/FE0015 forwarding verbatim
    in wire order (unit-proven M13, preserved).
  - Live nested Files (isolated lab; created via API:
    `m15test` dir, `m15test/inner` dir,
    `m15test/inner/deep.txt`, `m15test/top.txt`; all removed by
    id, deepest first, after probing):
    - Legacy `[72]`: FE `.id` numeric own identity; `container`
      numeric parent; **root sentinel is 4294967295 (u32::MAX)**,
      not 0/missing (schema default is also MAX). Depth-2 file
      `deep.txt` → `inner` → `m15test` resolved live. Builder
      treats 0 and MAX as root.
    - File2 `[72,5]`: FE `.id` absent. Own identity = `id`
      message field (ftype 5) inner FE0010 text = full path.
      Parent = `containermsgid` (ns1 key 51) message inner text
      = parent full path, absent at root; inners match within
      the same collection. Raw key 5 also carries the numeric
      parent + MAX root (mirrors legacy) but is not the File2
      identity space. Formatted `<message>` placeholders must
      never be used as identity/parent (extraction descends
      into `JgValue::Message`). Generation isolation preserved;
      parents never inferred from filenames.
    - UI: `visible_file_tree_ids` (collapse hides subtree;
      search by name/subtype-label/id/parent name keeps matches
      + ancestors and overrides collapse), `prune_collapsed`
      on refresh, per-directory ▸/▾ toggles, Expand all /
      Collapse all, Partial-collection tree banner. Selection
      (`file_view.selected_id` + `selected_file`) reconciles on
      refresh against generation-correct tree ids; flat rows
      and tree inspector resolve records via
      `file_tree_record_id` (File2 message identity), fixing
      inspector misses when FE `.id` is absent.
  - Hardware-backed CapsMAN/WiFi: **unavailable lab coverage**.
    CHR QEMU (x86_64, e1000 NICs, no radios/clients) re-verified:
    Manager `[138,16]` 1 Complete (QuickSet singleton),
    Provisioning `[138,18]` 1 Complete, Radio `[138,10]` 0
    Complete, Remote CAP `[138,17]` 0 Complete, Registration
    `[138,4]` 0 TimedOut (unchanged honest semantics; do not
    special-case), WiFi interfaces 0, PPP interfaces 0.
    Catalog evidence: `/registration` `[138,4]` nameval
    mac-address under WiFi; `/radio` `[138,10]` nameval
    radio-mac; `/remote/cap` `[138,17]` nameval serial. No
    CapsMAN-specific filter exists in metadata; shared
    `[138,4]` schema serves WiFi + CapsMAN registrations.
    Non-empty hardware validation needs a physical wave2 AP.
    Legacy `/caps-man/*` word path separate; no writes added.
  - Resolver hardening: `wifi_registration_entry` now requires
    observed handler `[138,4]` in addition to WiFi hierarchy +
    MAC nameval. Full alias inventory (9: firewall filter/nat/
    mangle/address-list, BGP session/connection, OSPF instance,
    `/log`, WiFi registration) documented on
    `verified_catalog_alias`; every alias requires label +
    observed handler + exact hierarchy and runs before flexible
    resolution. New decoy tests cover wrong-handler-only,
    wrong-hierarchy-only and insertion-order independence;
    alias selections emit one Info diagnostic
    (`resolved <path> via verified catalog alias ...`).
    Flexible resolution unchanged (deterministic sort in
    `resolve_all`). Live re-verified: BGP session 0 Complete,
    BGP connection 1, OSPF instance 1, `/log` 4-page Complete,
    firewall nat via alias diagnostic.
- M15 backup gate, strict flexible resolution and relationship
  audit (Milestone 16):
  - Backup verified before any M16 edit: external archive
    `../RustBox-M15-Backup-20261216-165837/repository_snapshot.tar`
    (180,520,960 B, SHA-256 in its `SHA256SUMS`) with `.git`,
    index, tracked/modified files and untracked `domain.rs`;
    only `target/` + `fuzz/target/` excluded (rebuildable).
    Verified by checksum, listing, extraction: branch/HEAD/
    status identical, 72 tracked hashes OK.
  - `JgCatalog::resolve_strict` (domain layer + inventory):
    top-two tie on the full ranking key with distinct handlers
    → explicit unsupported, never an arbitrary pick. Ranking
    key: exact stem, suffix, prefix, plural, specificity
    (longer suffix/prefix stem wins; segment-contained stays
    tied). Live-derived: `/interface/bridge/port` suffix
    `/bridge/port` `[16,2]` beats `/port` `[20,55]` (shorter
    suffix) and `/interface/bridge` `[16,1]` (prefix). Generic
    `resolve()` unchanged for non-domain callers.
  - Collisions (live catalog 368): `/ip/rule` 22-way `*/rule`
    tie → strict unsupported (plain pick Bridge Filter
    `[20,31]` arbitrary; `[44,18]` policy routing never
    guessed). `/ipv6/firewall/filter` ties `[44,149]`/
    `[44,150]` → strict unsupported (`[20,42]` at
    `/firewall/rule` under IPv6 Firewall is metadata only; no
    alias invented). Firewall qualified labels, shared
    `[138,4]`, File/File2, route `rtype` 2/3 split unchanged.
  - Domain inventory (~30 exposed paths; L=live verified,
    C=catalog/live-inventory, U=unit/fixture, W=word-query,
    A=ambiguous/unsupported): L: /system/identity|resource|
    clock, /interface, /ip/address|arp|route|dhcp-server/lease,
    /ipv6/address|neighbor|route(rtype-filtered), /log,
    /history, /file, /file-list/file, /ip/firewall/filter|nat|
    mangle|address-list (alias), /routing/bgp/session|
    connection, /routing/ospf/instance|area|neighbor,
    /interface/wifi/capsman|radio|provisioning|
    registration-table, /remote/cap. C: /dns/static/entry
    [14,3], /interface/bridge/port [16,2], /routing/table
    [44,20], /routing/bgp/instance [44,48], /ipv6/firewall
    family labels. U/W: /ip/dhcp-server, /ip/dhcp-client
    (DomainId helpers, unverified live), /interface/bridge
    (subtype-derived + word fallback), legacy /caps-man/*,
    /interface/wifi + PPP (subtype filters of /interface).
    A: /ip/rule, /ipv6/firewall/filter.
  - Relationships (catalog schema evidence; no live values on
    CHR → nothing new implemented): Radio→Interface field
    `interface` exists (0 radios live); Registration→
    Interface `interface` exists (0 TimedOut); Provisioning→
    Radio `radio-mac` exists (absent in live default rule
    `.id=8` action=`create enabled`); Manager→Interface
    `interfaces` item field exists (absent in live record:
    enabled=false, certs generated); Manager→Radio,
    Manager→Remote CAP: no field; Remote CAP→any: schema
    (address/base-mac/board/common-name/identity/serial/
    state/version) has no reference → flat. ReferenceResolver
    unchanged (Interface/Bridge, exact .id primary).
  - Wireless hardware still **unavailable lab** (CHR QEMU, no
    radios/clients): Manager 1 Complete, Provisioning 1,
    Radio 0, Remote CAP 0, Registration TimedOut 0, WiFi/PPP
    interfaces 0. Needs physical wave2 AP.
- Menu-wide audit and strict integration (Milestone 17):
  - Backup verified before edits:
    `../RustBox-M16-Backup-20261216-185151/repository_snapshot.tar`
    (173 MB, SHA-256 in its `SHA256SUMS`), `.git`+index+all
    tracked/modified/untracked incl. `domain.rs`; only
    `target/`+`fuzz/target/` excluded. Extraction: branch/
    HEAD/status identical, 72 tracked hashes OK, M16 key files
    byte-identical.
  - Menu inventory (21 windows; resolution categories A=alias,
    B=strict, C=specialized, D=legacy/word, E=unsupported):
    Interfaces B /interface [20,0] typed; IP Addresses B
    /ip/address [20,1]; IP Routes B /ip/route anchor [44,21]
    (+rtype split, v7 /routing/route spelling); Firewall A
    filter/nat/mangle/address-list typed; DHCP Leases B
    /ip/dhcp-server/lease [23,1]; Bridge C subtype-filter of
    /interface (word fallback /interface/bridge/print);
    Bridge Ports B /interface/bridge/port [16,2]; Files B
    /file [72] (+tree; File2 probe-only [72,5]); Routing
    A/B per-path via domain_or_word (BGP session/connection,
    OSPF instance/area/neighbor; v6 peer paths fall back to
    word per-path); CapsMAN B/C manager singleton item
    [138,16], radio [138,10], provisioning [138,18],
    registration A [138,4], remote-cap [138,17] (legacy
    /caps-man/* word generation probe only); WiFi/Wireless C
    subtype-filtered /interface + A registration (word
    wifi→wireless generation probe on native failure);
    IPv6 B address [20,37]/neighbor [20,38] + rtype route
    subtype; ARP/DNS B /ip/arp [20,8] + /dns/static/entry
    [14,3]; Log D word poller /log/print (typed /log [3,4]
    listing exists in domain layer, window polls word);
    WireGuard D word; Queues D word poller; Backup D word;
    Torch/Ping/Terminal/Batch/Config Diff C tools (no domain
    listing). System identity/resource/clock C singletons
    via domain layer (item_for_path).
  - Bypass audit: UI holds no handler literals except
    post-resolution FileGeneration matching on record.handler
    (classification, not resolution). Single backend entry:
    RouterBackend::list_domain_records → domain::
    list_domain_records (exact → alias → singleton item →
    resolve_strict). FIXED in M17: three plain `resolve()`
    sites in m2_session execute path — jg_getall_stream
    dispatch, static-plan field enrichment, dynamic-enum
    enrichment — now `resolve_strict` (tie → mepty fallback /
    no enrichment). Remaining `resolve()` callers: tests only.
    Static M2Catalog translate is a separate specialized
    protocol dispatch, unchanged.
  - Tests: `DomainId::ALL` (13 modules; only Interfaces/
    Wireless/Ppp share /interface by documented subtype
    filtering); ambiguous inventory tie → unsupported (never
    wrong-family handler). /ip/rule + /ipv6/firewall/filter
    remain E (strict unsupported) — do not guess.
  - Typed-rendering matrix: fully typed = Interfaces, IP
    Addresses/Routes, Firewall, DHCP, Bridge(+Ports), Files,
    Routing, CapsMAN wave2, WiFi, IPv6, ARP/DNS. Legacy
    word rendering = Log window, WireGuard, Queues, Backup.
    Specialized tools = Torch/Ping/Terminal/Batch/Config Diff.
    No migrations made in M17.
  - Live CHR re-verified: catalog 368, pagination /log
    4 pages Complete 0 duplicates, Files 6+6 Complete (nested
    created/cleaned), CapsMAN 1/0/1/0 + registration TimedOut,
    inventory /ip/rule + /ipv6/firewall/filter unsupported.
    Wireless hardware still unavailable (no physical AP).
- Typed Log + WireGuard migration (Milestone 18):
  - Backup verified before edits:
    `../RustBox-M17-Backup-20261216-193904/repository_snapshot.tar`
    (173 MB, SHA-256 in its `SHA256SUMS`); extraction:
    branch/HEAD/status identical, 72 tracked hashes OK.
  - Log (catalog fields [3,4]: time:dateandtime,
    topics:multinumber, message:multilinestring,
    buffer:string; nameval=time): spawn_log now branches —
    JG sessions poll `list_domain_records("/log",4096)` each
    1 s (same cancel token, sequential awaits, errors toast
    once and stop without clearing data); API sessions keep
    word `/log/print?time,topics,message`. UiEvent::
    LogSnapshot{records,rows,typed,status}; window typed
    branch = shared record_table [time,topics,message] +
    searched/sorted via log_view (filter box feeds
    log_view.search), status+freshness labels, typed
    inspector on selection, reconcile_selection on each
    snapshot. Auto-scroll stick-to-bottom remains on the
    legacy/API grid; shared table has no stick option
    (documented tradeoff, sort headers available). Live:
    651 records/4 pages Complete 0 duplicates via alias.
  - WireGuard (catalog evidence): /interface type_labels
    contain (70,"wireguard") → is_wireguard_interface_type
    exact-label predicate (unit-tested incl. wg rejection);
    peers label /wireguard/peer handler [20,110] hierarchy
    WireGuard nameval public-key, fields incl. interface,
    public-key, allowed-address, current-endpoint-address,
    last-handshake, rx, tx + sensitive private-key,
    preshared-key, client-config. DomainId::WireguardPeers
    path /interface/wireguard/peers strict-resolves (live:
    supported [20,110], 0 Complete; /interface/wireguard →
    [20,0] generic, CHR types {1:2,12:3,76:1}, no 70 present).
    refresh_wireguard JG branch: subtype-filtered typed
    interfaces + strict peer listing; peer_records passed
    through model::scrub_wireguard_secrets (attributes AND
    canonical fields → "<redacted>"; public-key untouched;
    unit-tested). Rows for forms/actions still derive from
    (scrubbed) attributes; WireGuardPeer endpoint falls back
    to current-endpoint-address. Window: shared tables
    [name,public-key,listen-port,mtu,disabled] /
    [interface,public-key,current-endpoint-address,
    allowed-address,last-handshake,rx,tx] + inspectors when
    view loaded; legacy grids on API sessions. Existing
    Add/Remove/Enable/Disable actions untouched. Peer
    `interface` enum field: no ReferenceResolver kind added
    (no live values; name-based only in legacy form).
  - Wireless hardware: still unavailable lab (CHR QEMU);
    Manager 1, Provisioning 1, Radio 0, Registration
    TimedOut 0, Remote CAP 0 re-verified live. No physical
    AP validation claimed.
- Queue + Backup typed migration (Milestone 19):
  - Backup verified before edits:
    `../RustBox-M18-Backup-20261216-195846/repository_snapshot.tar`
    (173 MB, SHA-256 in its `SHA256SUMS`); extraction:
    branch/HEAD/status identical, 72 tracked hashes OK.
  - Queue inventory: UI has ONE view (simple queues grid +
    Add form + Enable/Disable/Remove, preserved). Data was
    word poller 1 s `/queue/simple/print` proplist
    (.id,name,target,max-limit,rate,download-rate,bytes,
    disabled); rates are same-record counters, no separate
    stats handler in UI. Catalog: /queue [20,12] Queue List
    (parent:enm, queue-type:enm, max-limit, bytes... = tree
    semantics), /simple/queue [20,9] Queue List (target,
    upload-*/download-*/total-* 62 fields = simple semantics),
    /queue/type [20,10] (live 10 default types Complete),
    /interface/queue [20,0] nfields=4 (not used by UI),
    /queue/graph[ing] (not in UI). Strict("/queue/simple")
    =[20,12] WRONG for this window → new verified alias
    queue_entry: /queue/simple → label /simple/queue +
    [20,9] + hierarchy item "Queue List" (decoy tests: wrong
    handler, wrong hierarchy, alias beats strict [20,12]).
    Live: /queue/simple supported handler [20,9] 0 Complete;
    /queue/tree → [20,12] 0 Complete (no tree UI added).
    NO queue created in lab (no experimental writes): record
    contents beyond schema/handler response unverified.
    DomainId::QueueSimple path /queue/simple.
  - Queue migration: fetch_queues shared by refresh+poller —
    JG: list_domain_records(QueueSimple) → typed records +
    legacy QueueRow projection (max-limit/rate synthesized
    from upload/download splits for preserved actions);
    API: word query. JG errors propagate (toast / poller
    stop), never wrong-handler fallback. Window typed branch:
    shared table [name,target,upload-max-limit,
    download-max-limit,upload-avg-rate,download-avg-rate,
    total-bytes] + search/status/freshness + inspector;
    selected_queue synced with queue_view for actions.
    Poller timing/cancel unchanged (sequential 1 s).
    References: simple-queue schema has no interface field
    (target is address enm/multi); no ReferenceResolver kind.
  - Backup inventory: three sections — Backup files (word
    /file/print filtered .backup; actions Save/Load/Remove
    preserved), Packages (word /system/package/print),
    RouterBOARD firmware (word /system/routerboard/print
    singleton labels). Catalog: /package [24,23] Package List
    nameval=name fields name/version/build-time/bundle/
    installed/scheduled/size (NO disabled field — row
    projection defaults false; live 1 record routeros
    7.20.8 Complete); /system/routerboard has NO map entry —
    live inventory resolves QuickSet singleton item [24,17]
    via item_for_path, typed listing 0 Complete on CHR (no
    RouterBOARD hardware); /cloud/backup [123,2] and
    /local/update/packages [72,3], /package/source [72,2]
    (password field — not in UI, not touched) exist but no
    views added. Migration: JG branch typed /file filtered
    .backup (backup_records+rows, aliases file-name→name,
    last-modified→creation-time) and typed
    DomainId::SystemPackages /system/package; per-section
    Failed status + toast on typed error (no silent empty).
    RouterBOARD stays word query both transports (typed
    singleton semantics unverified without hardware) —
    documented specialized path. Window: shared tables
    [file-name,size,last-modified] + [name,version,
    build-time,disabled] with inspectors when loaded;
    legacy grids on API sessions. DomainId::ALL 14→16.
  - Wireless: unchanged unavailable lab (CHR); Manager 1,
    Provisioning 1, Radio 0, Registration TimedOut 0,
    Remote CAP 0 re-verified live in probe runs.
- Final audit, queue validation, routerboard migration (M20):
  - Backup verified before edits:
    `../RustBox-M19-Backup-20261216-210745/repository_snapshot.tar`
    (173 MB, SHA-256 in its `SHA256SUMS`); extraction:
    branch/HEAD/status identical, 72 tracked hashes OK.
  - Coverage matrix (21 windows; A typed, B typed-specialized,
    C legacy-word, D specialized tool, E unsupported):
    Interfaces A /interface [20,0]; IP Addresses A
    /ip/address [20,1]; IP Routes A /ip/route anchor [44,21]
    (+rtype); Firewall A aliases; DHCP Leases A; Bridge A
    (subtype) + Bridge Ports A [16,2]; Files A /file [72]
    (+File2 probe [72,5]); Log A /log [3,4] poller; Routing A
    per-path domain_or_word; CapsMAN A wave2 handlers;
    WiFi A subtype+registration; IPv6 A; ARP/DNS A;
    WireGuard A subtype [20,0]+peers [20,110] (scrubbed);
    Queues A /queue/simple alias [20,9]; Backup back-files A
    /file filtered, packages A [24,23], routerboard B typed
    singleton [24,17] (word on API); Torch/Ping/Terminal/
    Batch/Config Diff D tools. No C management views remain;
    word queries now exist only as API transport, legacy
    generation probes, routerboard-on-API, and D tools.
    E: /ip/rule, /ipv6/firewall/filter (no menu binds them).
  - Queue non-empty (disposable lab CHR, authorized M20 lab
    validation; created m20testq target=192.0.2.0/24
    max-limit=1M/2M disabled=yes via API, removed by exact
    id *1, verified 0 remaining Complete): typed [20,9]
    upload-max-limit=1000000 download-max-limit=2000000
    match word max-limit 1000000/2000000; identity FE "1"
    matches word *1. DEFECTS found: (1) duplicate `target`
    fields (enm selector + multi) — formatted attribute was
    selector "0", word target=192.0.2.0/24 → model::
    repair_queue_target prefers multi-typed field (applied
    in backend fetch before rows/table; unit test synthetic
    fixture shaped by live record). (2) No named `disabled`
    in typed attrs (unnamed FE flags present, semantics
    unproven — not guessed): QueueRow.disabled synthetic
    false on typed path → queues window now disables the
    Enable/Disable toggle in typed mode with hover reason;
    API/legacy toggle unchanged. Rates: word 0/0 explicit,
    typed avg-rate attrs absent → blank (honest missing).
  - RouterBOARD: item [24,17] title RouterBOARD group System
    fields current-firmware/factory-firmware/upgrade-
    firmware/model/firmware-type/revision/serial-number/
    routerboard all ro=true → refresh_backup JG branch now
    typed singleton via list_domain_records("/system/
    routerboard") → RouterboardInfo from attributes; API
    keeps word. CHR: 0 Complete → blank info (no hardware).
    Field semantics beyond names unverified without device.
  - Synthetic-default audit: commands.rs parse_bool/get_str
    defaults are display projections fed by explicit API
    proplists (real values); typed exceptions fixed:
    packages `disabled` column removed ([24,23] has none —
    absent ≠ false), queue toggle above, queue target
    repair above. WireGuard peer/interface rows: no
    disabled column in typed tables; actions use id only.
    Unknown fields remain in inspectors everywhere typed.
  - Wireless: unchanged unavailable lab (CHR); modules
    re-verified empty/TimedOut states live.
- Queue FE-flag semantics and release hardening (Milestone 21):
  - Backup verified before edits:
    `../RustBox-M20-Backup-20261216-212438/repository_snapshot.tar`
    (173 MB, SHA-256 in its `SHA256SUMS`); extraction:
    branch/HEAD/status identical, 72 tracked hashes OK.
  - Differential capture (disposable lab CHR; create
    disabled=no → capture → API disable exact id *1 →
    capture → remove exact id → verified 0): ONLY FE0008
    (16646152) and FE000A (16646154) flip Bool false→true;
    word disabled false→true agrees; all other ~40 fields
    identical. FE0008 is bundle-named `inactive` (generic
    iface schema, bfe0008) → model::queue_disabled_state
    reads FE0008 only; FE000A unnamed everywhere, NOT used.
    repair_queue_disabled inserts attrs disabled only when
    flag present; typed table gained Disabled column;
    queues toggle enabled iff selected typed record carries
    FE0008 (else guarded+tooltip). Fixtures: both states +
    absent (synthetic records shaped by captures).
  - Target repair upgraded: live multi target value is
    JgValue::List[Message(key1=U32 ip LSB, key2=U32 mask LSB)]
    (131264/16777215 = 192.0.2.0/24); generic formatting
    cannot render it (MessageArray in fixtures too — both
    handled). repair_queue_target decodes (addr,mask) pairs
    → "addr/count_ones(mask)" comma-joined; Str-valued multi
    fallback retained. End-to-end UI proof is unit-level
    (headless lab cannot render egui); backend applies repair
    to records before rows AND table (single mutation point).
  - Dual transport live: Winbox/JG domain probes pass
    (368 catalog, pagination, queues differential twice,
    CapsMAN empty states); API test passes (login/resource/
    RoMON, 1 passed). One transient BadServerConfirmation in
    parallel primary test under 640-failed-login generation
    flood; clean on rerun — lab auth throttling, not code.
  - Polling/lifecycle: unchanged patterns verified by code
    audit — per-tab CancellationToken+JoinSet, sequential
    1 s pollers (log/queues/telemetry), errors toast+stop
    without clearing data, reset_workspace_state clears all
    typed/log/queue/wg/backup state. No render-loop network.
  - Release readiness: READY WITH LIMITATIONS. Build +
    packaging inputs present (PKGBUILD pkgver 0.2.0 ==
    workspace, install-linux/windows scripts, desktop/icon);
    package assembly NOT executed in this env. Blocked only
    by hardware: wave2 AP non-empty + RouterBOARD device
    values. Not a stable-1.0 claim.
- RouterOS 6.49.24 live compatibility (Milestone 23):
  - Backup verified before edits:
    `../RustBox-M22-Backup-20261216-231356/repository_snapshot.tar`
    (173 MB, SHA-256 in its `SHA256SUMS`); extraction:
    branch/HEAD/status identical, 76 tracked hashes OK.
  - CHR image: https://download.mikrotik.com/routeros/6.49.24/
    chr-6.49.24.img.zip (34,261,476 B) + .sha256 sidecar;
    official==local c3473e12fb3d30de32dea62a8741fbc5d316392db
    7728c0003be70c64e2f553a OK. RAW img extracted, converted
    to qcow2 working copy /tmp/opencode/ros6 (original kept).
    QEMU: 512MB/2vCPU, e1000 user-net 18291/18728, serial log.
    Runtime: 6.49.24 (long-term) x86_64 CHR.
  - Native Winbox on 6.49: EC-SRP5 auth OK (encrypted), JG
    catalog 379 entries (v7: 368), resource/interface Complete
    listings. No crypto changes needed.
  - v6 catalog divergences (live): RouterOS-Info-wrapped
    handlers [103,79,...] alongside plain ones; /ip/route
    [103,79,44,1] (v7 anchor [44,21]); legacy CAPsMAN /caps/*
    [88,*] + /caps-man/manager [88,155]; BGP peer [44,102]
    (session label decoy [29,1] also present — UI version-
    gates to peer path); packages [24,23] same; RouterBOARD
    listing handler [61,1] 1 Complete (typed path works on
    v6; field semantics still device-unverified); firewall
    filter [20,3] via existing alias chain; /log [3,4] same.
  - Queue: /simple/queue [103,79,20,9] (Info) and
    /queue-list/simple/queue [20,9] (plain) carry IDENTICAL
    simple schemas (target/upload/download splits; Info adds
    `device`); both list Complete-empty. queue_entry now
    accepts either label with plain [20,9] + Queue List
    (v7 label first). Strict("/queue/simple")=[20,12] on both
    generations — alias remains required.
  - DHCP lease: label /dhcp/lease [23,1] "DHCP Server" is
    IDENTICAL on 6.49.24 and 7.20.8 catalogs; v6 strict tied
    (None) → new dhcp_lease_entry alias (11th verified).
  - Cache isolation FIX: single jg-catalog.bin + skip-refresh
    on cache hit allowed cross-generation seeding. Now:
    version detected via /system/resource BEFORE cache load;
    CatalogCache::for_version_suffix(v6|v7|current) files;
    RBJG formats unchanged. Storage round-trip test added.
  - API on 6.49: resource/interface/queue/package(13)/log(5)/
    file all live OK via word queries (independent transport).
  - Windows: pre.2 gnu artifact PE-verified (M22); MSVC target
    check blocked here (ring needs MSVC tools) — documented.
    No clean-Windows launch test available in this env.
  - Coverage matrix v6: typed OK if catalog present:
    system/interface/ip/arp/firewall(3,5,7,35 via alias
    chain inventory)/dhcp(lease alias)/dns(? not probed)/
    bridge-ports(?)/files/log/queues(alias)/packages/
    routerboard([61,1])/routing peer+ospf(?)/ipv6(?);
    wave2 WiFi/CapsMAN [138,*] ABSENT on v6 → legacy /caps-man
    word classification path (existing) + typed /caps/*
    handlers exist but no UI mapping added (deferred);
    WireGuard: no wg typevalue evidence on CHR (0 ifaces).
    Not-supported features must not render as empty success:
    typed listings return Unsupported honestly.
- ROS6 coverage completion + lifecycle fixes (Milestone 24):
  - Backup verified before edits:
    `../RustBox-M23-Backup-20261216-233900/repository_snapshot.tar`
    (173 MB, SHA-256 in its `SHA256SUMS`); extraction:
    branch/HEAD/status identical, 76 tracked hashes OK.
  - Lifecycle measurements (3 sequential cycles each, correct
    credentials, no auth floods): ROS6 login 391-442ms,
    word-version-query 22.0s EMPTY both generations (empty
    catalog → mepty slow path), catalog cold 52.6s→20.4s
    (parallel) ROS6 / 46.9s→22.4s ROS7, cache roundtrip
    33-62ms, close 2-3ms, API total 30-81ms. Product impact
    pre-fix: 5s detect timeout + 30s catalog timeout on
    EVERY cold connect (v6 always; v7 via M23 reorder).
  - Fixes: (1) refresh_jg_catalog downloads bundles 4-way
    concurrent via futures::join_all (futures already in
    lockfile), decode/merge sequential in plugin order →
    identical catalog; backend catalog timeout 30s→60s.
    (2) Detection: try v6/v7 scoped caches with typed
    /system/resource listing; generation mismatch discards
    cache unread-for-management; word query (5s cap) only if
    no cache validates; fresh fetch then typed re-detect;
    save scoped by detected generation; Unknown → no load,
    toast, fetch fresh, save current.* only. (3) connect_
    winbox now spawns onto the tab JoinSet (spawn_on) —
    Disconnect abort_all cancels in-flight connect/catalog.
    Connect-API path unaffected (supervisor-owned).
    (4) Stage toasts: Authenticated→detecting version,
    Loading JG catalog.
  - ROS6 probes (live): DNS static [14,3] 0 Complete;
    bridge/port [16,2] 0 Complete; ipv6/address
    [103,79,20,1] 0 Complete, neighbor UNSUPPORTED (honest),
    route [103,79,44,1] 0 Complete (rtype semantics on v6
    unverified — no records); OSPF instance [44,120] 1,
    area [44,122] 1, neighbor [44,125] 0 Complete (v7
    handlers differ — strict suffix resolves, no alias);
    legacy CAPsMAN manager [88,155] 1, radio [88,159] 0,
    provisioning [88,154] 0 Complete; registration-table
    unsupported (candidate /caps/ap/client [88,156] not
    mapped — UI legacy word path unchanged). API traps
    /ipv6/address prefix on stock CHR6 (native resolves).
  - Windows: NO clean-Windows or MSVC environment here;
    gnu check passes, PE imports clean (M22). Acceptance
    testing remains outstanding — do not claim it done.
  - Linux package: makepkg unavailable; PKGBUILD package()
    layout simulated manually (usr/bin + desktop + icon +
    setup script staged, binary launches headless) —
    partial validation only, package not assembled.
- Release candidate preparation (Milestone 25, multi-agent):
  - Source reconciliation correction: the M23-named backup
    (`RustBox-M23-Backup-20261216-233900`) is NOT clean — it
    holds intermediate M23 state (6 modified files, taken
    after M23 edits, before M24 edits). Clean pre-M23
    baseline is the M22 backup. All M23+M24 changes remain
    uncommitted on `release/v0.2.0-pre.1` @ `f69288a`.
  - Fresh complete M24 backup verified before M25 edits:
    `../RustBox-M24-Backup-20261217-001251/repository_snapshot.tar`
    (173 MB, SHA-256 `06423629…d21`); extraction identical
    branch/HEAD/status, 76 tracked hashes OK.
  - Six parallel subagent workstreams (A provenance, B
    lifecycle/MDI, C ROS6 coverage, D Windows, E Linux
    packaging, F cross-version QA) with disjoint ownership;
    B/C/F first attempts hit the free-tier usage limit and
    produced no edits (verified by hashes) — retries
    succeeded. Coordinator sequentialized VM probes + Cargo.
  - Integration fixes (coordinator): (1) connect flow gains
    an `Authenticating…` stage toast before login; the
    word-query version fallback now runs only with a
    non-empty catalog (empty-catalog word query measured
    22.0 s/empty on both generations; post-fetch typed
    re-detect still fixes generation + scoped cache suffix,
    saving the capped 5 s on every cold first-connect).
    (2) Security: typed WireGuard *interface* records are
    now scrubbed at backend ingestion (peer records already
    were) and `record_inspector_typed` centrally scrubs a
    clone before rendering — private-key/preshared-key/
    client-config can no longer reach any typed inspector.
    (3) `packaging/setup-l2-caps.sh` default binary corrected
    `target/release/rustbox-ui` → `target/release/rustbox`
    (PKGBUILD ships the script; no-arg invocation failed).
    (4) Stale RBJG decode doc comment RBJG1–RBJG4 → RBJG6.
  - Lifecycle re-measured (6 sequential cycles per
    generation = 2 passes × 3): ROS6 catalog median 20.4 s
    (max 20.6 s), login 373–413 ms, close 3 ms, API total
    ≤74 ms; ROS7 catalog median 22.4 s (max 22.5 s), login
    484–512 ms, close 2 ms, API total ≤51 ms. Probe-level
    word-version still 22.0 s empty (test measures raw
    stage; product now skips it on empty catalog).
  - ROS6 rerun identical to M24 (catalog 379; DNS/Bridge/
    OSPF/legacy-CAPsMAN Complete; IPv6 neighbor +
    registration unsupported). Agent C downgrade retained:
    ROS6 `/ipv6/address|route` hits Info-wrapped
    `[103,79,…]` handlers identical to IPv4 — likely strict
    segment-match, NOT claimed as IPv6 coverage; rtype
    semantics unverified (0 records). ROS7 regression exit 0
    (catalog 368; IPv6 address `[20,37]` 6 records distinct
    from ROS6 wrapped form).
  - Windows (Agent D, actual published pre.2 artifact):
    zip re-downloaded, SHA-256 `8475bc8f…dd9` matches GitHub
    digest + SHA256SUMS; PE imports = 25 system DLLs, Packet/
    wpcap absent, delay-load empty. Clean-Windows launch +
    MSVC build still blocked (no Windows host, no cl.exe) —
    PE evidence is not launch acceptance.
  - Linux (Agent E): `makepkg`/`pacman` absent on this
    Bazzite host — Arch assembly BLOCKED, not claimed.
    PKGBUILD static checks pass; `url=example.invalid` +
    `sha256sums=SKIP` placeholders must be resolved at
    release time. Linux keeps `packet` feature (verified).
  - Release audit (Agent F): pre.2 carries duplicate
    differently-sized assets under two naming schemes
    (`RustBox-*` canonical vs `rustbox-*`) — pre.3 must ship
    canonical names only. Verdict: **Blocked as-is**
    (uncommitted changes, version still 0.2.0-pre.2);
    becomes Ready-with-limitations after an authorized
    commit + version bump. No commit/tag/publish in M25.
- Bazzite packaging + platform acceptance (Milestone 26):
  - M25 backup verified before edits:
    `../RustBox-M25-Backup-20261217-005317/repository_snapshot.tar`
    (173 MB, SHA-256 `4677eb3b…bc7`); extraction identical,
    76 tracked hashes OK, 12 modified files = M25 state.
  - Five parallel agents (A packaging, B Windows, C lifecycle,
    D ROS6/7 prep, E QA) + 2 verifiers; C hit usage limit
    mid-work after landing its edits (coordinator verified
    via diff vs M25 backup, then C resumed for report).
  - Arch packaging REAL: `rustbox-arch-build` Distrobox
    (docker.io/library/archlinux) created on Bazzite host
    (zero host changes, no rpm-ostree layering). Deterministic
    snapshot (sorted, owner/group 0, HEAD mtime) +
    `makepkg --verifysource` passed; two evidence-driven
    PKGBUILD fixes: strip Arch `-flto=auto` in build()
    (vendored libdbus slim-LTO objects unlinkable by
    Rust/lld) and depends += libx11/libxcursor/libxi/
    libxkbcommon-x11 (winit dlopen names proven by staged
    launch failures). Package built, installed (dep-pull
    proven), launched alive-124 in container, removed clean.
    Tracked PKGBUILD: real URL, real SHA-256, LICENSE
    installed, no example.invalid/SKIP/.invalid. Local
    snapshot semantics documented in PKGBUILD (post-tag:
    switch source to v0.2.0-pre.3 GitHub archive + real sha).
    Coordinator rebuilt snapshot+package from final M26
    worktree (tarball-internal PKGBUILD sha line necessarily
    one generation behind; external PKGBUILD authoritative).
  - Bazzite native: portable binary alive-124 on KDE/Wayland
    host (display present; no visual confirmation claimed).
    Distribution decision: portable tar.gz primary on
    Bazzite; Arch pkg via Distrobox second; Flatpak/AppImage
    deferred (sandbox vs CAP_NET_RAW/L2, no new build chains).
  - Windows: MSVC blocked (no cl.exe/link.exe); published
    pre.2 exe re-verified Packet/wpcap-free (PE only).
    Coordinator built GNU release exe + PE scan (see M26
    report). CI Npcap SDK step removed (YAML re-parsed);
    README-WINDOWS wording corrected (pnet_packet framing
    still linked; driver binding absent); install-windows.ps1
    source-checkout guard + CARGO_TARGET_DIR handling.
    Clean-Windows launch protocol written, NOT executed.
  - Lifecycle (Agent C + coordinator): 30 s timeouts bound
    API-supervisor connect, RoMON gateway connect, Winbox
    TCP connect + login (was: indefinite "Connecting..." on
    silent peer). Cancellation verdict: refresh_* token
    cancellation NOT required — pending-drain terminates
    waiters, parked-tab events discarded, closed-tab sends
    dropped; residual post-drain registration race is
    protocol-side, latency-only. DEFECT fixed by coordinator:
    RoMON gateway failure never sent RomonAgents, bricking
    romon_discovering (spinner+button) until restart — now
    sends empty agents on failure. IPv6 family filter:
    refresh_ipv6 retains only ':'-literal addresses
    (model::address_is_ipv6 + unit test), so ROS6 wrapped
    [103,79,20,1] IPv4 rows cannot render as IPv6; ROS7
    [20,37] unaffected.
  - Live regressions identical: ROS6 catalog 379 (median
    20.4 s), ROS7 catalog 368 (median ~22.4 s), exit 0 both.
    Cache-switch trace (Agent D): no cross-generation
    contamination path; word-detect branch now unreachable
    by invariant (dead but harmless).
  - Release audit (Agent E): secret scan clean; pre.2
    SHA256SUMS covers only versioned asset pair (duplicate
    naming flagged — pre.3 canonical names only). Verdict
    remains Blocked for publication: uncommitted worktree,
    version still 0.2.0-pre.2, no tag. Draft
    RELEASE_NOTES_v0.2.0-pre.3.md added (unpublished).
    No commit/tag/publish in M26.
- Release finalization (Milestone 27):
  - M26 backup verified before edits:
    `../RustBox-M26-Backup-20261217-014547/repository_snapshot.tar`
    (173 MB, SHA-256 `216684860f4e…a0b8`); extraction
    identical branch/HEAD/status incl. untracked notes,
    76 tracked + 1 untracked hashes OK.
  - Version reconciled to `0.2.0-pre.3`: workspace
    `Cargo.toml:17` is the single authoritative declaration
    (all crates inherit `version.workspace`), Cargo.lock
    refreshed, PKGBUILD `pkgver=0.2.0.pre.3` (mapping comment
    updated), README-WINDOWS header. Historical pre.2
    mentions (README/SKILL history, pre.2 notes) intentionally
    unchanged. No `--version` flag or in-window version
    display exists (verified) — binary version comes from
    Cargo metadata; Windows resource file has no hardcoded
    version and is host-cfg only (cross-builds skip it).
  - Source snapshot regenerated from the final worktree
    (top dir `rustbox-0.2.0.pre.3/`, deterministic tar
    policy, HEAD mtime) and the tracked PKGBUILD checksum
    updated to its real SHA-256; remote tag-source
    verification remains PENDING (no v0.2.0-pre.3 tag).
  - Subagent quota was exhausted this milestone; assignments
    from the milestone spec were executed sequentially by the
    coordinator with the same gates, and no gate was skipped.
- Domain UI migration (Milestone 8): backend refreshers for
- Domain UI migration (Milestone 8): backend refreshers for
  addresses, routes, firewall, DHCP leases, bridges, ARP and
  routing sub-queries try `domain_rows()` first (native typed
  records through `RouterBackend::list_domain_records`); API
  sessions (`supports_domain_engine() == false`) fall back to word
  queries, JG-capable sessions report unsupported without
  fallback. Bridges/Wireless derive from
  `list_interfaces_domain()` filtered by subtype label. Telemetry
  polls identity (`identity` field) and resource singletons via
  the domain engine on Winbox sessions.
  `UiEvent::Interfaces { rows, complete }` carries native
  completeness; the Interfaces window adds local search
  (`filter_interface_rows`), sorting (`sort_interface_rows`,
  missing MAC last), a shared `record_inspector`, partial and
  updated-seconds-ago indicators. Live-verified handlers:
  ip/address `[20,1]` 3 records, arp `[20,8]` 2, routes
  `[44,21]` 21 complete, dhcp leases `[23,1]` 1. (The Milestone 8
  firewall/filter `[44,149]` and NAT-unsupported notes were later
  found to be flexible-resolve misassignments and are corrected by
  the Milestone 11 firewall evidence above.) CapsMAN, bridge ports, DNS
  static, files, backup and IPv6 windows remain on word queries.
- JG predicates, clock context, compounds and QuickSet
  (Milestone 6, verified on the 7.20.8 bundles):
  - Predicate kinds observed (9 bundles): `slot` 816 merged,
    `bitmap` 666, `not` 548, `number` 423, `bool` 303, `or` 27,
    `string` 23, plus preserved-unknown `syscap` 52, `addon` 22,
    `supportmsgid` 22, `board` 14, `numarrayany` 9, `winbox` 1.
    Semantics mirror webfig `pred.*.isTrue` (tik4net
    `WinboxJgCondition`): bool = truthiness inverted when `value:`
    absent; number = candidate membership (missing operand 0);
    bitmap = `(v & mask) == value`; string = equality (missing
    ""); not/or three-state; slot indirection through the context
    (missing slot = Unknown). Evaluator bounds: depth 16, 256 ops.
    Dynamic `pred` gates candidate ROWS of its handler (slot reads
    candidate fields like `type`/`caps`/`wbands`); only `True`
    survives filtering. `enumfilter` filters reuse the same gate.
    `type:'cond'` = AND of `{on:'<label>',pred}` clauses with
    declared-`def` fallback and `oron:` chains (cycle-guarded);
    captured per window (`JgEntry.conditions`, field `on:`), never
    used to hide rows (tik4net measured only specific conditions
    honoured by the API — do not generalize).
  - Clock context: board singleton `[24,2]` (`uptime` u1 seconds,
    `jiffies` u2e hundredths — same counter, use jiffies) + clock
    singleton `[24,0]` key 7 (epoch in router frame). Boot
    hundredths = now*100 + 50 − sinceBoot − betweenReads.
    `M2Multiplexer::clock_context()` fetches once per connection
    (get-singleton `0x00FE000D`, primed by the first JG getall) and
    `Pending` carries it into row rendering. Relative dateandtime
    and age convert only with this context; otherwise raw. Live:
    `last-link-down-time` renders a wall-clock date.
  - Wire arrays beyond U32Array were missing and dropped whole
    frames: `0x80` BoolArray, `0x90` U64Array (multibignumber),
    `0x98` Addr6Array, `0xB0` RawArray, scalar addr6 `0x18` — all
    now decoded (count u16 + fixed/len-prefixed elements).
    Multinumber elements decode through the unnamed element child
    (`JgFieldDef.element`, canonical `JgValue::List`); list fields
    inherit the element option source. `network6` = 16 raw bytes +
    prefix-length mask sibling. `multinetwork` = parallel arrays
    via `maskid` or flattened pairs; `range:1` elements render
    aligned blocks as `addr/prefix`, else `start-end`. Tuple parts
    are captured (`parts`, `sep:`) and joined for message values;
    scalar tuple parts remain their own record fields on the wire.
  - QuickSet: `type:'item'` windows (path + title/group + fields +
    conds; 98 parsed / 97 merged) live in
    `JgCatalog.quickset_items()` / `item_by_handler()`, separate
    from map entries, read via get-singleton. `/system/resource`
    is item `[24,2]`, `/system/clock` is item `[24,0]` — the clock
    fetch depends on this. No QuickSet writes.
  - `nameval` object form is `{type:'concat',first,second,sep}`
    (34 occurrences, nestable; first/second are field labels or
    nested concats): `JgNamevalExpr` evaluates against the
    referenced row; any missing field = unresolved label.
  - Coverage: `JgRefreshReport.per_plugin` rows carry
    handlers/schemas/fields/static/dynamic/unresolved/quickset per
    bundle; `coverage` adds `predicate_forms`,
    `compound_fields`, `conditions`, `quickset_items`.

- mproxy read replies carry file data only under user `key_3`
  (other user keys are status echoes such as `key_4=true`);
  collecting every `key_*` in HashMap order corrupts multi-read
  transfers (observed: literal `true` inserted at a 32768-byte
  boundary, gzip CRC mismatch). Completion per command is the
  stream's 2 s idle path (success replies carry no `SYS_STATUS`);
  file EOF is a short/empty `key_3` chunk. One request maps to one
  reply frame.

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
interchangeable. Winbox connects with EC-SRP5, loads/saves the
catalog cache (RBJG6; RBJG1-RBJG5 readable), then runs through
`M2Multiplexer`.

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

