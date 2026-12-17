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
Layer 2 features need `CAP_NET_RAW` on Linux (Windows builds ship without
the packet-capture driver binding, so L2 is unavailable there); without it
RustBox degrades cleanly to IP-only mode.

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

Install Rust stable with either the GNU toolchain
(`x86_64-pc-windows-gnu`, used by the prebuilt Windows binaries) or the
MSVC toolchain (`x86_64-pc-windows-msvc`, Visual Studio C++ build tools).
No Npcap SDK is needed to build: the packet-capture driver binding
(`pnet_datalink`) is feature-gated off on Windows, so the binary does not
link `Packet.dll`/`wpcap.dll`. See "Windows support" below for the testing
status of these builds.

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

Layer 2 discovery (MAC-Telnet, raw RoMON) needs `CAP_NET_RAW` on Linux.
Windows builds ship without the packet-capture driver binding, so L2 is
unavailable there (MNDP over UDP still works). Without `CAP_NET_RAW`
RustBox stays in IP-only mode.

## Windows support

RustBox provides Windows x86_64 build artifacts through its CI build
pipeline.

**Testing status: Not yet technically tested on Windows.**

The project is currently developed and verified using a Linux
environment. Windows executables may be cross-compiled and packaged
through CI, but have not yet undergone runtime testing on a native
Windows installation or Windows virtual machine.

Consequently:

- Windows compilation and packaging may be verified through CI.
- Windows executable architecture and PE imports may be inspected.
- Native Windows application startup has not been verified.
- GUI rendering on Windows has not been verified.
- RouterOS connectivity from Windows has not been verified.
- Required Windows runtime dependencies have not been validated on a
  clean Windows installation.

Windows users should consider the current builds experimental until
native Windows runtime testing is completed.

Two Windows distributions exist: the canonical GNU build
(`x86_64-pc-windows-gnu`, no Packet/wpcap imports, UCRT-based) and an
MSVC build (`x86_64-pc-windows-msvc`, produced by CI) whose observed
imports include `VCRUNTIME140.dll`. Whether that runtime is present on
a given clean Windows installation is unverified — the MSVC build's
runtime dependency requires native Windows verification before it can
be considered tested. No runtime DLLs are bundled with either build.

| Platform | Build | Packaging | Runtime | GUI acceptance |
|---|---|---|---|---|
| Linux x86_64 | Verified | Verified | Bazzite startup verified | Full interaction pending |
| Windows GNU x86_64 | CI verified | CI verified | Not tested on Windows | Not tested |
| Windows MSVC x86_64 | CI verified where available | CI verified where available | Not tested on Windows | Not tested |

Future releases containing Windows binaries carry the same testing
notice in their release notes.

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
  they use mepty when a catalog handler errors. mproxy `[2,2]` on 7.20.8 is
  now verified: open with `cmd=7`, read chunks with `cmd=4` (`SESSION_ID`,
  `key_2 = 32768`), close with `cmd=5`. The `list` catalog is a JS object
  literal of `name` / `unique` plugin names; bundles are read as
  `<unique>.jg.gz` and gzip-decoded into `JgCatalog` (live runs populated
  356 map-handler entries, persisted as `RBJG3` — `RBJG1`/`RBJG2` caches
  still decode; partial refreshes merge into the last known-good
  catalog). Catalog entries carry handler
  addresses such as `[44,96]`, invoked as `SYS_TO` with
  `SYS_CMD = 0xFE0004` (getall) and `RecordKey.Flags` (`0xFE000C`) =
  `0x10000005`. getall records live in the session message-array
  `0xFE0002`; continuation TLVs `0xFE0003`/`0xFE0015` are echoed on the
  next request. Generic command constants are `0x00FE0002`…`0x00FE0006`
  (session namespace in bits 16–23; the grouped literal `0xFE00_0004`
  is a different command the router refuses with NotPermitted).
  `/interface/print` resolves `/interfaces → [20,0]` and returns six
  records natively (`ExecutionSource::JgCatalog`, zero fallbacks);
  `execute()` still attempts the native getall first and falls back to
  counted mepty only when it completes empty. Catalog entries carry
  handler addresses plus extracted field schemas, with
  `inherit:'iface'` windows resolved in a second pass against the
  bundle defining `generic:'iface'` (`[20,0]`).

  JG metadata model (Milestone 5, all derived from the 7.20.8 bundles):

  - Static enums come in two forms: array `values:{type:'static',
    map:['disabled','enabled']}` (index = value) and object
    `values:{type:'static',map:{0:'20MHz',101:'20/40MHz Ce',4294967295:'timeout'}}`
    (key = value; keys can be sparse and exceed `i32::MAX`). Both map
    to one `JgEnumDefinition` of `(JgEnumValue, label)` variants.
    Unknown wire values keep their raw number with no label.
  - Dynamic enums reference a live table:
    `values:{type:'dynamic',path:[20,0]}` (option value = referenced
    row `.id` at `0xFE0001`; label = row `name`, else the table's
    declared `nameval` field). `defenum` adds one sentinel member,
    `pair` tries several tables in order, and `pred:` filters are
    preserved as metadata (`has_predicates`). The `queryenum` family
    (`queryenum`/`offsetenum`/`slotenum`/`remapenum`) is
    runtime-computed and reported unresolved, never guessed. Live
    options are fetched with native getall, bounded and cached, in
    backend tasks — never from the egui render loop.
  - Semantic types stay separate from wire types: `dateandtime` is
    epoch seconds UTC (absolute; `relative:1` is uptime-clock ticks
    and stays raw without a boot-epoch seed), `interval` is a tick
    count in 1/`scale` seconds rendered compactly (`1w`, `5m`,
    `1s500ms`), `age` is an uptime-clock stamp (raw without uptime
    context), `fixedpoint` is a signed scaled decimal (`scale`,
    time postfixes render as durations), and the `bignumber` family
    is lossless decimal text. Canonical `JgValue`s preserve the raw
    count; display formatting is a separate def-driven layer.
  - Conflicts are categorized in the refresh report
    (`[label-conflict-*]`, `[anchor-conflict]`,
    `[schema-field-conflict]`, `[schema-enum-conflict]`,
    `[inherit-conflict]`) with source/hierarchy provenance; losing
    handlers are preserved in the winner's `alternates`.
    `JgRefreshReport.complete` tracks handler/inheritance
    completeness only; static/dynamic/unresolved coverage is
    reported separately (`coverage`, `unresolved_dynamic`).

  Advanced metadata (Milestone 6):

  - Predicates are typed and evaluated three-state
    (`True`/`False`/`Unknown`, never unknown-as-true). Observed
    forms: `{type:'bool',value:0|1}`, `{type:'number',value:[...]}`,
    `{type:'bitmap',mask:M,value:V}`, `{type:'string',value:'...'}`,
    `{type:'not',pred:{...}}`, `{type:'or',pred:[{...}]}` and
    `{type:'slot',pred:{...},slot:'<name>'}` (slot = sibling or
    candidate-row field). Other kinds (`syscap`, `board`, `addon`,
    `quickset`, `arch`, `supportmsgid`, `numarrayany`, …) are
    preserved as `Unknown` and never evaluated. Dynamic options are
    gated per handler by their `pred` (candidate-row context);
    `enumfilter` members are gated likewise; `Unknown` excludes.
    `type:'cond'` clauses (`{on:'<label>',pred:{...}}`, AND, optional
    `oron:` fallback) are captured per window and evaluable via
    `eval_condition` — rows are never hidden on unmeasured grounds.
  - Router clock context comes from the board singleton `[24,2]`
    (`uptime` + `jiffies` hundredths) and clock singleton `[24,0]`
    (key 7 epoch), fetched once per connection. Relative
    `dateandtime` converts through the derived boot epoch and `age`
    stamps become durations; without context both stay raw.
  - Compound types: list elements decode through their declared
    element definition (`JgValue::List` canonical, def-driven
    display), `network6` = addr6 bytes + prefix-length sibling,
    `multinetwork` = parallel/flattened addr+mask pairs (range
    elements render RouterOS ranges), `tuple` parts render joined
    by the declared separator. Unknown compounds stay raw.
  - QuickSet `type:'item'` windows (98 parsed, 97 merged) are
    catalogued separately (`JgCatalog::quickset_items`) with fields,
    conditions and nesting; read-only metadata only.
  - `nameval` concat expressions (`{type:'concat',first,second,sep}`,
    nestable) resolve labels from referenced-row fields; missing
    fields leave the label unresolved.
  - Persistence is `RBJG6` (RBJG4 plus entry `type_value`, RBJG5 plus
    subtype labels); `RBJG1`-`RBJG5` still decode.
    The refresh report adds `per_plugin` coverage rows plus
    predicate-form, compound, condition and QuickSet counts.

  Domain layer (Milestone 7, read-only):

  - `rustbox_protocol::domain` resolves handlers through the live
    JG catalog (exact stem, then QuickSet item, then flexible
    resolve with deterministic suffix/lexicographic tie-breaks) and
    lists typed records natively. `DomainResult` carries
    `complete`, execution source, handler and diagnostics — partial
    results are never presented as complete, and there is no mepty
    path in the domain engine.
  - Interfaces: typed `InterfaceRecord` (id/name/subtype label from
    `typevalue` windows/MAC/MTU/running/counters) over
    `/interfaces -> [20,0]` on 7.20.8, plus local search, sorting
    and counter-rate helpers (rates only from successive samples;
    resets stay unrated). The desktop interface table reads this
    engine on Winbox sessions and falls back to the API word query
    only on API-transport sessions.
  - System: identity, resource and clock singletons resolved via
    QuickSet items, with `RouterClockContext` reuse.
  - IP/DHCP/routing/firewall: address, ARP, DHCP server/client/lease
    listings through catalog handlers, with `.id`/name reference
    resolution that stays unresolved instead of guessing.
    Wireless/PPP filter live interface records by declared type.
  - Routing and firewall paths are inventoried against the live
    catalog (`inventory`); unsupported paths (e.g. nat and
    address-list labels in 7.20.8, which share the firewall
    handler family without distinct labels) report unsupported
    honestly instead of guessing handlers.

  Desktop domain integration (Milestone 8):

  - The Interfaces, Addresses, Routes, Firewall, DHCP leases,
    Bridges (via typed interfaces), ARP and Wireless windows now
    refresh through the domain engine on Winbox sessions. API
    sessions keep their word-query paths. A native
    `UnsupportedCommand` (JG-capable transport, no handler) is
    reported as unsupported with no fallback; native read failures
    stay observable. Addresses, routes, firewall filter/mangle,
    DHCP leases (1 live), ARP (2 live) and routes (21 live)
    verified against CHR 7.20.8.
  - Telemetry polls identity/resource through the domain
    singletons on Winbox sessions (word-query fallback on API).
    Routing aggregation tries the domain engine per sub-path.
  - The Interfaces window gained local search (name/type/MAC/id),
    sorting (name/type/MAC, missing last), a shared property
    inspector for the selected record, partial-result and
    updated-seconds-ago indicators. `UiEvent::Interfaces` carries
    native completeness. No network activity in render loops.
  - Wireless/PPP windows use typed interface filtering where
    supported; on the reference CHR both legitimately show zero
    configured interfaces (distinct from retrieval failure).

  Unified typed UI (Milestone 9):

  - Shared view-model (`model::TableRow`, `DomainViewState`,
    `ViewStatus`) drives metadata-column tables with click-to-sort
    headers, type-aware local sorting (numeric/IP/bool aware,
    missing values last in both directions), local search and
    stable `.id` selection. The IP Addresses window renders
    through the shared table over typed domain records; the
    Interfaces window keeps its traffic columns and gains the
    shared typed property inspector.
  - Typed inspectors show canonical name, formatted value,
    semantic type, numeric key and unknown-field status for
    interface and IP address records; unknown fields are never
    dropped.
  - Backend refreshers for addresses, routes, firewall, DHCP
    leases, bridges, bridge ports (`[16,2]`), ARP, DNS static
    entries (`[14,3]`), telemetry singletons and routing
    sub-paths now run through the domain engine on Winbox
    sessions, with per-sub-path provenance diagnostics in the
    Routing window. API sessions keep word queries; JG-capable
    sessions report unsupported handlers without fallback. NAT
    and address-list remain explicitly unsupported (shared
    firewall handler family, no distinct label) and the firewall
    window says so on the NAT tab.

  Typed rendering completion (Milestone 10):

  - Routes, Firewall filter/mangle, DHCP leases, Bridges, Bridge
    Ports, ARP, DNS static entries, Wireless interfaces and the
    Routing RIB now render through the shared `record_table` when
    native typed records are present. API sessions render the same
    table from the legacy row fields, so selection, search, sorting
    and status state stay consistent without changing transports.
  - Each migrated window has its own `DomainViewState` search,
    status and freshness labels. Backend events carry typed
    `DomainRecord`s alongside legacy rows, and selections are
    reconciled by stable `.id` after every refresh.
  - The typed inspector shows field, formatted value, raw value,
    semantic type and numeric key. Exact interface and bridge
    references navigate by `.id` or exact name; unresolved
    references do not navigate.
  - NAT and address-list remain explicitly unsupported. BGP and
    OSPF tabs, WiFi registrations, CapsMAN, files, backup and IPv6
    windows remain on their existing legacy or word-query paths.

  Advanced domain completion (Milestone 11):

  - Routing BGP and OSPF tabs now use the shared typed table and
    inspector when native records are present, with per-sub-path
    diagnostics and legacy-row fallback on API sessions. Live CHR
    (7.20.8): BGP session `[29,1]` and connection `[96,1]` resolve
    (zero records collected, collection incomplete on a router with
    no BGP peers); OSPF instance `[44,48]`, area `[44,113]` and
    neighbor `[44,110]` each return one complete record.
  - The WiFi Registration Table resolves through the wave2 JG node
    `Registration` (`[138,4]`, hierarchy `WiFi`, nameval MAC
    address) and renders typed when records are present. On the
    reference CHR it collects zero clients with incomplete
    collection (no wireless clients configured); API sessions keep
    the word-query registration table.
  - Inspector interface/bridge references now use an asynchronous
    `ReferenceResolver`: exact `.id` first, exact name only for
    name-based references, duplicate names reported as ambiguous,
    bounded per-router cache (128 entries), generation-based stale
    rejection, and invalidation on relevant refreshes and session
    reset. Unresolved lookups dispatch one bounded backend fetch;
    rendering never performs network I/O.
  - Firewall handler evidence was corrected from the JG bundles:
    IP Filter `[20,3]`, NAT `[20,5]`, Mangle `[20,7]` and Address
    List `[20,35]` are distinct roteros map nodes with no `typeon`
    discriminator (`[44,149]` is the separate MPLS LDP Accept
    Filter). Truncated labels collide with the IPv6 bundle, so the
    catalog merge now also preserves losing schemas under
    hierarchy-qualified labels (for example
    `/firewall/firewall/rule`); the RBJG6 format is unchanged and
    the live catalog grows from 356 to 368 entries. Live CHR
    resolves all four IP firewall paths above (zero records each
    on the reference router). No firewall write workflows were
    added or changed.
  - Wireless/PPP coverage is fixture-verified only for non-empty
    subtype filtering (wave2 WiFi `typevalue:68` -> `wifi`, PPP
    family labels); the reference CHR still has no configured
    wireless/PPP interfaces, so live non-empty coverage remains
    unavailable.
  - Remaining legacy modules by audit: CapsMAN (wave2 radio/
    provisioning/registration nodes exist, but manager/singleton
    mapping needs a separate design), Files and Backup & Updates
    (file handler subtypes and composite backup state), and IPv6
    (address/neighbor maps exist; route subtype filtering needs
    `typevalue` handling) stay on their existing paths for now.

  Collection lifecycle and IPv6 integration (Milestone 12):

  - Native getall collection now follows verified pagination:
    page replies carry their continuation cursor (`FE0003` /
    `FE0015`) verbatim into the follow-up request, and a page
    without either key is the handler's last-page signal. Every
    collection ends with an explicit lifecycle outcome
    (`Complete`, `Partial`, `TimedOut`, `Unsupported`, `Failed`,
    `CompletionUnknown`) plus a reason diagnostic; collected
    records are preserved on partial/timeout/trap ends.
  - Zero records are classified `Empty` only on positively
    confirmed completion. Live CHR evidence after the fix: BGP
    session `[29,1]` and IP NAT `[20,5]` now complete as empty,
    while BGP connection `[96,1]` and WiFi registration `[138,4]`
    still return no page within budget on this router and are
    reported `TimedOut` — never as verified empty.
  - IPv6 Addresses `[20,37]`, Neighbors `[20,38]` and Routes
    render through the shared typed tables/inspectors with
    per-tab view state. IPv6 routes are the route anchor `[44,21]`
    filtered strictly to subtype `rtype=3` (IPv4 subtype is
    `rtype=2`; unknown/missing subtypes are never classified as
    IPv6). Live CHR: 6 IPv6 addresses, 1 neighbor and 6 filtered
    IPv6 routes, all complete. API sessions keep word queries.
  - CapsMAN and Files investigations were completed without
    forcing migrations: wave2 Radio/Provisioning handlers exist
    but the manager record source remains unmapped, and the two
    file generations (`[72]` / `[72,5]`, `typeon:'type'` subtypes,
    tree parents) need generation-selection evidence before a
    typed Files listing is safe. Both windows stay legacy.

  Pagination validation, Files and CapsMAN (Milestone 13):

  - Continuation pagination is now unit-proven end to end
    (FE0003-only, FE0015-only, both fields verbatim and in order,
    three pages, empty intermediate pages, duplicates preserved,
    channel-close and cancellation cleanup). Live multi-page
    validation remains unavailable on the CHR lab: the largest
    natural read-only datasets are single-page there (`/log`
    handler `[3,1]` returns 4 records complete in ~10 ms; routes
    21 records). No live multi-page claim is made.
  - Files: both generations are live on RouterOS 7.20.8 and
    return the same two flat records (Script=3, Directory=5):
    legacy `[72]` (winner at `/file`, `container` parents) and
    File2 `[72,5]` (qualified `/file-list/file`,
    `containerMsgId`). The Files window now renders typed records
    through the shared table/inspector with subtype labels and
    collection status; API sessions keep the word query.
  - CapsMAN (wave2): the manager is the QuickSet singleton item
    `[138,16]` (live: 1 complete record), Radio `[138,10]`
    resolves complete-empty and Provisioning `[138,18]` returns
    one complete record. The CapsMAN window now reads the
    manager/Radio/Provisioning through the domain engine with
    typed tables where records exist; Registrations stay on the
    word-query path and legacy `/caps-man/*` generation handling
    is unchanged. No CapsMAN editing was added.

  Live pagination proof, Files tree and CapsMAN completion
  (Milestone 14):

  - Live multi-page collection is now proven on RouterOS 7.20.8:
    after generating log entries with failed logins on the
    isolated lab CHR (no configuration writes), `/log` (handler
    `[3,4]`) returns 301 records over **2 pages** with
    continuation observed, status Complete, 0 duplicates, in
    ~2.1 s. The Info diagnostic reports page count, record count
    and continuation observation for such collections.
  - Routing handler misassignments from flexible resolution were
    corrected with verified aliases: BGP Session `[44,33]`,
    BGP Connection `[44,34]` (previously Web Proxy `[96,1]`),
    OSPF Instance `[44,109]` (previously BGP Instances
    `[44,48]`), and `/log` → Log Entry `[3,4]` (previously
    Logging Actions `[3,1]`). Live after the fix: BGP session
    and connection each return 1 Complete record; the earlier
    BGP-connection timeout was the wrong handler, not a silent
    BGP handler. WiFi Registration `[138,4]` still times out
    with zero records on the CHR and stays `TimedOut`.
  - Files gained a generation-aware directory tree (Flat/Tree
    toggle; flat remains the default fallback). Parent
    resolution is same-generation only (`container` numeric ids
    for `[72]`, `containerMsgId` identities for `[72,5]`);
    orphans, cycles and duplicate identities are reported, never
    discarded. Live CHR files are top-level only, so nested
    live tree rendering remains fixture-verified.
  - CapsMAN Registrations now use the typed `[138,4]` listing
    (with honest TimedOut status on the CHR) and a Remote CAP
    tab (`[138,17]`, live Complete empty) was added. Legacy
    generation handling and all pre-existing actions are
    unchanged; no CapsMAN writes were added.
  - Files live hierarchy, hardware coverage, larger pagination
    and resolver hardening (Milestone 15):
  - Live pagination extended beyond two pages: after 640 failed
    logins on the isolated lab CHR (volatile log buffer only, no
    configuration writes), `/log` (`[3,4]`) returns 651 records
    over **4 pages**, continuation observed, status Complete,
    0 duplicates, ~2.1 s (live evidence; collector unchanged,
    bounds unchanged: 10 s / 2 s / 4096 / 256 / 5 s).
  - Live nested Files verified on RouterOS 7.20.8 (isolated lab;
    created `m15test/`, `m15test/inner/`, `m15test/inner/deep.txt`,
    `m15test/top.txt` via API, all removed by id afterwards):
    legacy `[72]` parents are numeric `container` ids and the
    root sentinel is `4294967295` (`u32::MAX`), not 0 — the tree
    now treats MAX as root. File2 `[72,5]` has no FE `.id`; its
    identity is the `id` message inner text (full path) and its
    parent is the `containermsgid` message inner text (absent at
    root), matching within the same collection. `<message>`
    formatted placeholders are never used as identities.
    Generation isolation unchanged. Tree UI gained expand/
    collapse (per-directory + all), search over name/subtype/
    parent context preserving ancestors, refresh-pruned collapse
    state, Partial-collection banner, and File2-correct
    selection/inspector identity on both flat and tree views.
  - CapsMAN/WiFi hardware coverage remains **unavailable lab**:
    the CHR has no wireless hardware, so non-empty Radio
    (`[138,10]`, 0 Complete), Registration (`[138,4]`, TimedOut
    0) and Remote CAP (`[138,17]`, 0 Complete) records cannot be
    produced there; Manager (`[138,16]`, 1 Complete) and
    Provisioning (`[138,18]`, 1 Complete) re-verified live.
    WiFi/PPP interface lists are empty on CHR (0 records);
    subtype predicates stay unit-tested. Legacy `/caps-man/*`
    word-query path and wave2 separation unchanged; no writes.
  - Resolver hardening: the WiFi registration alias now also
    requires the observed handler `[138,4]`; all nine explicit
    aliases (4 firewall, 4 routing/log, 1 WiFi) have a documented
    inventory in `domain.rs` and decoy tests (wrong handler only,
    wrong hierarchy only, insertion-order independence). Alias
    selections emit one Info diagnostic. M14 routing corrections
    intact and live-reverified (BGP session/connection, OSPF
    instance, `/log`).
  - M15 backup gate, strict flexible resolution and resolver
    coverage expansion (Milestone 16):
  - Verified external backup of the complete M15 worktree was
    created before any M16 edit (archive with `.git`, index,
    tracked/modified/untracked files incl. `domain.rs`;
    extraction re-verified branch/HEAD/status and hashes).
  - Flexible resolution now has a strict domain-layer variant:
    when the top two catalog candidates tie on the full ranking
    key with different handlers, resolution returns explicit
    unsupported instead of an arbitrary pick. The ranking key
    gained suffix-before-prefix and stem-specificity elements
    (live-derived from `/interface/bridge/port` → `[16,2]`).
  - Collision audit on the live 368-entry catalog:
    `/ip/rule` (22-way tie) and `/ipv6/firewall/filter`
    (2-way tie) are now honestly unsupported instead of picking
    semantically wrong handlers; no new aliases were invented.
    Full exposed-path inventory (~30 paths) and evidence
    classifications are documented in the developer skill file.
  - CapsMAN relationship audit (catalog schema evidence; no
    live values on the radio-less CHR, so no new relationships
    implemented): `interface` fields exist on Radio and
    Registration schemas, `radio-mac` on Provisioning, and
    `interfaces` on the Manager item; Remote CAP has no
    reference field and stays flat. Wireless hardware coverage
    remains unavailable without a physical wave2 AP.
  - Menu-wide resolver audit and strict-integration fixes
    (Milestone 17):
  - Verified external M16 backup created before any M17 edit
    (archive with `.git`, index, tracked/modified/untracked
    files; extraction re-verified branch/HEAD/status/hashes).
  - Complete inventory of all 21 MDI windows mapped to their
    data sources (see developer skill file for the matrix).
    Centralization verified: every native listing goes through
    `RouterBackend::list_domain_records` →
    `domain::list_domain_records` (explicit alias, then
    singleton item, then `resolve_strict`); the UI holds no
    handler literals except post-resolution File generation
    classification.
  - Three remaining plain-flexible `resolve()` call sites in
    the execute path (`jg_getall_stream` dispatch and two
    field-enrichment merges) now use `resolve_strict`: tied
    paths fall through to the existing mepty fallback instead
    of running an arbitrary handler. Intentional word-query
    paths remain classified (API transport, legacy generation
    probes, per-path routing fallback, specialized pollers).
  - `DomainId::ALL` inventory contract test plus ambiguous-tie
    inventory test (explicit unsupported, never wrong-family
    data). `/ip/rule` and `/ipv6/firewall/filter` remain
    honestly unsupported; no handlers guessed. Live CHR probe
    re-verified unchanged (pagination 4 pages, Files nested,
    CapsMAN empty states). Wireless hardware still unavailable.
  - Typed Log migration, WireGuard typed migration, verified
    M17 backup (Milestone 18):
  - Verified external M17 backup created before any M18 edit
    (archive with `.git`, index, tracked/modified/untracked
    files; extraction re-verified branch/HEAD/status/hashes).
  - Log window now uses the typed domain listing on JG
    sessions (`/log` verified alias → `[3,4]`, fields
    time/topics/message/buffer) with the shared table and
    typed inspector, stable selection across polls, and
    collection-status/freshness labels. The 1 s poller,
    cancellation, and error behavior are unchanged; API
    sessions keep the legacy word-query poller and grid.
    Typed collections keep full pagination semantics
    (live: 4 pages, Complete, 0 duplicates).
  - WireGuard migrated on catalog evidence: interfaces are
    the `wireguard` subtype (typevalue 70) of generic
    `/interface`; peers are handler `[20,110]` at
    `/wireguard/peer`, strict-resolved live (0 Complete on
    CHR). Both tabs now use shared typed tables/inspectors
    on JG sessions; API sessions keep word queries. Peer
    `private-key`, `preshared-key`, and `client-config`
    values are redacted before records reach the UI.
    Pre-existing Add/Remove/Enable/Disable actions preserved
    unchanged; no new writes. Physical wireless hardware
    validation remains unavailable (CHR only).
  - Queue + Backup & Updates typed migration (Milestone 19):
  - Verified external M18 backup created before any M19 edit
    (archive with `.git`, index, tracked/modified/untracked
    files; extraction re-verified branch/HEAD/status/hashes).
  - Queues: the window exposes Simple Queues only. Catalog
    splits `/simple/queue` `[20,9]` (target + upload/download
    fields) from generic `/queue` `[20,12]` (parent/queue-type
    tree fields); strict resolution alone picks `[20,12]` for
    `/queue/simple`, so a verified alias (label + handler +
    `Queue List` hierarchy, decoy-tested) now resolves it to
    `[20,9]` — live Complete-empty on CHR, no queue created.
    The 1 s poller and refresh use the typed listing on JG
    sessions (rates are same-record fields); API sessions keep
    the word poller. Shared table/inspector added; existing
    Add/Enable/Disable/Remove actions preserved unchanged.
  - Backup & Updates: backup files now read via typed `/file`
    (filtered `.backup`), packages via typed `/system/package`
    `[24,23]` (live 1 record), both with shared tables,
    inspectors, and honest statuses; RouterBOARD firmware
    stays on the word singleton query (typed singleton
    `[24,17]` exists but is empty without RouterBOARD
    hardware — documented specialized path). Save/Load/Remove
    actions preserved; no new writes. `DomainId::ALL` grows
    14 → 16 (`QueueSimple`, `SystemPackages`).
  - Final coverage audit, queue/routerboard validation and
    data-integrity fixes (Milestone 20):
  - Verified external M19 backup created before any M20 edit
    (archive with `.git`, index, tracked/modified/untracked
    files; extraction re-verified branch/HEAD/status/hashes).
  - Final inventory: all 21 MDI windows classified (typed /
    typed-specialized / legacy-word / specialized-tool /
    unsupported-ambiguous) with Winbox and API sources; no
    management window remains on an unjustified legacy path.
    RouterBOARD firmware migrated to its typed singleton
    (`[24,17]`, fields model/current/upgrade/factory-firmware
    all read-only — catalog-verified; Complete-empty on CHR
    without hardware); word query retained for API sessions.
  - Simple Queue non-empty validation on the disposable lab
    CHR: created `m20testq` (192.0.2.0/24, 1M/2M, disabled)
    via API, read typed `[20,9]` (split limits correct,
    word parity for limits/identity), removed by exact id,
    verified gone. Two defects found and fixed/documented:
    duplicate `target` fields made the formatted attribute
    the enum selector `"0"` — projection now prefers the
    multi-typed target field (unit-tested, live-shaped
    fixture); typed schema has no named `disabled` field, so
    the typed-mode Enable/Disable toggle is disabled with an
    explanatory tooltip instead of acting on a synthetic
    `false` (API/legacy path unchanged).
  - Package integrity: typed table no longer shows an
    invented `disabled` column (schema has none). Synthetic-
    default audit: remaining `parse_bool` projections are fed
    by explicit API proplists (real values) or documented
    above. Physical wireless hardware remains unavailable.
  - RouterOS 6.49.24 live compatibility and cache isolation
    (Milestone 23):
  - Verified external M22 backup created before any M23 edit
    (archive with `.git`, index, tracked/modified/untracked
    files; extraction re-verified branch/HEAD/status/hashes).
  - Official RouterOS 6.49.24 CHR downloaded from mikrotik.com
    (SHA-256 verified against the official sidecar) and booted
    in an isolated QEMU lab. Native Winbox EC-SRP5 auth works
    on 6.49.24; JG catalog downloads (379 entries vs 368 on
    7.20.8); RouterOS API works fully. Version-aware fixes
    from live evidence: catalog caches are now scoped per
    RouterOS generation (v6/v7 files, detected before load —
    previously a foreign-generation cache would seed the
    session and skip refresh); Simple Queue alias also
    accepts the v6 qualified label `[20,9]`; DHCP lease alias
    (`/dhcp/lease` `[23,1]`) covers the v6 strict tie. Legacy
    CAPsMAN `[88,*]`, BGP peer `[44,102]`, and RouterBOARD
    `[61,1]` (1 Complete record live) confirmed on 6.49.24.
    RouterOS 7.20.8 regression remains clean. Windows MSVC
    target check is blocked by the missing MSVC toolchain in
    this environment (gnu target remains the validated path);
    physical wireless/RouterBOARD device validation remains
    unavailable.
  - ROS 6 coverage completion and connection-lifecycle fixes
    (Milestone 24):
  - Verified external M23 backup created before any M24 edit
    (archive with `.git`, index, tracked/modified/untracked
    files; extraction re-verified branch/HEAD/status/hashes).
  - Measured root cause of prolonged post-login loading on
    both generations: the word-query version detection with
    an empty catalog falls into a ~22 s mepty path returning
    empty, then sequential bundle download takes 47–53 s
    (exceeding the old 30 s backend cap → timeout + fallback).
    Fixes: bundle downloads now run 4-way concurrent
    (identical merged catalog; 52.6 s → 20.4 s on 6.49.24,
    46.9 s → 22.4 s on 7.20.8, 3 cycles each); version is
    detected typed-first against a generation-validated
    scoped cache (mismatch discarded), word query only as
    fallback (5 s cap), re-detected after fresh fetch; the
    connect task is tracked in the tab JoinSet so Disconnect
    cancels in-flight work; stage toasts surface progress.
    Unknown generation never reuses any cached catalog.
  - ROS 6.49.24 remaining probes live: DNS static `[14,3]`,
    Bridge Port `[16,2]`, OSPF instance `[44,120]` (1 record)/
    area `[44,122]` (1)/neighbor `[44,125]`, legacy CAPsMAN
    manager `[88,155]` (1)/radio `[88,159]`/provisioning
    `[88,154]` all Complete; IPv6 neighbor honestly
    unsupported; API traps on `/ipv6/address` prefix while
    native resolves — documented, no fabricated mapping.
  - Windows clean-machine and MSVC acceptance remain
    outstanding (no Windows/MSVC environment here); Linux
    package layout simulated and launch-verified, `makepkg`
    itself unavailable. No new release published in M24.
  - Release-candidate preparation (Milestone 25, multi-agent):
  - Source reconciliation: the M23-named backup holds
    intermediate M23 state (6 modified files), not a clean
    tree — the clean pre-M23 baseline is the M22 backup. A
    fresh complete M24 backup
    (`../RustBox-M24-Backup-20261217-001251`, extraction-
    verified) now captures the full M23+M24 state, which
    remains uncommitted on `release/v0.2.0-pre.1`.
  - Six parallel agent workstreams (provenance, lifecycle/
    MDI, ROS 6 coverage, Windows, Linux packaging, QA audit)
    integrated by the coordinator. Fixes: an `Authenticating…`
    connect stage; the empty-catalog word-query version
    fallback (22 s/empty measured) is skipped on cold
    connects — post-fetch typed detection still fixes the
    generation and scoped cache; WireGuard secrets are now
    scrubbed from typed *interface* records too (ingestion +
    central inspector scrub), closing a peer-only gap; the
    L2 setup script's default binary name corrected to
    `target/release/rustbox`.
  - Lifecycle re-measured over 6 sequential cycles per
    generation: cold catalog median 20.4 s on 6.49.24 /
    22.4 s on 7.20.8, login ≈0.4–0.5 s, close 2–3 ms, API
    ≤74 ms. ROS 6 and ROS 7 live regressions pass unchanged;
    ROS 6 IPv6 address/route handler hits are documented as
    unverified (Info-wrapped IPv4-identical handlers), and
    the published pre.2 Windows artifact was re-verified by
    SHA-256 + PE import scan (no Packet/wpcap).
  - Still blocked, honestly: clean-Windows launch, MSVC
    build, real `makepkg` assembly (no Arch host), physical
    wave2/RouterBOARD validation, GUI-level lifecycle smoke.
    A `0.2.0-pre.3` publication requires a separate
    authorization (commit + version bump first); M25 itself
    publishes nothing.
  - Bazzite packaging + platform acceptance (Milestone 26):
  - Verified M25 backup created before edits
    (`../RustBox-M25-Backup-20261217-005317`, extraction-
    verified). Real Arch packaging on the Bazzite host via a
    dedicated Distrobox (`rustbox-arch-build`, official
    Arch image): deterministic source snapshot with a real
    SHA-256, `makepkg` build/install/launch/remove cycle
    passed inside the container (zero Bazzite host changes).
    Two evidence-driven fixes landed in the PKGBUILD: Arch
    CFLAGS are stripped of `-flto=auto` (the keyring vendored
    libdbus objects otherwise fail the Rust link), and the
    runtime `depends` now declare the X11 libraries winit
    dlopens (`libx11`, `libxcursor`, `libxi`,
    `libxkbcommon-x11`), proven by staged launch failures.
    The portable Linux binary also launches on the Bazzite
    KDE/Wayland desktop host; portable tar.gz remains the
    recommended Bazzite install path, Flatpak/AppImage are
    deferred (sandboxing vs raw-socket L2 needs).
  - Desktop reliability: 30 s timeouts now bound every
    connect/login path (API supervisor, RoMON gateway,
    Winbox TCP + login) instead of an indefinite
    "Connecting…" on silent peers; a RoMON failure path that
    left the discovery spinner/button stuck until restart
    is fixed; IPv6 address rows are family-filtered so ROS 6
    Info-wrapped IPv4 rows cannot render as IPv6. Windows
    CI no longer installs the Npcap SDK (nothing links it),
    and the Windows zip contents are completed
    (README/LICENSE included). Clean-Windows launch and
    MSVC build remain not performed (no Windows/MSVC
    environment); the GNU Windows exe is PE-verified only.
  - ROS 6.49.24 and ROS 7.20.8 live regressions pass
    unchanged (catalogs 379/368). A draft
    `RELEASE_NOTES_v0.2.0-pre.3.md` is prepared; publication
    still requires separate authorization (commit + version
    bump). M26 publishes nothing.
  - Release finalization (Milestone 27):
  - Verified M26 backup created before edits
    (`../RustBox-M26-Backup-20261217-014547`, extraction-
    verified including the untracked release notes).
  - Version reconciled to `0.2.0-pre.3` from the single
    authoritative workspace declaration (`Cargo.toml`; every
    crate inherits it), with the lockfile, PKGBUILD `pkgver`
    (`0.2.0.pre.3`) and Windows README updated. Historical
    pre.2 references in changelog-style docs are intentional.
  - Release artifacts rebuilt from the final source state:
    deterministic source snapshot (stable top dir,
    normalized ownership, fixed timestamp), real PKGBUILD
    SHA-256, Arch package via `makepkg` in the Arch
    Distrobox, GNU Windows executable, Linux portable
    tarball, and a complete `SHA256SUMS`. Remote tag-source
    verification stays pending until an authorized tag
    exists. M27 publishes nothing.
  - Queue FE-flag semantics, dual-transport verification and
    release-candidate hardening (Milestone 21):
  - Verified external M20 backup created before any M21 edit
    (archive with `.git`, index, tracked/modified/untracked
    files; extraction re-verified branch/HEAD/status/hashes).
  - Controlled enabled→disabled differential on the disposable
    lab CHR: exactly two FE flags flip with word
    `disabled=false→true` (FE0008 `inactive` — bundle-named in
    generic schemas — and unnamed FE000A), all other fields
    identical. Typed projection now derives `disabled` from
    FE0008 only; absent flag stays unknown and the typed
    Enable/Disable toggle stays guarded per-record. Target
    repair now decodes the live `List[Message(ip,mask)]`
    multi-network shape (`192.0.2.0/24` from LSB u32 pairs).
    Test object removed by exact id, verified gone.
  - Dual-transport live verification: native Winbox/JG domain
    probes pass (catalog 368, pagination, queues, CapsMAN);
    RouterOS API live test passes (login, resource, RoMON).
    One transient primary-test login failure was observed
    under parallel failed-login flooding and passed on rerun.
  - Release readiness: **ready with documented limitations**
    — all 21 windows typed or justified-specialized, release
    build + existing packaging (`packaging/PKGBUILD`, install
    scripts, version 0.2.0) verified present; package assembly
    not executed here. Blocked only by physical hardware:
    wave2 AP non-empty validation and RouterBOARD device
    values. Readiness is build-ready, not a stable-1.0 claim.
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
