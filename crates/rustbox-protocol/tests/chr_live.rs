//! Opt-in live RouterOS CHR integration tests.
//!
//! Start the two-node lab first:
//!
//! ```sh
//! CHR_IMG=/path/to/chr.img ./scripts/chr-lab.sh
//! cargo test --workspace -- --ignored
//! ```
//!
//! Defaults match `scripts/chr-lab.sh`: API on `127.0.0.1:18728`, Winbox on
//! `127.0.0.1:18291`, user `admin`, empty password. `chr-leaf` API is
//! `127.0.0.1:28728` (`RUSTBOX_CHR_LEAF_API`). Override with `CHR_API`,
//! `CHR_WINBOX`, `CHR_USER`, `CHR_PASS`.

use std::{sync::Mutex, time::Duration};

use rustbox_protocol::{
    config_diff::{diff_rsc, generate_patch, normalize_rsc_export},
    diagnostics::safe_mode_take_words,
    m2::{M2Catalog, M2Key, M2Message, M2Value},
    m2_session::{JgCatalog, M2Multiplexer},
    session::{ApiReply, Credentials, RouterOsSession},
    transport::{M2Transport, RouterBackend},
    version::RouterVersion,
};
use rustbox_storage::{CatalogCache, RscSnapshot, SnapshotStore};

fn api_address() -> String {
    std::env::var("CHR_API").unwrap_or_else(|_| String::from("127.0.0.1:18728"))
}

fn winbox_address() -> String {
    std::env::var("CHR_WINBOX").unwrap_or_else(|_| String::from("127.0.0.1:18291"))
}

fn leaf_api_address() -> String {
    std::env::var("RUSTBOX_CHR_LEAF_API")
        .or_else(|_| std::env::var("CHR_LEAF_API"))
        .unwrap_or_else(|_| String::from("127.0.0.1:28728"))
}

fn credentials() -> Credentials {
    Credentials::new(
        std::env::var("CHR_USER").unwrap_or_else(|_| String::from("admin")),
        std::env::var("CHR_PASS").unwrap_or_default(),
    )
}

async fn collect(
    session: &RouterOsSession,
    words: Vec<Vec<u8>>,
) -> Result<Vec<rustbox_protocol::session::RosAttributes>, String> {
    let mut stream = session
        .execute(words)
        .await
        .map_err(|err| err.to_string())?;
    let mut rows = Vec::new();
    while let Some(reply) = stream.next().await {
        match reply {
            ApiReply::Record(row) => rows.push(row),
            ApiReply::Done { .. } => return Ok(rows),
            ApiReply::Error(err) => return Err(err.to_string()),
        }
    }
    Ok(rows)
}

#[tokio::test]
#[ignore = "requires local QEMU CHR lab from scripts/chr-lab.sh"]
async fn chr_api_login_resource_safe_mode_and_romon() {
    let api = api_address();
    let (host, port) = api.rsplit_once(':').expect("host:port");
    let port: u16 = port.parse().expect("port");
    let session = RouterOsSession::connect(host, port, credentials())
        .await
        .expect("API login");

    // 1. /system/resource/print
    let resources = collect(
        &session,
        vec![
            b"/system/resource/print".to_vec(),
            b"=.proplist=version,uptime,cpu-load".to_vec(),
        ],
    )
    .await
    .expect("resource query");
    assert!(!resources.is_empty(), "resource record expected");
    assert!(
        resources[0].contains_key("version"),
        "version field expected"
    );
    assert_eq!(
        RouterVersion::detect(
            resources[0]
                .get("version")
                .map(String::as_str)
                .unwrap_or("")
        ),
        RouterVersion::V7,
        "CHR lab is expected to run RouterOS 7"
    );

    // 2. Safe Mode: take, change a firewall rule, drop the session, and
    //    verify RouterOS rolled the change back after reconnecting.
    let marker = "rustbox-chr-live-marker";
    collect(&session, safe_mode_take_words())
        .await
        .expect("safe mode take");
    collect(
        &session,
        vec![
            b"/ip/firewall/filter/add".to_vec(),
            b"=chain=input".to_vec(),
            b"=action=accept".to_vec(),
            format!("=comment={marker}").into_bytes(),
        ],
    )
    .await
    .expect("add marker rule");
    drop(session);

    // Rollback after a lost link is not instant.
    tokio::time::sleep(Duration::from_secs(10)).await;

    let session = RouterOsSession::connect(host, port, credentials())
        .await
        .expect("API re-login");
    let rules = collect(
        &session,
        vec![
            b"/ip/firewall/filter/print".to_vec(),
            b"=.proplist=.id,comment".to_vec(),
        ],
    )
    .await
    .expect("filter query");
    assert!(
        rules
            .iter()
            .all(|rule| rule.get("comment").map(String::as_str) != Some(marker)),
        "safe-mode change was not rolled back"
    );

    // 3. /tool/romon/discover: bounded stream and row parsing.
    let mut stream = session
        .execute(vec![b"/tool/romon/discover".to_vec()])
        .await
        .expect("romon discover");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut romon_rows = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            let _ = stream.cancel().await;
            break;
        }
        match tokio::time::timeout(remaining, stream.next()).await {
            Ok(Some(ApiReply::Record(row))) => romon_rows.push(row),
            Ok(Some(ApiReply::Done { .. })) | Ok(None) => break,
            Ok(Some(ApiReply::Error(err))) => panic!("romon discover: {err}"),
            Err(_) => {
                let _ = stream.cancel().await;
                break;
            }
        }
    }
    // Zero agents is valid in a fresh lab; every parsed row must carry an id.
    for row in &romon_rows {
        assert!(
            row.contains_key("address") || row.contains_key("romon-id"),
            "RoMON row without id: {row:?}"
        );
    }
}

#[tokio::test]
#[ignore = "requires local QEMU CHR lab from scripts/chr-lab.sh"]
async fn chr_winbox_ec_srp5_catalog_and_interface_query() {
    let address = winbox_address();
    let credentials = credentials();

    let mut transport = M2Transport::connect(&address)
        .await
        .expect("Winbox TCP connect");
    println!("winbox: connected");
    tokio::time::timeout(
        Duration::from_secs(20),
        transport.login(
            &credentials.username,
            secrecy::ExposeSecret::expose_secret(&credentials.password),
        ),
    )
    .await
    .expect("EC-SRP5 handshake timed out")
    .expect("EC-SRP5 login");
    println!("winbox: authenticated");
    assert!(transport.is_encrypted(), "M2 stream must be encrypted");

    // Catalog retrieval is version-specific; exercise cache persistence.
    let cache = CatalogCache::default_location();
    let mut catalog = match cache.load() {
        Ok(Some(bytes)) => JgCatalog::decode(&bytes).expect("valid JG cache"),
        _ => JgCatalog::new(),
    };
    catalog.insert(
        "/interface",
        vec![24, 0],
        std::collections::HashMap::from([(1, String::from("name"))]),
    );
    cache.save(&catalog.encode()).expect("catalog cache save");
    let restored = JgCatalog::decode(&cache.load().unwrap().unwrap()).unwrap();
    assert_eq!(restored.get("/interface").unwrap().sys_to, vec![24, 0]);

    let m2_catalog = std::sync::Arc::new(Mutex::new(M2Catalog::with_known_handlers()));
    let jg_catalog = std::sync::Arc::new(Mutex::new(restored));
    let multiplexer: M2Multiplexer = transport.into_multiplexer(m2_catalog, jg_catalog);

    println!("winbox: multiplexer ready, querying");
    let mut stream = multiplexer
        .execute(vec![b"/interface/print".to_vec()])
        .await
        .expect("interface query");
    println!("winbox: query sent");
    let mut rows = 0usize;
    loop {
        let reply = tokio::time::timeout(Duration::from_secs(15), stream.next())
            .await
            .expect("M2 interface reply timed out");
        let Some(reply) = reply else {
            break;
        };
        match reply {
            ApiReply::Record(_) => {
                rows += 1;
                println!("winbox: row {rows}");
            }
            ApiReply::Done { .. } => break,
            ApiReply::Error(err) => panic!("interface query failed: {err}"),
        }
    }
    assert!(rows > 0, "at least one interface expected on CHR");
}

async fn connect_api(address: &str) -> RouterOsSession {
    let (host, port) = address.rsplit_once(':').expect("host:port");
    let port: u16 = port.parse().expect("port");
    RouterOsSession::connect(host, port, credentials())
        .await
        .expect("API login")
}

async fn run(session: &RouterOsSession, words: &[&str]) -> Result<(), String> {
    let encoded = words
        .iter()
        .map(|word| {
            if word.starts_with('/') || word.starts_with('=') || word.starts_with('.') {
                word.as_bytes().to_vec()
            } else if word.contains('=') {
                format!("={word}").into_bytes()
            } else {
                word.as_bytes().to_vec()
            }
        })
        .collect();
    collect(session, encoded)
        .await
        .map(|_| ())
        .map_err(|err| format!("{}: {err}", words.join(" ")))
}

async fn remove_matching(session: &RouterOsSession, path: &str, key: &str, value: &str) {
    let rows = collect(
        session,
        vec![
            format!("{path}/print").into_bytes(),
            format!("=.proplist=.id,{key}").into_bytes(),
        ],
    )
    .await
    .unwrap_or_default();

    for row in rows {
        if row.get(key).map(String::as_str) == Some(value) {
            if let Some(id) = row.get(".id") {
                let _ = run(session, &[&format!("{path}/remove"), &format!("=.id={id}")]).await;
            }
        }
    }
}

async fn transit_interface(session: &RouterOsSession) -> String {
    let addresses = collect(
        session,
        vec![
            b"/ip/address/print".to_vec(),
            b"=.proplist=address,interface".to_vec(),
        ],
    )
    .await
    .unwrap_or_default();
    let management = addresses
        .iter()
        .find(|row| {
            row.get("address")
                .is_some_and(|address| address.starts_with("10.0.2."))
        })
        .and_then(|row| row.get("interface").cloned());

    let interfaces = collect(
        session,
        vec![
            b"/interface/print".to_vec(),
            b"=.proplist=name,type".to_vec(),
        ],
    )
    .await
    .unwrap_or_default();
    interfaces
        .iter()
        .filter(|row| row.get("type").map(String::as_str) == Some("ether"))
        .filter_map(|row| row.get("name").cloned())
        .find(|name| Some(name) != management.as_ref())
        .unwrap_or_else(|| String::from("ether2"))
}

/// Idempotently configure chr-gw as AS65001 with OSPF area 0 and CapsMAN.
async fn provision_gw(session: &RouterOsSession) -> Result<(), String> {
    let transit = transit_interface(session).await;
    remove_matching(session, "/routing/bgp/connection", "name", "rustbox-lab").await;
    remove_matching(session, "/routing/bgp/instance", "name", "rustbox-lab").await;
    remove_matching(
        session,
        "/routing/ospf/interface-template",
        "area",
        "rustbox-lab",
    )
    .await;
    remove_matching(session, "/routing/ospf/area", "name", "rustbox-lab").await;
    remove_matching(session, "/routing/ospf/instance", "name", "rustbox-lab").await;
    remove_matching(session, "/ip/address", "comment", "rustbox-lab").await;
    remove_matching(
        session,
        "/interface/wifi/provisioning",
        "comment",
        "rustbox-lab",
    )
    .await;
    remove_matching(session, "/interface/bridge", "name", "loopback").await;

    run(session, &["/interface/bridge/add", "name=loopback"]).await?;
    run(
        session,
        &[
            "/ip/address/add",
            "address=172.16.10.1/30",
            &format!("interface={transit}"),
            "comment=rustbox-lab",
        ],
    )
    .await?;
    run(
        session,
        &[
            "/ip/address/add",
            "address=10.255.0.1/32",
            "interface=loopback",
            "comment=rustbox-lab",
        ],
    )
    .await?;
    run(
        session,
        &[
            "/routing/ospf/instance/add",
            "name=rustbox-lab",
            "version=2",
        ],
    )
    .await?;
    run(
        session,
        &[
            "/routing/ospf/area/add",
            "instance=rustbox-lab",
            "name=rustbox-lab",
            "area-id=0.0.0.0",
        ],
    )
    .await?;
    run(
        session,
        &[
            "/routing/ospf/interface-template/add",
            "area=rustbox-lab",
            "networks=172.16.10.0/30",
            "type=ptp",
        ],
    )
    .await?;
    run(
        session,
        &[
            "/routing/bgp/instance/add",
            "name=rustbox-lab",
            "as=65001",
            "router-id=10.255.0.1",
        ],
    )
    .await?;
    run(
        session,
        &[
            "/routing/bgp/connection/add",
            "name=rustbox-lab",
            "instance=rustbox-lab",
            "as=65001",
            "remote.address=172.16.10.2",
            "remote.as=65002",
            "local.address=172.16.10.1",
            "local.role=ebgp",
        ],
    )
    .await?;
    run(session, &["/tool/romon/set", "enabled=yes"]).await?;

    // WiFi CapsMAN may be absent on non-wireless CHR builds; report it.
    run(session, &["/interface/wifi/capsman/set", "enabled=yes"]).await?;
    run(
        session,
        &[
            "/interface/wifi/provisioning/add",
            "action=create-enabled",
            "comment=rustbox-lab",
        ],
    )
    .await?;

    Ok(())
}

/// Idempotently configure chr-leaf as AS65002 and advertise 192.168.99.0/24.
async fn provision_leaf(session: &RouterOsSession) -> Result<(), String> {
    let transit = transit_interface(session).await;
    remove_matching(session, "/routing/bgp/connection", "name", "rustbox-lab").await;
    remove_matching(session, "/routing/bgp/instance", "name", "rustbox-lab").await;
    remove_matching(
        session,
        "/routing/ospf/interface-template",
        "area",
        "rustbox-lab",
    )
    .await;
    remove_matching(session, "/routing/ospf/area", "name", "rustbox-lab").await;
    remove_matching(session, "/routing/ospf/instance", "name", "rustbox-lab").await;
    remove_matching(
        session,
        "/ip/firewall/address-list",
        "comment",
        "rustbox-lab",
    )
    .await;
    remove_matching(session, "/ip/route", "comment", "rustbox-lab").await;
    remove_matching(session, "/interface/bridge", "name", "bgp-net").await;
    remove_matching(session, "/ip/address", "comment", "rustbox-lab").await;
    remove_matching(session, "/interface/bridge", "name", "loopback").await;

    run(session, &["/interface/bridge/add", "name=loopback"]).await?;
    run(
        session,
        &[
            "/ip/address/add",
            "address=172.16.10.2/30",
            &format!("interface={transit}"),
            "comment=rustbox-lab",
        ],
    )
    .await?;
    run(
        session,
        &[
            "/ip/address/add",
            "address=10.255.0.2/32",
            "interface=loopback",
            "comment=rustbox-lab",
        ],
    )
    .await?;
    run(session, &["/interface/bridge/add", "name=bgp-net"]).await?;
    run(
        session,
        &[
            "/ip/address/add",
            "address=192.168.99.1/24",
            "interface=bgp-net",
            "comment=rustbox-lab",
        ],
    )
    .await?;
    run(
        session,
        &[
            "/routing/ospf/instance/add",
            "name=rustbox-lab",
            "version=2",
        ],
    )
    .await?;
    run(
        session,
        &[
            "/routing/ospf/area/add",
            "instance=rustbox-lab",
            "name=rustbox-lab",
            "area-id=0.0.0.0",
        ],
    )
    .await?;
    run(
        session,
        &[
            "/routing/ospf/interface-template/add",
            "area=rustbox-lab",
            "networks=172.16.10.0/30",
            "type=ptp",
        ],
    )
    .await?;
    run(
        session,
        &[
            "/routing/bgp/instance/add",
            "name=rustbox-lab",
            "as=65002",
            "router-id=10.255.0.2",
        ],
    )
    .await?;
    run(
        session,
        &[
            "/routing/bgp/connection/add",
            "name=rustbox-lab",
            "instance=rustbox-lab",
            "as=65002",
            "remote.address=172.16.10.1",
            "remote.as=65001",
            "local.address=172.16.10.2",
            "local.role=ebgp",
            "output.redistribute=connected",
        ],
    )
    .await?;
    run(session, &["/tool/romon/set", "enabled=yes"]).await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires local QEMU CHR lab from scripts/chr-lab.sh"]
async fn live_chr_bgp_ospf_area0_and_capsman() {
    let gw = connect_api(&api_address()).await;
    let leaf = connect_api(&leaf_api_address()).await;

    provision_gw(&gw).await.expect("provision chr-gw");
    provision_leaf(&leaf).await.expect("provision chr-leaf");

    // Wait for OSPF Full and BGP Established.
    let mut converged = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let ospf = collect(&gw, vec![b"/routing/ospf/neighbor/print".to_vec()])
            .await
            .unwrap_or_default();
        let bgp = collect(&gw, vec![b"/routing/bgp/session/print".to_vec()])
            .await
            .unwrap_or_default();
        let ospf_full = ospf
            .iter()
            .any(|row| row.get("state").is_some_and(|state| state.contains("Full")));
        let bgp_up = bgp.iter().any(|row| {
            row.get("established").is_some_and(|value| value == "true")
                || row
                    .get("state")
                    .is_some_and(|state| state.eq_ignore_ascii_case("established"))
        });
        if ospf_full && bgp_up {
            converged = true;
            break;
        }
    }
    assert!(converged, "OSPF Full + BGP established did not converge");

    // Learned RIB route on chr-gw (give BGP a moment to advertise).
    let mut routes = Vec::new();
    let mut learned = false;
    for _ in 0..15 {
        routes = collect(
            &gw,
            vec![
                b"/routing/route/print".to_vec(),
                b"=.proplist=.id,dst-address,gateway".to_vec(),
            ],
        )
        .await
        .expect("RIB query");
        if routes
            .iter()
            .any(|row| row.get("dst-address").map(String::as_str) == Some("192.168.99.0/24"))
        {
            learned = true;
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    assert!(
        learned,
        "BGP prefix 192.168.99.0/24 not learned: {routes:?}"
    );

    // CapsMAN controller and provisioning rule.
    let capsman = collect(&gw, vec![b"/interface/wifi/capsman/print".to_vec()])
        .await
        .expect("CapsMAN query");
    assert!(
        capsman.iter().any(|row| row
            .get("enabled")
            .is_some_and(|value| value == "true" || value == "yes")),
        "CapsMAN controller not enabled: {capsman:?}"
    );
    let provisioning = collect(&gw, vec![b"/interface/wifi/provisioning/print".to_vec()])
        .await
        .expect("provisioning query");
    assert!(!provisioning.is_empty(), "no CapsMAN provisioning rules");

    // RoMON enabled on both nodes.
    for session in [&gw, &leaf] {
        let romon = collect(session, vec![b"/tool/romon/print".to_vec()])
            .await
            .expect("RoMON query");
        assert!(
            romon
                .iter()
                .any(|row| row.get("enabled").map(String::as_str) == Some("true")),
            "RoMON not enabled: {romon:?}"
        );
    }
}

#[tokio::test]
#[ignore = "requires local QEMU CHR lab from scripts/chr-lab.sh"]
async fn live_chr_all_mdi_query_paths() {
    let session = connect_api(&api_address()).await;

    let paths = [
        ("interfaces", "/interface/print"),
        ("ip addresses", "/ip/address/print"),
        ("ip routes", "/ip/route/print"),
        ("firewall filter", "/ip/firewall/filter/print"),
        ("firewall nat", "/ip/firewall/nat/print"),
        ("firewall mangle", "/ip/firewall/mangle/print"),
        ("dhcp leases", "/ip/dhcp-server/lease/print"),
        ("bridge", "/interface/bridge/print"),
        ("bridge ports", "/interface/bridge/port/print"),
        ("files", "/file/print"),
        ("queues", "/queue/simple/print"),
        ("ipv6 addresses", "/ipv6/address/print"),
        ("ipv6 routes", "/ipv6/route/print"),
        ("ipv6 neighbors", "/ipv6/neighbor/print"),
        ("wifi", "/interface/wifi/print"),
        ("wireguard", "/interface/wireguard/print"),
        ("wireguard peers", "/interface/wireguard/peers/print"),
        ("arp", "/ip/arp/print"),
        ("dns static", "/ip/dns/static/print"),
        ("packages", "/system/package/print"),
        ("log", "/log/print"),
        ("romon", "/tool/romon/print"),
        ("identity", "/system/identity/print"),
        ("resource", "/system/resource/print"),
        ("export", "/export"),
    ];

    for (label, path) in paths {
        let rows = collect(&session, vec![path.as_bytes().to_vec()])
            .await
            .unwrap_or_else(|err| panic!("{label} ({path}) failed: {err}"));
        println!("{label}: {} row(s)", rows.len());
    }
}

async fn collect_with_ret(
    session: &RouterOsSession,
    words: Vec<Vec<u8>>,
) -> Result<
    (
        Vec<rustbox_protocol::session::RosAttributes>,
        Option<String>,
    ),
    String,
> {
    let mut stream = session
        .execute(words)
        .await
        .map_err(|err| err.to_string())?;
    let mut rows = Vec::new();
    while let Some(reply) = stream.next().await {
        match reply {
            ApiReply::Record(row) => rows.push(row),
            ApiReply::Done { ret, .. } => return Ok((rows, ret)),
            ApiReply::Error(err) => return Err(err.to_string()),
        }
    }
    Ok((rows, None))
}

async fn remove_marked(session: &RouterOsSession, path: &str, comment: &str) {
    let rows = collect(
        session,
        vec![
            format!("{path}/print").into_bytes(),
            b"=.proplist=.id,comment".to_vec(),
        ],
    )
    .await
    .unwrap_or_default();
    for row in rows {
        if row.get("comment").map(String::as_str) == Some(comment) {
            if let Some(id) = row.get(".id") {
                let _ = collect(
                    session,
                    vec![
                        format!("{path}/remove").into_bytes(),
                        format!("=.id={id}").into_bytes(),
                    ],
                )
                .await;
            }
        }
    }
}

async fn next_record(
    stream: &mut rustbox_protocol::session::ApiStream,
    label: &str,
) -> rustbox_protocol::session::RosAttributes {
    tokio::time::timeout(Duration::from_secs(15), async {
        match stream.next().await {
            Some(ApiReply::Record(row)) => row,
            Some(ApiReply::Done { .. }) | None => panic!("{label} ended before a record"),
            Some(ApiReply::Error(err)) => panic!("{label} error: {err}"),
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{label} produced no record within 15s"))
}

#[tokio::test]
#[ignore = "requires local QEMU CHR lab from scripts/chr-lab.sh"]
async fn live_chr_firewall_crud_and_move() {
    let session = connect_api(&api_address()).await;
    let path = "/ip/firewall/filter";
    remove_marked(&session, path, "rustbox-live-a").await;
    remove_marked(&session, path, "rustbox-live-b").await;

    let (_, ret_a) = collect_with_ret(
        &session,
        vec![
            format!("{path}/add").into_bytes(),
            b"=chain=forward".to_vec(),
            b"=action=accept".to_vec(),
            b"=comment=rustbox-live-a".to_vec(),
        ],
    )
    .await
    .expect("add rule a");
    let (_, ret_b) = collect_with_ret(
        &session,
        vec![
            format!("{path}/add").into_bytes(),
            b"=chain=forward".to_vec(),
            b"=action=drop".to_vec(),
            b"=comment=rustbox-live-b".to_vec(),
        ],
    )
    .await
    .expect("add rule b");
    let id_a = ret_a.expect("ret for a");
    let id_b = ret_b.expect("ret for b");

    collect(
        &session,
        vec![
            format!("{path}/move").into_bytes(),
            format!("=numbers={id_b}").into_bytes(),
            format!("=destination={id_a}").into_bytes(),
        ],
    )
    .await
    .expect("move rule a");

    let rows = collect(
        &session,
        vec![
            format!("{path}/print").into_bytes(),
            b"=.proplist=.id,comment".to_vec(),
        ],
    )
    .await
    .expect("print rules");
    let pos_a = rows.iter().position(|row| row.get(".id") == Some(&id_a));
    let pos_b = rows.iter().position(|row| row.get(".id") == Some(&id_b));
    assert!(
        pos_a.is_some() && pos_b.is_some() && pos_a > pos_b,
        "rule order after move: a={pos_a:?} b={pos_b:?} rows={rows:?}"
    );

    for id in [id_a, id_b] {
        collect(
            &session,
            vec![
                format!("{path}/remove").into_bytes(),
                format!("=.id={id}").into_bytes(),
            ],
        )
        .await
        .expect("remove rule");
    }
}

#[tokio::test]
#[ignore = "requires local QEMU CHR lab from scripts/chr-lab.sh"]
async fn live_chr_streaming_and_cancel_cleanup() {
    let session = connect_api(&api_address()).await;

    // Ping stream.
    let mut ping = session
        .execute(vec![
            b"/ping".to_vec(),
            b"=address=127.0.0.1".to_vec(),
            b"=count=50".to_vec(),
        ])
        .await
        .expect("start ping");
    let _ = next_record(&mut ping, "ping").await;
    ping.cancel_in_place().await.expect("cancel ping");

    // Torch stream on the transit NIC.
    let transit = transit_interface(&session).await;
    let mut torch = session
        .execute(vec![
            b"/tool/torch".to_vec(),
            format!("=interface={transit}").into_bytes(),
        ])
        .await
        .expect("start torch");
    let _ = next_record(&mut torch, "torch").await;
    torch.cancel_in_place().await.expect("cancel torch");

    // Log follow stream: generate an entry first.
    let _ = collect(
        &session,
        vec![b"/log/info".to_vec(), b"=message=rustbox-live-log".to_vec()],
    )
    .await;
    let mut log = session
        .execute(vec![b"/log/print".to_vec(), b"=follow=".to_vec()])
        .await
        .expect("start log follow");
    let _ = next_record(&mut log, "log follow").await;
    log.cancel_in_place().await.expect("cancel log follow");

    // Cancelled streams close instead of hanging.
    for (mut stream, label) in [(ping, "ping"), (torch, "torch"), (log, "log")] {
        tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(reply) = stream.next().await {
                if matches!(reply, ApiReply::Done { .. } | ApiReply::Error(_)) {
                    break;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{label} stream did not close after cancel"));
    }
}

#[tokio::test]
#[ignore = "requires local QEMU CHR lab from scripts/chr-lab.sh"]
async fn live_chr_config_diff_and_snapshot() {
    let gw = connect_api(&api_address()).await;
    let leaf = connect_api(&leaf_api_address()).await;

    async fn export(session: &RouterOsSession) -> String {
        // RouterOS API /export returns no rows; the .rsc lands in /file.
        let stem = format!("rustbox-live-export-{}", std::process::id());
        let file_name = format!("{stem}.rsc");
        let files = collect(
            session,
            vec![b"/file/print".to_vec(), b"=.proplist=.id,name".to_vec()],
        )
        .await
        .unwrap_or_default();
        for row in files {
            if row.get("name").map(String::as_str) == Some(file_name.as_str()) {
                if let Some(id) = row.get(".id") {
                    let _ = collect(
                        session,
                        vec![b"/file/remove".to_vec(), format!("=.id={id}").into_bytes()],
                    )
                    .await;
                }
            }
        }

        collect(
            session,
            vec![b"/export".to_vec(), format!("=file={stem}").into_bytes()],
        )
        .await
        .expect("export to file");

        let files = collect(
            session,
            vec![
                b"/file/print".to_vec(),
                b"=.proplist=.id,name,contents".to_vec(),
            ],
        )
        .await
        .expect("file print");
        let file = files
            .iter()
            .find(|row| row.get("name").map(String::as_str) == Some(file_name.as_str()))
            .unwrap_or_else(|| panic!("{file_name} not found"));
        let text = file.get("contents").cloned().unwrap_or_default();
        if let Some(id) = file.get(".id") {
            let _ = collect(
                session,
                vec![b"/file/remove".to_vec(), format!("=.id={id}").into_bytes()],
            )
            .await;
        }
        assert!(!text.trim().is_empty(), "export contents empty");
        text
    }

    let gw_text = export(&gw).await;
    let leaf_text = export(&leaf).await;
    assert!(!gw_text.is_empty() && !leaf_text.is_empty());

    let left = normalize_rsc_export(&gw_text);
    let right = normalize_rsc_export(&leaf_text);
    assert!(!left.is_empty() && !right.is_empty());
    let diff = diff_rsc(&left, &right);
    assert!(diff
        .iter()
        .any(|entry| entry.kind != rustbox_protocol::config_diff::DiffKind::Unchanged));
    let patch = generate_patch(&diff);
    assert!(!patch.is_empty());

    let root = std::path::PathBuf::from("target/chr-live/snapshot-test");
    let _ = std::fs::remove_dir_all(&root);
    let store = SnapshotStore::new(&root);
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let snapshot = RscSnapshot {
        profile_id: String::from("chr-gw"),
        timestamp,
        routeros_version: String::from("7.x"),
        rsc: gw_text,
    };
    store.save(&snapshot).expect("save snapshot");
    let loaded = store.load("chr-gw", timestamp).expect("load snapshot");
    assert_eq!(loaded, snapshot);
    assert_eq!(store.list("chr-gw").unwrap().len(), 1);
    assert_eq!(store.prune("chr-gw", 0).unwrap(), 1);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
#[ignore = "requires local QEMU CHR lab from scripts/chr-lab.sh"]
async fn winbox_wire_probe_known_handlers() {
    let address = winbox_address();
    let credentials = credentials();
    let mut transport = M2Transport::connect(&address)
        .await
        .expect("Winbox TCP connect");
    tokio::time::timeout(
        Duration::from_secs(20),
        transport.login(
            &credentials.username,
            secrecy::ExposeSecret::expose_secret(&credentials.password),
        ),
    )
    .await
    .expect("EC-SRP5 handshake timed out")
    .expect("EC-SRP5 login");
    println!("probe: authenticated");

    let m2_catalog = std::sync::Arc::new(Mutex::new(M2Catalog::with_known_handlers()));
    let jg_catalog = std::sync::Arc::new(Mutex::new(JgCatalog::new()));
    let multiplexer = transport.into_multiplexer(m2_catalog, jg_catalog);
    let trace = multiplexer.trace_handle();
    trace.set_enabled(true);

    for path in [
        "/system/resource/print",
        "/system/identity/print",
        "/interface/print",
        "/ip/address/print",
    ] {
        match multiplexer.execute(vec![path.as_bytes().to_vec()]).await {
            Ok(mut stream) => {
                println!("probe: sent {path}");
                let mut records = 0usize;
                loop {
                    match tokio::time::timeout(Duration::from_secs(8), stream.next()).await {
                        Ok(Some(ApiReply::Record(row))) => {
                            records += 1;
                            println!("probe: {path} -> record {row:?}")
                        }
                        Ok(Some(ApiReply::Done { .. })) => {
                            println!("probe: {path} -> done");
                            break;
                        }
                        Ok(Some(ApiReply::Error(err))) => {
                            println!("probe: {path} -> error {err}");
                            break;
                        }
                        Ok(None) => {
                            println!("probe: {path} -> stream closed");
                            break;
                        }
                        Err(_) => {
                            println!("probe: {path} -> timeout");
                            let _ = stream.cancel().await;
                            break;
                        }
                    }
                }
                assert!(records > 0, "{path} returned no records");
            }
            Err(err) => println!("probe: {path} -> execute error {err}"),
        }
    }
    for line in trace.lines() {
        println!("trace: {line}");
    }
}

#[tokio::test]
#[ignore = "requires local QEMU CHR lab from scripts/chr-lab.sh"]
async fn winbox_jg_catalog_probe() {
    let address = winbox_address();
    let credentials = credentials();
    let mut transport = M2Transport::connect(&address)
        .await
        .expect("Winbox TCP connect");
    tokio::time::timeout(
        Duration::from_secs(20),
        transport.login(
            &credentials.username,
            secrecy::ExposeSecret::expose_secret(&credentials.password),
        ),
    )
    .await
    .expect("EC-SRP5 handshake timed out")
    .expect("EC-SRP5 login");

    let m2_catalog = std::sync::Arc::new(Mutex::new(M2Catalog::new()));
    let jg_catalog = std::sync::Arc::new(Mutex::new(JgCatalog::new()));
    let multiplexer = transport.into_multiplexer(m2_catalog, jg_catalog);

    let mut message = M2Message::new();
    message
        .push(M2Key::SYS_TO, M2Value::U32Array(vec![2, 2]))
        .push(M2Key::SYS_FROM, M2Value::U32Array(vec![0, 0]))
        .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
        .push(M2Key::SYS_CMD, M2Value::U8(3))
        .push(M2Key::new(0x00, 1), M2Value::Str(String::from("dhcp.jg")));

    let mut stream = multiplexer.execute_raw(message).await.expect("jg request");
    loop {
        match tokio::time::timeout(Duration::from_secs(10), stream.next()).await {
            Ok(Some(ApiReply::Record(row))) => println!("jg record: {row:?}"),
            Ok(Some(ApiReply::Done { .. })) | Ok(None) => break,
            Ok(Some(ApiReply::Error(err))) => {
                println!("jg error: {err}");
                break;
            }
            Err(_) => {
                println!("jg timeout");
                let _ = stream.cancel().await;
                break;
            }
        }
    }
}
