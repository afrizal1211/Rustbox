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
    m2_session::{decode_jg_bundle_full, JgCatalog, JgOptionSource, M2Multiplexer},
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

    // Live mproxy catalog: clear the cache, retrieve, and reload from disk.
    let cache = CatalogCache::default_location();
    let _ = std::fs::remove_file(cache.path());

    let m2_catalog = std::sync::Arc::new(Mutex::new(M2Catalog::with_known_handlers()));
    let jg_catalog = std::sync::Arc::new(Mutex::new(JgCatalog::new()));
    let multiplexer: M2Multiplexer = transport.into_multiplexer(m2_catalog, jg_catalog);
    let trace = multiplexer.trace_handle();
    trace.set_enabled(true);

    // Raw mproxy diagnostics first.
    match tokio::time::timeout(Duration::from_secs(20), multiplexer.jg_plugin_list_raw()).await {
        Ok(Ok(raw)) => {
            println!("winbox: mproxy list bytes = {}", raw.len());
            let preview: String = String::from_utf8_lossy(&raw).chars().take(400).collect();
            println!("winbox: mproxy list preview = {preview}");
        }
        Ok(Err(err)) => println!("winbox: mproxy list error = {err}"),
        Err(_) => println!("winbox: mproxy list timeout"),
    }

    let mut populated = Default::default();
    for attempt in 0..4 {
        // A full 12-plugin refresh issues ~35 mproxy commands; successful
        // replies without SYS_STATUS complete via the 2s idle path, so
        // budget generously rather than truncating a slow-but-valid read.
        populated =
            tokio::time::timeout(Duration::from_secs(240), multiplexer.refresh_jg_catalog())
                .await
                .expect("JG catalog retrieval timed out")
                .expect("JG catalog retrieval failed");
        if populated.entries > 0
            && multiplexer
                .jg_catalog()
                .resolve("/interface/print")
                .is_some()
        {
            break;
        }
        println!("winbox: catalog attempt {attempt} incomplete, retrying");
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    println!("winbox: JG report = {populated:?}");
    assert!(populated.entries > 0, "no live .jg entries retrieved");
    let catalog = multiplexer.jg_catalog();
    assert!(!catalog.is_empty(), "JG catalog empty after retrieval");
    let encoded = catalog.encode();
    assert_eq!(&encoded[..5], b"RBJG6", "catalog must persist as RBJG6");
    cache.save(&encoded).expect("catalog cache save");
    let restored = JgCatalog::decode(&cache.load().unwrap().unwrap()).unwrap();
    assert_eq!(restored.len(), catalog.len(), "RBJG reload mismatch");
    assert_eq!(
        restored, catalog,
        "RBJG6 reload must preserve full metadata"
    );
    assert!(
        populated.static_enums > 0 && populated.dynamic_enums > 0,
        "live coverage missing enum metadata: {populated:?}"
    );
    println!(
        "winbox: coverage static={} dynamic={} unresolved_dynamic={}",
        populated.static_enums,
        populated.dynamic_enums,
        populated.unresolved_dynamic.len()
    );
    let interface_paths: Vec<String> = restored
        .paths()
        .into_iter()
        .filter(|path| path.contains("interface"))
        .take(20)
        .collect();
    println!("winbox: interface-ish paths = {interface_paths:?}");
    assert!(
        restored.resolve("/interface/print").is_some(),
        "interface path missing from live catalog"
    );
    assert_eq!(
        restored
            .resolve("/interface/print")
            .map(|e| e.sys_to.as_slice()),
        Some([20, 0].as_slice()),
        "/interfaces must resolve to handler [20,0]"
    );
    println!("winbox: catalog entries = {}", populated.entries);
    for path in restored
        .paths()
        .into_iter()
        .filter(|path| path.starts_with("/interface"))
        .take(8)
    {
        let Some(entry) = restored.get(&path) else {
            continue;
        };
        let mut message = M2Message::new();
        message
            .push(M2Key::SYS_TO, M2Value::U32Array(entry.sys_to.clone()))
            .push(M2Key::SYS_FROM, M2Value::U32Array(vec![0, 0]))
            .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
            .push(
                M2Key::SYS_CMD,
                M2Value::U32(rustbox_protocol::m2_session::M2_CMD_GETALL),
            )
            .push(
                M2Key::new(0xFE, rustbox_protocol::m2_session::M2_RECORD_FLAGS_KEY),
                M2Value::U32(rustbox_protocol::m2_session::M2_GETALL_FLAGS),
            );
        let Ok(mut probe) = multiplexer.execute_raw(message).await else {
            continue;
        };
        let mut rows = 0usize;
        loop {
            match tokio::time::timeout(Duration::from_secs(4), probe.next()).await {
                Ok(Some(ApiReply::Record(_))) => rows += 1,
                Ok(Some(ApiReply::Done { .. })) | Ok(None) => break,
                Ok(Some(ApiReply::Error(err))) => {
                    println!("winbox: probe {path} {:?} error {err}", entry.sys_to);
                    break;
                }
                Err(_) => {
                    println!("winbox: probe {path} {:?} timeout", entry.sys_to);
                    let _ = probe.cancel().await;
                    break;
                }
            }
        }
        println!("winbox: probe {path} {:?} rows={rows}", entry.sys_to);
    }

    println!("winbox: multiplexer ready, querying");
    let mut stream = multiplexer
        .execute(vec![b"/interface/print".to_vec()])
        .await
        .expect("interface query");
    println!("winbox: query sent");
    let mut rows = 0usize;
    let mut collected_rows: Vec<std::collections::HashMap<String, String>> = Vec::new();
    loop {
        let reply = tokio::time::timeout(Duration::from_secs(6), stream.next())
            .await
            .expect("M2 interface reply timed out");
        let Some(reply) = reply else {
            break;
        };
        match reply {
            ApiReply::Record(row) => {
                rows += 1;
                println!("winbox: row {rows}: {row:?}");
                collected_rows.push(row);
            }
            ApiReply::Done { .. } => break,
            ApiReply::Error(err) => panic!("interface query failed: {err}"),
        }
    }
    assert!(rows > 0, "at least one interface expected on CHR");
    // Schema assertions: native rows must carry JG-derived names for
    // the fields the generic + Ethernet subtype windows declare.
    assert!(
        collected_rows
            .iter()
            .any(|row| row.get("name").map(String::as_str) == Some("ether1")),
        "schema-named 'name' field missing or wrong: {collected_rows:?}"
    );
    assert!(
        collected_rows
            .iter()
            .any(|row| row.contains_key("mac-address")),
        "schema-named 'mac-address' field missing"
    );
    assert!(
        collected_rows.iter().all(|row| row.contains_key(".id")),
        "record .id missing"
    );
    let fallbacks = multiplexer.fallback_count();
    let source = multiplexer.last_execution_source();
    println!("winbox: mepty fallbacks = {fallbacks}, execution source = {source:?}");
    let lines = trace.lines();
    if let Some(position) = lines
        .iter()
        .position(|line| line.contains("jg dispatch path=/interface"))
    {
        for line in &lines[position..] {
            println!("winbox trace: {line}");
        }
    }
    // Provenance must be consistent: native JG rows imply zero mepty
    // fallbacks; mepty rows imply the fallback was counted. On CHR
    // 7.20.8 the generic-CRUD getall is rejected (NotPermitted), so the
    // honest outcome today is a counted mepty fallback — assert the
    // accounting, not a fabricated native success.
    match source {
        rustbox_protocol::m2_session::ExecutionSource::JgCatalog => {
            assert_eq!(fallbacks, 0, "JG-native rows must not use mepty");
            // Live dynamic-enum example: the interface table [20,0] is
            // the referenced handler for dynamic fields across the
            // catalog; its rows' .id/name pairs must resolve natively.
            let options = multiplexer
                .dynamic_options(&[20, 0], 64)
                .await
                .expect("dynamic options for [20,0]");
            println!("winbox: dynamic [20,0] options = {options:?}");
            assert!(
                options.iter().any(|o| o.label == "ether1"),
                "dynamic option labels must include live interface names: {options:?}"
            );
        }
        rustbox_protocol::m2_session::ExecutionSource::MeptyFallback => {
            assert!(fallbacks >= 1, "mepty rows must be counted as fallback");
        }
        rustbox_protocol::m2_session::ExecutionSource::M2Catalog => {
            panic!("unexpected M2Catalog source for /interface/print");
        }
    }
}

#[tokio::test]
#[ignore = "requires local QEMU CHR lab from scripts/chr-lab.sh"]
async fn chr_winbox_jg_coverage_probe() {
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
    let plugins = multiplexer.jg_plugin_list().await.expect("JG plugin list");
    println!("COVERAGE plugins={}", plugins.len());
    let _ = std::fs::create_dir_all("/tmp/jg_all");
    for plugin in &plugins {
        if !plugin.unique.to_ascii_lowercase().ends_with(".jg") {
            continue;
        }
        let raw = match tokio::time::timeout(
            Duration::from_secs(60),
            multiplexer.jg_bundle_raw(&plugin.unique),
        )
        .await
        {
            Ok(Ok(raw)) => raw,
            Ok(Err(err)) => {
                println!(
                    "COVERAGE {} unique={} error={err}",
                    plugin.name, plugin.unique
                );
                continue;
            }
            Err(_) => {
                println!("COVERAGE {} unique={} timeout", plugin.name, plugin.unique);
                continue;
            }
        };
        let _ = std::fs::write(format!("/tmp/jg_all/{}.gz", plugin.unique), &raw);
        match decode_jg_bundle_full(&raw) {
            Ok((entries, items)) => {
                let handlers = entries.iter().filter(|e| !e.sys_to.is_empty()).count();
                let schemas = entries.iter().filter(|e| !e.fields.is_empty()).count();
                let fields: Vec<_> = entries.iter().flat_map(|e| e.fields.iter()).collect();
                let static_enums = fields
                    .iter()
                    .filter(|d| matches!(d.options, JgOptionSource::Static(_)))
                    .count();
                let dynamic_enums = fields.iter().filter(|d| d.options.is_dynamic()).count();
                let unresolved = fields
                    .iter()
                    .filter(|d| matches!(d.options, JgOptionSource::Unresolved(_)))
                    .count();
                println!(
                    "COVERAGE {} unique={} handlers={} schemas={} fields={} static={} dynamic={} unresolved={} quickset={}",
                    plugin.name,
                    plugin.unique,
                    handlers,
                    schemas,
                    fields.len(),
                    static_enums,
                    dynamic_enums,
                    unresolved,
                    items.len()
                );
            }
            Err(err) => {
                println!(
                    "COVERAGE {} unique={} decode_error={err}",
                    plugin.name, plugin.unique
                );
            }
        }
    }
}

#[tokio::test]
#[ignore = "requires local QEMU CHR lab from scripts/chr-lab.sh"]
async fn chr_winbox_domain_modules_probe() {
    use rustbox_protocol::domain::{
        filter_ipv6_routes, inventory, list_arp, list_dhcp_leases, list_domain_records,
        list_firewall, list_interfaces, list_ip_addresses, list_ppp_interfaces, list_routes,
        list_wireless_interfaces, system_clock, system_identity, system_resource, DiagnosticKind,
        ReadQuery, FIREWALL_PATHS, ROUTING_PATHS,
    };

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
    for attempt in 0..4 {
        let report =
            tokio::time::timeout(Duration::from_secs(240), multiplexer.refresh_jg_catalog())
                .await
                .expect("catalog timeout")
                .expect("catalog error");
        if report.entries > 0
            && multiplexer
                .jg_catalog()
                .resolve("/interface/print")
                .is_some()
        {
            println!(
                "DOMAIN catalog attempt {attempt} -> entries={}",
                report.entries
            );
            break;
        }
    }

    let interfaces = list_interfaces(&multiplexer).await;
    println!(
        "DOMAIN interfaces records={} complete={} source={:?} handler={:?} diagnostics={:?}",
        interfaces.records.len(),
        interfaces.complete,
        interfaces.source,
        interfaces.handler,
        interfaces.diagnostics
    );
    for iface in &interfaces.records {
        println!(
            "DOMAIN iface id={:?} name={} type={} mac={:?} mtu={:?} running={:?}",
            iface.id, iface.name, iface.interface_type, iface.mac_address, iface.mtu, iface.running
        );
    }
    assert_eq!(
        interfaces.records.len(),
        6,
        "reference CHR has six interfaces"
    );
    assert!(interfaces.complete);
    assert_eq!(
        interfaces.source,
        rustbox_protocol::m2_session::ExecutionSource::JgCatalog
    );
    assert!(interfaces
        .records
        .iter()
        .any(|iface| iface.name == "ether1" && iface.mac_address.is_some()));

    let resource = system_resource(&multiplexer).await;
    let resource = &resource.records[0];
    println!(
        "DOMAIN resource version={:?} board={:?} arch={:?} uptime={:?} free_mem={:?} cpu_load={:?}",
        resource.version,
        resource.board_name,
        resource.architecture_name,
        resource.uptime,
        resource.free_memory,
        resource.cpu_load
    );
    assert!(
        resource
            .version
            .as_deref()
            .is_some_and(|version| version.contains("7.20")),
        "resource version must name RouterOS 7.20.x: {:?}",
        resource.version
    );

    let clock = system_clock(&multiplexer).await;
    let clock = &clock.records[0];
    println!(
        "DOMAIN clock time={:?} date={:?} gmt={:?} now_epoch={:?} boot={:?}",
        clock.time,
        clock.date,
        clock.gmt_offset,
        clock.router_now_epoch,
        clock.clock.as_ref().and_then(|c| c.boot_epoch_hundredths)
    );
    assert!(clock.router_now_epoch.is_some_and(|now| now > 0));
    assert!(clock
        .clock
        .as_ref()
        .and_then(|c| c.boot_epoch_hundredths)
        .is_some());

    let identity = system_identity(&multiplexer).await;
    println!(
        "DOMAIN identity handler={:?} name={:?}",
        identity.handler, identity.records[0].name
    );

    let addresses = list_ip_addresses(&multiplexer).await;
    println!(
        "DOMAIN ip/address handler={:?} records={} complete={}",
        addresses.handler,
        addresses.records.len(),
        addresses.complete
    );
    assert!(
        addresses.handler.is_some(),
        "ip/address must resolve in catalog"
    );

    let leases = list_dhcp_leases(&multiplexer).await;
    println!(
        "DOMAIN dhcp leases handler={:?} records={}",
        leases.handler,
        leases.records.len()
    );
    assert!(
        leases.handler.is_some(),
        "dhcp leases must resolve in catalog"
    );

    let arp = list_arp(&multiplexer).await;
    println!(
        "DOMAIN arp handler={:?} records={}",
        arp.handler,
        arp.records.len()
    );
    assert!(arp.handler.is_some(), "arp must resolve in catalog");

    let routes = list_routes(&multiplexer).await;
    println!(
        "DOMAIN routes handler={:?} records={} complete={}",
        routes.handler,
        routes.records.len(),
        routes.complete
    );
    assert_eq!(routes.handler.as_deref(), Some([44, 21].as_slice()));
    let mut rtype_counts: std::collections::BTreeMap<Option<u64>, usize> =
        std::collections::BTreeMap::new();
    for record in &routes.records {
        *rtype_counts.entry(record.u64_value("rtype")).or_insert(0) += 1;
    }
    println!("DOMAIN routes rtype_counts={rtype_counts:?}");
    let ipv6_routes = filter_ipv6_routes(routes.clone());
    println!(
        "DOMAIN ipv6-routes filtered records={} status={:?} handler={:?}",
        ipv6_routes.records.len(),
        ipv6_routes.status,
        ipv6_routes.handler
    );

    for label in [
        "/firewall/rule",
        "/firewall/firewall/rule",
        "/nat/rule",
        "/firewall/nat/rule",
        "/mangle/rule",
        "/firewall/mangle/rule",
        "/firewall/address/list",
        "/registration",
        "/file",
        "/file-list/file",
        "/radio",
        "/provisioning",
        "/remote/cap",
    ] {
        match multiplexer.jg_catalog().get_exact(label) {
            Some(entry) => println!(
                "DOMAIN catalog {} sys_to={:?} alternates={:?} hierarchy={:?} nameval={:?}",
                label, entry.sys_to, entry.alternates, entry.hierarchy, entry.nameval
            ),
            None => println!("DOMAIN catalog {} missing", label),
        }
    }

    let filter = list_firewall(&multiplexer, "/ip/firewall/filter").await;
    println!(
        "DOMAIN firewall/filter handler={:?} records={}",
        filter.handler,
        filter.records.len()
    );
    assert_eq!(
        filter.handler.as_deref(),
        Some([20, 3].as_slice()),
        "firewall filter must resolve to verified roteros handler [20,3]"
    );

    let nat = list_firewall(&multiplexer, "/ip/firewall/nat").await;
    println!(
        "DOMAIN firewall/nat handler={:?} records={} diagnostics={:?}",
        nat.handler,
        nat.records.len(),
        nat.diagnostics
    );
    assert_eq!(
        nat.handler.as_deref(),
        Some([20, 5].as_slice()),
        "firewall nat must resolve to verified roteros handler [20,5]"
    );
    assert!(
        nat.diagnostics
            .iter()
            .all(|d| d.kind != DiagnosticKind::UnsupportedHandler),
        "firewall nat must not report unsupported after verified alias"
    );

    let mangle = list_firewall(&multiplexer, "/ip/firewall/mangle").await;
    println!(
        "DOMAIN firewall/mangle handler={:?} records={}",
        mangle.handler,
        mangle.records.len()
    );
    assert_eq!(
        mangle.handler.as_deref(),
        Some([20, 7].as_slice()),
        "firewall mangle must resolve to verified roteros handler [20,7]"
    );

    let address_list = list_firewall(&multiplexer, "/ip/firewall/address-list").await;
    println!(
        "DOMAIN firewall/address-list handler={:?} records={}",
        address_list.handler,
        address_list.records.len()
    );
    assert_eq!(
        address_list.handler.as_deref(),
        Some([20, 35].as_slice()),
        "firewall address-list must resolve to verified roteros handler [20,35]"
    );

    // Discovery evidence for paths whose exact live handlers are not
    // asserted here: print inventory and listing outcome honestly.
    for probe_path in [
        "/routing/bgp/session",
        "/routing/bgp/connection",
        "/routing/ospf/instance",
        "/routing/ospf/area",
        "/routing/ospf/neighbor",
        "/interface/wifi/registration-table",
        "/ipv6/address",
        "/ipv6/neighbor",
    ] {
        let inv = inventory(&multiplexer, &[probe_path]);
        println!(
            "DOMAIN discovery {} supported={} handler={:?}",
            inv[0].path, inv[0].supported, inv[0].handler
        );
        match list_domain_records(&multiplexer, &ReadQuery::new(probe_path)).await {
            Ok(result) => println!(
                "DOMAIN discovery {} records={} complete={} status={:?} handler={:?}",
                probe_path,
                result.records.len(),
                result.complete,
                result.status,
                result.handler
            ),
            Err(err) => println!("DOMAIN discovery {} list_error={err}", probe_path),
        }
    }

    for probe_path in ["/dns/static/entry", "/interface/bridge/port"] {
        let inv = inventory(&multiplexer, &[probe_path]);
        println!(
            "DOMAIN inventory {} supported={} handler={:?}",
            inv[0].path, inv[0].supported, inv[0].handler
        );
        assert!(inv[0].supported, "{probe_path} must resolve in catalog");
    }

    // Pagination + Files + CapsMAN discovery evidence (print-only):
    // a naturally large read-only dataset, both file generations,
    // and wave2 CapsMAN handler labels against the live catalog.
    {
        // Generate log entries on this isolated lab CHR with
        // failed Winbox logins (no configuration writes; log
        // buffer is volatile RAM state) to hunt for a dataset
        // large enough to paginate.
        {
            let wrong = secrecy::SecretString::new(Box::from("not-the-router-password"));
            let started = std::time::Instant::now();
            let mut attempts = 0usize;
            while attempts < 640 && started.elapsed().as_secs() < 360 {
                attempts += 1;
                if let Ok(mut transport) = M2Transport::connect(&address).await {
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        transport.login(
                            &credentials.username,
                            secrecy::ExposeSecret::expose_secret(&wrong),
                        ),
                    )
                    .await;
                }
            }
            println!(
                "DOMAIN pagination generated_failed_logins={} elapsed_ms={}",
                attempts,
                started.elapsed().as_millis()
            );
        }
        for probe_path in ["/log", "/history"] {
            let started = std::time::Instant::now();
            match list_domain_records(&multiplexer, &ReadQuery::new(probe_path)).await {
                Ok(result) => {
                    let mut seen = std::collections::HashSet::new();
                    let mut duplicates = 0usize;
                    for record in &result.records {
                        if let Some(id) = record.id() {
                            if !seen.insert(id) {
                                duplicates += 1;
                            }
                        }
                    }
                    println!(
                        "DOMAIN pagination {} handler={:?} records={} duplicates={} status={:?} duration_ms={} diagnostics={:?}",
                        probe_path,
                        result.handler,
                        result.records.len(),
                        duplicates,
                        result.status,
                        started.elapsed().as_millis(),
                        result.diagnostics
                    );
                }
                Err(err) => println!("DOMAIN pagination {} list_error={err}", probe_path),
            }
        }
        // Isolated-lab nested Files dataset: create the minimum
        // structure needed to observe parent semantics live, then
        // clean it up after the discovery listings below. No
        // configuration is touched; created entries are removed
        // by record id at the end of this block.
        let mut created_files: Vec<(String, String)> = Vec::new();
        if let Some(api) = connect_api_try(&api_address()).await {
            for words in [
                &["/file/add", "name=m15test", "type=directory"][..],
                &["/file/add", "name=m15test/inner", "type=directory"][..],
                &[
                    "/file/add",
                    "name=m15test/inner/deep.txt",
                    "contents=m15-deep",
                ][..],
                &["/file/add", "name=m15test/top.txt", "contents=m15-top"][..],
            ] {
                match run(&api, words).await {
                    Ok(()) => println!("DOMAIN files created {:?}", words),
                    Err(err) => println!("DOMAIN files create failed {:?}: {err}", words),
                }
            }
            if let Ok(listing) = list_domain_records(&multiplexer, &ReadQuery::new("/file")).await {
                for record in &listing.records {
                    let name = record.value("file-name").unwrap_or_default();
                    if name.starts_with("m15test") {
                        if let Some(id) = record.id() {
                            created_files.push((name, id));
                        }
                    }
                }
            }
            println!("DOMAIN files created_ids={created_files:?}");
        } else {
            println!("DOMAIN files create skipped: API unavailable on lab CHR");
        }
        for probe_path in [
            "/file",
            "/file-list/file",
            "/interface/wifi/capsman",
            "/interface/wifi/radio",
            "/interface/wifi/provisioning",
            "/remote/cap",
            "/interface/wireguard/peers",
            "/interface/wireguard",
            "/simple/queue",
            "/queue/simple",
            "/queue/tree",
            "/queue/type",
            "/system/package",
            "/system/routerboard",
        ] {
            let inv = inventory(&multiplexer, &[probe_path]);
            println!(
                "DOMAIN discovery2 {} supported={} handler={:?}",
                inv[0].path, inv[0].supported, inv[0].handler
            );
            match list_domain_records(&multiplexer, &ReadQuery::new(probe_path)).await {
                Ok(result) => {
                    let mut type_counts: std::collections::BTreeMap<Option<u64>, usize> =
                        std::collections::BTreeMap::new();
                    let mut container_keys = 0usize;
                    for record in &result.records {
                        *type_counts.entry(record.u64_value("type")).or_insert(0) += 1;
                        if record
                            .attributes
                            .keys()
                            .any(|key| key.contains("container"))
                        {
                            container_keys += 1;
                        }
                    }
                    if probe_path.contains("file") {
                        for record in &result.records {
                            println!(
                                "DOMAIN discovery2 {} record id={:?} attrs={:?}",
                                probe_path,
                                record.id(),
                                record.attributes
                            );
                            // Raw decoded fields for the synthetic
                            // nested dataset reveal the exact parent
                            // carrier (e.g. File2 containerMsgId)
                            // without schema-name guessing.
                            let name = record.value("file-name").unwrap_or_default();
                            if name.starts_with("m15test") {
                                println!(
                                    "DOMAIN discovery2 {} m15test fields={:?}",
                                    probe_path, record.record.fields
                                );
                            }
                        }
                    }
                    // Wireless/CapsMAN detail (first records):
                    // field-level evidence for relationship audit.
                    if !probe_path.contains("file") {
                        for record in result.records.iter().take(3) {
                            println!(
                                "DOMAIN discovery2 {} sample id={:?} attrs={:?}",
                                probe_path,
                                record.id(),
                                record.attributes
                            );
                        }
                    }
                    println!(
                        "DOMAIN discovery2 {} records={} status={:?} handler={:?} type_counts={:?} container_key_records={}",
                        probe_path,
                        result.records.len(),
                        result.status,
                        result.handler,
                        type_counts,
                        container_keys
                    );
                }
                Err(err) => println!("DOMAIN discovery2 {} list_error={err}", probe_path),
            }
        }
        if let Some(api) = connect_api_try(&api_address()).await {
            // Deepest path first so directories empty out before removal.
            let mut oldest_first = created_files.clone();
            oldest_first.sort_by_key(|(name, _)| std::cmp::Reverse(name.len()));
            for (name, id) in &oldest_first {
                let remove = format!("=.id={id}");
                match run(&api, &["/file/remove", &remove]).await {
                    Ok(()) => println!("DOMAIN files cleanup removed {name} id={id}"),
                    Err(err) => println!("DOMAIN files cleanup failed {name} id={id}: {err}"),
                }
            }
        } else if !created_files.is_empty() {
            println!("DOMAIN files cleanup skipped: API unavailable, created={created_files:?}");
        }
        match multiplexer
            .jg_catalog()
            .item_for_path("/interface/wifi/capsman")
        {
            Some(item) => println!(
                "DOMAIN capsman-manager item sys_to={:?} title={:?}",
                item.sys_to, item.title
            ),
            None => println!("DOMAIN capsman-manager item missing"),
        }
        // Isolated-lab Simple Queue validation (M20): create one
        // uniquely-named simple queue on this disposable CHR via
        // API, read it back through the typed domain listing and
        // the word API for parity, then remove ONLY that object
        // by its exact id and confirm it is gone. No queue is
        // created on any non-lab device; this probe is ignored
        // unless the operator runs it against the lab CHR.
        {
            if let Some(api) = connect_api_try(&api_address()).await {
                // Differential capture: same uniquely-named queue,
                // enabled first, then disabled via API on its exact
                // id, then removed. Raw FE field values are printed
                // compactly so the disabled-state flag can be
                // identified from ONE compared pair of captures.
                async fn capture_queue(
                    mux: &M2Multiplexer,
                    api: &RouterOsSession,
                    label: &str,
                ) -> Option<String> {
                    if let Ok(result) =
                        list_domain_records(mux, &ReadQuery::new("/queue/simple")).await
                    {
                        for record in &result.records {
                            if record.value("name").as_deref() == Some("m20testq") {
                                for field in &record.record.fields {
                                    println!(
                                        "DOMAIN queue capture {label} field key={} name={:?} value={:?}",
                                        field.key_id, field.name, field.value
                                    );
                                }
                                println!(
                                    "DOMAIN queue capture {label} typed id={:?} attrs={:?}",
                                    record.id(),
                                    record.attributes
                                );
                            }
                        }
                    }
                    let word_rows = collect(
                        api,
                        vec![
                            b"/queue/simple/print".to_vec(),
                            b"=.proplist=.id,name,target,max-limit,rate,download-rate,bytes,disabled"
                                .to_vec(),
                        ],
                    )
                    .await
                    .unwrap_or_default();
                    let mut found = None;
                    for row in &word_rows {
                        if row.get("name").map(String::as_str) == Some("m20testq") {
                            println!("DOMAIN queue capture {label} word row={row:?}");
                            found = row.get(".id").cloned();
                        }
                    }
                    found
                }
                match run(
                    &api,
                    &[
                        "/queue/simple/add",
                        "name=m20testq",
                        "target=192.0.2.0/24",
                        "max-limit=1M/2M",
                        "disabled=no",
                    ],
                )
                .await
                {
                    Ok(()) => println!("DOMAIN queue created m20testq disabled=no"),
                    Err(err) => println!("DOMAIN queue create failed: {err}"),
                }
                let enabled_id = capture_queue(&multiplexer, &api, "enabled").await;
                if let Some(id) = &enabled_id {
                    let disable = format!("=.id={id}");
                    match run(&api, &["/queue/simple/disable", &disable]).await {
                        Ok(()) => println!("DOMAIN queue disabled via api id={id}"),
                        Err(err) => println!("DOMAIN queue disable failed {id}: {err}"),
                    }
                }
                let disabled_id = capture_queue(&multiplexer, &api, "disabled").await;
                let created_ids: Vec<String> = [enabled_id, disabled_id]
                    .into_iter()
                    .flatten()
                    .collect::<std::collections::HashSet<_>>()
                    .into_iter()
                    .collect();
                for id in &created_ids {
                    let remove = format!("=.id={id}");
                    match run(&api, &["/queue/simple/remove", &remove]).await {
                        Ok(()) => println!("DOMAIN queue cleanup removed {id}"),
                        Err(err) => println!("DOMAIN queue cleanup failed {id}: {err}"),
                    }
                }
                if let Ok(result) =
                    list_domain_records(&multiplexer, &ReadQuery::new("/queue/simple")).await
                {
                    let remaining = result
                        .records
                        .iter()
                        .filter(|r| r.value("name").as_deref() == Some("m20testq"))
                        .count();
                    println!(
                        "DOMAIN queue after cleanup m20testq_records={remaining} status={:?}",
                        result.status
                    );
                }
            } else {
                println!("DOMAIN queue validation skipped: API unavailable on lab CHR");
            }
        }
        // Schema field names per wave2 handler (catalog evidence
        // for the relationship matrix; no relationships inferred).
        for handler in [
            &[138, 16][..],
            &[138, 10][..],
            &[138, 18][..],
            &[138, 4][..],
            &[138, 17][..],
            &[72][..],
            &[72, 5][..],
        ] {
            match multiplexer.jg_catalog().by_handler(handler) {
                Some(entry) => {
                    let mut names: Vec<&str> =
                        entry.fields.values().map(|d| d.name.as_str()).collect();
                    names.sort();
                    println!(
                        "DOMAIN schema {:?} label_hierarchy={:?} nameval={:?} fields={:?}",
                        handler, entry.hierarchy, entry.nameval, names
                    );
                }
                None => match multiplexer.jg_catalog().item_by_handler(handler) {
                    // Singleton items (e.g. CAPsMAN manager) live in
                    // the QuickSet item store, not handler entries.
                    Some(item) => {
                        let mut names: Vec<&str> =
                            item.fields.iter().map(|d| d.name.as_str()).collect();
                        names.sort();
                        println!(
                            "DOMAIN schema {:?} quickset_item title={:?} fields={:?}",
                            handler, item.title, names
                        );
                    }
                    None => println!("DOMAIN schema {:?} missing", handler),
                },
            }
        }
    }

    let wireless = list_wireless_interfaces(&multiplexer).await;
    println!("DOMAIN wireless interfaces={}", wireless.records.len());
    let ppp = list_ppp_interfaces(&multiplexer).await;
    println!("DOMAIN ppp interfaces={}", ppp.records.len());

    let mut paths: Vec<&str> = Vec::new();
    paths.extend(ROUTING_PATHS.iter().copied());
    paths.extend(FIREWALL_PATHS.iter().copied());
    for item in inventory(&multiplexer, &paths) {
        println!(
            "DOMAIN inventory {} supported={} handler={:?}",
            item.path, item.supported, item.handler
        );
    }
    let inv = inventory(&multiplexer, &["/ip/route", "/ip/firewall/filter"]);
    assert!(
        inv.iter().all(|item| item.supported),
        "route/filter must resolve"
    );
}

/// Controlled connection-lifecycle timing (M24): sequential
/// cycles measuring TCP connect, Winbox login, version query,
/// cold JG catalog refresh, cache encode/decode, and close —
/// then API connect/login/query cycles. No failed-login floods:
/// correct lab credentials, one login per cycle.
#[tokio::test]
#[ignore = "requires lab CHR (v6 or v7) via chr6-run.sh / chr-run.sh"]
async fn chr_lifecycle_timing() {
    use rustbox_protocol::transport::RouterBackend as _;
    let address = winbox_address();
    let credentials = credentials();
    for cycle in 0..3 {
        let t0 = std::time::Instant::now();
        let mut transport = match M2Transport::connect(&address).await {
            Ok(t) => t,
            Err(err) => {
                println!("LIFE cycle={cycle} connect failed: {err}");
                continue;
            }
        };
        println!(
            "LIFE cycle={cycle} tcp_connect_ms={}",
            t0.elapsed().as_millis()
        );
        let t_login = std::time::Instant::now();
        let mut logged_in = false;
        for attempt in 0..3 {
            match tokio::time::timeout(
                Duration::from_secs(20),
                transport.login(
                    &credentials.username,
                    secrecy::ExposeSecret::expose_secret(&credentials.password),
                ),
            )
            .await
            {
                Ok(Ok(())) => {
                    logged_in = true;
                    break;
                }
                _ => {
                    println!("LIFE cycle={cycle} login attempt {attempt} failed");
                    match M2Transport::connect(&address).await {
                        Ok(t) => transport = t,
                        Err(err) => {
                            println!("LIFE cycle={cycle} reconnect failed: {err}");
                            break;
                        }
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        }
        if !logged_in {
            println!("LIFE cycle={cycle} login FAILED");
            continue;
        }
        println!(
            "LIFE cycle={cycle} login_ms={}",
            t_login.elapsed().as_millis()
        );
        let m2_catalog = std::sync::Arc::new(Mutex::new(M2Catalog::with_known_handlers()));
        let jg_catalog = std::sync::Arc::new(Mutex::new(JgCatalog::new()));
        let multiplexer: M2Multiplexer = transport.into_multiplexer(m2_catalog, jg_catalog);
        // Version detection stage (same word query the backend uses).
        let t_version = std::time::Instant::now();
        let mut version_text = String::new();
        if let Ok(mut stream) = multiplexer
            .execute(vec![
                b"/system/resource/print".to_vec(),
                b"=.proplist=version".to_vec(),
            ])
            .await
        {
            while let Some(reply) = stream.next().await {
                match reply {
                    ApiReply::Record(row) => {
                        if let Some(v) = row.get("version") {
                            version_text = v.clone();
                        }
                    }
                    ApiReply::Done { .. } | ApiReply::Error(_) => break,
                }
            }
        }
        println!(
            "LIFE cycle={cycle} version_ms={} version={version_text:?}",
            t_version.elapsed().as_millis()
        );
        // Cold catalog download stage.
        let t_catalog = std::time::Instant::now();
        match tokio::time::timeout(Duration::from_secs(180), multiplexer.refresh_jg_catalog()).await
        {
            Ok(Ok(report)) => println!(
                "LIFE cycle={cycle} catalog_ms={} entries={} decoded={}/{}",
                t_catalog.elapsed().as_millis(),
                report.entries,
                report.decoded,
                report.plugins
            ),
            Ok(Err(err)) => {
                println!(
                    "LIFE cycle={cycle} catalog failed after {}ms: {err}",
                    t_catalog.elapsed().as_millis()
                );
                continue;
            }
            Err(_) => {
                println!("LIFE cycle={cycle} catalog TIMED OUT at 180s");
                continue;
            }
        }
        // Cache encode/decode stage (warm-path cost).
        let t_cache = std::time::Instant::now();
        let encoded = multiplexer.jg_catalog().encode();
        let decoded_ok = JgCatalog::decode(&encoded).is_ok();
        println!(
            "LIFE cycle={cycle} cache_roundtrip_ms={} bytes={} ok={decoded_ok}",
            t_cache.elapsed().as_millis(),
            encoded.len()
        );
        // Disconnect stage: protocol close + drop.
        let t_close = std::time::Instant::now();
        multiplexer.close().await;
        drop(multiplexer);
        println!(
            "LIFE cycle={cycle} close_ms={} total_ms={}",
            t_close.elapsed().as_millis(),
            t0.elapsed().as_millis()
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    for cycle in 0..3 {
        let t0 = std::time::Instant::now();
        match connect_api_try(&api_address()).await {
            Some(api) => {
                let connect_ms = t0.elapsed().as_millis();
                let t_q = std::time::Instant::now();
                let rows = collect(
                    &api,
                    vec![
                        b"/system/resource/print".to_vec(),
                        b"=.proplist=version".to_vec(),
                    ],
                )
                .await
                .unwrap_or_default();
                println!(
                    "LIFE api cycle={cycle} connect_ms={connect_ms} query_ms={} version={:?} drop_ms={}",
                    t_q.elapsed().as_millis(),
                    rows.first().and_then(|r| r.get("version")),
                    t0.elapsed().as_millis()
                );
                drop(api);
            }
            None => println!("LIFE api cycle={cycle} connect FAILED"),
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// RouterOS 6.x CHR probe (M23): native Winbox auth + JG catalog
/// download + domain listings, then API word queries. Print-only
/// evidence gathering; never saves the catalog to the shared
/// on-disk cache (v7 cache isolation). Requires the lab script to
/// boot a 6.49.x CHR with winbox/api forwarded to the usual ports
/// and CHR_PASS set to the lab password (empty for a stock image).
#[tokio::test]
#[ignore = "requires RouterOS 6.x CHR lab (see /tmp/opencode/ros6)"]
async fn chr_ros6_probe() {
    let address = winbox_address();
    let credentials = credentials();
    let mut transport = match M2Transport::connect(&address).await {
        Ok(t) => t,
        Err(err) => {
            println!("ROS6 winbox connect failed: {err}");
            return;
        }
    };
    // Retry login a few times: a just-booted CHR can answer TCP
    // before its auth service is fully ready (observed
    // confirmation mismatch on an early attempt).
    let mut login_outcome = None;
    for attempt in 0..3 {
        match tokio::time::timeout(
            Duration::from_secs(20),
            transport.login(
                &credentials.username,
                secrecy::ExposeSecret::expose_secret(&credentials.password),
            ),
        )
        .await
        {
            Ok(Ok(())) => {
                login_outcome = Some(Ok(()));
                break;
            }
            Ok(Err(err)) => {
                login_outcome = Some(Err(format!("{err}")));
            }
            Err(_) => {
                login_outcome = Some(Err(String::from("timeout")));
            }
        }
        println!("ROS6 winbox login attempt {attempt} failed, retrying");
        match M2Transport::connect(&address).await {
            Ok(t) => transport = t,
            Err(err) => {
                println!("ROS6 winbox reconnect failed: {err}");
                return;
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    match login_outcome {
        Some(Ok(())) => {
            println!(
                "ROS6 winbox authenticated encrypted={}",
                transport.is_encrypted()
            );
        }
        Some(Err(err)) => {
            println!("ROS6 winbox login failed: {err}");
            return;
        }
        None => {
            println!("ROS6 winbox login not attempted");
            return;
        }
    }
    let m2_catalog = std::sync::Arc::new(Mutex::new(M2Catalog::with_known_handlers()));
    let jg_catalog = std::sync::Arc::new(Mutex::new(JgCatalog::new()));
    let multiplexer: M2Multiplexer = transport.into_multiplexer(m2_catalog, jg_catalog);
    match tokio::time::timeout(Duration::from_secs(240), multiplexer.refresh_jg_catalog()).await {
        Ok(Ok(report)) => {
            let catalog = multiplexer.jg_catalog();
            println!(
                "ROS6 catalog report entries={} paths={}",
                report.entries,
                catalog.paths().len()
            );
            for path in catalog.paths() {
                let lp = path.to_ascii_lowercase();
                if lp.contains("queue")
                    || lp.contains("wireguard")
                    || lp.contains("package")
                    || lp.contains("routerboard")
                    || lp.contains("/log")
                    || lp.contains("cap")
                    || lp.contains("radio")
                {
                    let e = catalog.get(&path).unwrap();
                    println!(
                        "ROS6 cand {path} handler={:?} hierarchy={:?}",
                        e.sys_to, e.hierarchy
                    );
                }
            }
            for query in [
                "/system/resource",
                "/interface",
                "/ip/address",
                "/ip/route",
                "/ip/firewall/filter",
                "/ip/dhcp-server/lease",
                "/queue/simple",
                "/simple/queue",
                "/queue/tree",
                "/system/package",
                "/system/routerboard",
                "/log",
                "/file",
                "/interface/wifi/capsman",
                "/interface/wireless",
                "/caps-man/manager",
                "/routing/bgp/peer",
                "/routing/bgp/session",
            ] {
                let inv = rustbox_protocol::domain::inventory(&multiplexer, &[query]);
                println!(
                    "ROS6 inventory {query} supported={} handler={:?}",
                    inv[0].supported, inv[0].handler
                );
            }
            match rustbox_protocol::domain::list_domain_records(
                &multiplexer,
                &rustbox_protocol::domain::ReadQuery::new("/system/resource"),
            )
            .await
            {
                Ok(r) => println!(
                    "ROS6 resource records={} status={:?} sample={:?}",
                    r.records.len(),
                    r.status,
                    r.records.first().map(|rec| rec.attributes.clone())
                ),
                Err(err) => println!("ROS6 resource list_error={err}"),
            }
            match rustbox_protocol::domain::list_domain_records(
                &multiplexer,
                &rustbox_protocol::domain::ReadQuery::new("/interface"),
            )
            .await
            {
                Ok(r) => println!(
                    "ROS6 interfaces records={} status={:?} types={:?}",
                    r.records.len(),
                    r.status,
                    r.records
                        .iter()
                        .map(|rec| rec.value("type"))
                        .collect::<Vec<_>>()
                ),
                Err(err) => println!("ROS6 interfaces list_error={err}"),
            }
            // Queue candidate schemas + listings (simple vs generic).
            for label in ["/simple/queue", "/queue-list/simple/queue", "/queue"] {
                match catalog.get_exact(label) {
                    Some(e) => {
                        let mut names: Vec<String> =
                            e.fields.values().map(|d| d.name.clone()).collect();
                        names.sort();
                        println!(
                            "ROS6 schema {label} handler={:?} hierarchy={:?} fields={names:?}",
                            e.sys_to, e.hierarchy
                        );
                    }
                    None => println!("ROS6 schema {label} MISSING"),
                }
            }
            for path in [
                "/simple/queue",
                "/queue-list/simple/queue",
                "/ip/address",
                "/ip/route",
                "/system/routerboard",
                "/ip/dhcp-server/lease",
            ] {
                match rustbox_protocol::domain::list_domain_records(
                    &multiplexer,
                    &rustbox_protocol::domain::ReadQuery::new(path),
                )
                .await
                {
                    Ok(r) => println!(
                        "ROS6 list {path} handler={:?} records={} status={:?}",
                        r.handler,
                        r.records.len(),
                        r.status
                    ),
                    Err(err) => println!("ROS6 list {path} error={err}"),
                }
            }
            for path in catalog.paths() {
                let lp = path.to_ascii_lowercase();
                if lp.contains("dhcp") || lp.contains("bgp") {
                    let e = catalog.get(&path).unwrap();
                    println!(
                        "ROS6 cand2 {path} handler={:?} hierarchy={:?}",
                        e.sys_to, e.hierarchy
                    );
                }
            }
            // M24 remaining-coverage probes: DNS, bridge ports,
            // IPv6, OSPF, legacy CAPsMAN.
            for path in catalog.paths() {
                let lp = path.to_ascii_lowercase();
                if lp.contains("dns")
                    || lp.contains("bridge")
                    || lp.contains("ipv6")
                    || lp.contains("ospf")
                    || lp.contains("caps")
                {
                    let e = catalog.get(&path).unwrap();
                    println!(
                        "ROS6 cand3 {path} handler={:?} hierarchy={:?}",
                        e.sys_to, e.hierarchy
                    );
                }
            }
            for query in [
                "/dns/static/entry",
                "/interface/bridge/port",
                "/ipv6/address",
                "/ipv6/neighbor",
                "/ipv6/route",
                "/routing/ospf/instance",
                "/routing/ospf/area",
                "/routing/ospf/neighbor",
                "/caps-man/manager",
                "/caps-man/radio",
                "/caps-man/provisioning",
                "/caps-man/registration-table",
                "/interface/wireless",
            ] {
                let inv = rustbox_protocol::domain::inventory(&multiplexer, &[query]);
                println!(
                    "ROS6 inventory2 {query} supported={} handler={:?}",
                    inv[0].supported, inv[0].handler
                );
                match rustbox_protocol::domain::list_domain_records(
                    &multiplexer,
                    &rustbox_protocol::domain::ReadQuery::new(query),
                )
                .await
                {
                    Ok(r) => println!(
                        "ROS6 list2 {query} handler={:?} records={} status={:?}",
                        r.handler,
                        r.records.len(),
                        r.status
                    ),
                    Err(err) => println!("ROS6 list2 {query} error={err}"),
                }
            }
        }
        Ok(Err(err)) => println!("ROS6 catalog refresh failed: {err}"),
        Err(_) => println!("ROS6 catalog refresh timed out"),
    }
    // API transport independent probe.
    if let Some(api) = connect_api_try(&api_address()).await {
        println!("ROS6 api connected");
        for (label, words) in [
            (
                "resource",
                vec![
                    b"/system/resource/print".to_vec(),
                    b"=.proplist=version,architecture,board-name,uptime".to_vec(),
                ],
            ),
            (
                "interface",
                vec![
                    b"/interface/print".to_vec(),
                    b"=.proplist=.id,name,type,mac-address".to_vec(),
                ],
            ),
            (
                "queue-simple",
                vec![
                    b"/queue/simple/print".to_vec(),
                    b"=.proplist=.id,name,target,max-limit,disabled".to_vec(),
                ],
            ),
            (
                "package",
                vec![
                    b"/system/package/print".to_vec(),
                    b"=.proplist=.id,name,version".to_vec(),
                ],
            ),
            (
                "log",
                vec![
                    b"/log/print".to_vec(),
                    b"=.proplist=time,topics,message".to_vec(),
                ],
            ),
            (
                "file",
                vec![
                    b"/file/print".to_vec(),
                    b"=.proplist=.id,name,type,size".to_vec(),
                ],
            ),
            (
                "dns-static",
                vec![
                    b"/ip/dns/static/print".to_vec(),
                    b"=.proplist=.id,name,address".to_vec(),
                ],
            ),
            (
                "bridge-port",
                vec![
                    b"/interface/bridge/port/print".to_vec(),
                    b"=.proplist=.id,interface,bridge".to_vec(),
                ],
            ),
            (
                "ipv6-address",
                vec![
                    b"/ipv6/address/print".to_vec(),
                    b"=.proplist=.id,address,interface".to_vec(),
                ],
            ),
            (
                "ospf-instance",
                vec![
                    b"/routing/ospf/instance/print".to_vec(),
                    b"=.proplist=.id,name,router-id".to_vec(),
                ],
            ),
            (
                "capsman-manager",
                vec![
                    b"/caps-man/manager/print".to_vec(),
                    b"=.proplist=enabled".to_vec(),
                ],
            ),
        ] {
            match collect(&api, words).await {
                Ok(rows) => println!(
                    "ROS6 api {label} records={} first={:?}",
                    rows.len(),
                    rows.first()
                ),
                Err(err) => println!("ROS6 api {label} error={err}"),
            }
        }
    } else {
        println!("ROS6 api connect failed");
    }
}

async fn connect_api(address: &str) -> RouterOsSession {
    connect_api_try(address)
        .await
        .unwrap_or_else(|| panic!("API login to {address}"))
}

/// API login with bounded retries; `None` when the lab API port is
/// unreachable so print-only probes can record the limitation and
/// continue instead of aborting the whole test.
async fn connect_api_try(address: &str) -> Option<RouterOsSession> {
    let (host, port) = address.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    for attempt in 0..3 {
        match RouterOsSession::connect(host, port, credentials()).await {
            Ok(session) => return Some(session),
            Err(err) => {
                println!("API login attempt {attempt} to {address} failed: {err}");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
    None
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

    let mut variants: Vec<(String, u8, Option<String>, Option<u8>)> = Vec::new();
    for command in [1u8, 2, 7] {
        for name in [None, Some(String::new()), Some(String::from("*.jg"))] {
            variants.push((format!("cmd={command} name={name:?}"), command, name, None));
        }
    }
    for command in [1u8, 2, 7] {
        for name in [None, Some(String::new()), Some(String::from("*.jg"))] {
            variants.push((
                format!("cmd={command} sid=1 name={name:?}"),
                command,
                name,
                Some(1),
            ));
        }
    }
    for name in [
        "roteros.jg",
        "system.jg",
        "routing.jg",
        "wifi.jg",
        "security.jg",
        "interface.jg",
        "dhcp.jg",
    ] {
        variants.push((format!("OPEN {name}"), 3, Some(name.to_string()), None));
    }
    for (label, command, name) in [
        ("OPEN7 interface.jg", 7u8, "interface.jg"),
        ("OPEN7 dhcp.jg", 7, "dhcp.jg"),
        ("OPEN3 interface", 3, "interface"),
        ("OPEN3 /var/pckg/interface.jg", 3, "/var/pckg/interface.jg"),
        ("OPEN3 *.jg", 3, "*.jg"),
    ] {
        variants.push((label.to_string(), command, Some(name.to_string()), None));
    }

    for (label, command, name, session_id) in variants {
        let mut message = M2Message::new();
        message
            .push(M2Key::SYS_TO, M2Value::U32Array(vec![2, 2]))
            .push(M2Key::SYS_FROM, M2Value::U32Array(vec![0, 0]))
            .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
            .push(M2Key::SYS_CMD, M2Value::U8(command));
        if let Some(session_id) = session_id {
            message.push(M2Key::SESSION_ID, M2Value::U8(session_id));
        }
        if let Some(name) = &name {
            message.push(M2Key::new(0x00, 1), M2Value::Str(name.clone()));
        }

        let Ok(mut stream) = multiplexer.execute_raw(message).await else {
            println!("[mproxy {label}] no multiplexer");
            continue;
        };
        let mut records = 0usize;
        loop {
            match tokio::time::timeout(Duration::from_secs(4), stream.next()).await {
                Ok(Some(ApiReply::Record(row))) => {
                    records += 1;
                    let summary: Vec<String> = row
                        .iter()
                        .map(|(key, value)| {
                            let preview: String = value.chars().take(60).collect();
                            if value.chars().count() > 60 {
                                format!("{key}={preview}...({} bytes)", value.len())
                            } else {
                                format!("{key}={preview}")
                            }
                        })
                        .collect();
                    println!("[mproxy {label}] record {summary:?}");
                    if records >= 8 {
                        let _ = stream.cancel().await;
                        break;
                    }
                }
                Ok(Some(ApiReply::Done { .. })) | Ok(None) => {
                    println!("[mproxy {label}] done ({records} records)");
                    break;
                }
                Ok(Some(ApiReply::Error(err))) => {
                    println!("[mproxy {label}] error {err}");
                    break;
                }
                Err(_) => {
                    println!("[mproxy {label}] timeout");
                    let _ = stream.cancel().await;
                    break;
                }
            }
        }
    }
}

#[tokio::test]
#[ignore = "requires local QEMU CHR lab from scripts/chr-lab.sh"]
async fn winbox_mproxy_list_probe() {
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
    let trace = multiplexer.trace_handle();
    trace.set_enabled(true);

    match tokio::time::timeout(Duration::from_secs(20), multiplexer.jg_plugin_list()).await {
        Ok(Ok(plugins)) => {
            println!("mproxy plugins: {}", plugins.len());
            for plugin in plugins.iter().take(10) {
                println!("  {} -> {}", plugin.name, plugin.unique);
            }
        }
        Ok(Err(err)) => println!("mproxy list error: {err}"),
        Err(_) => println!("mproxy list timeout"),
    }
    if let Ok(plugins) = multiplexer.jg_plugin_list().await {
        for plugin in plugins.iter().take(2) {
            for candidate in [&plugin.unique, &plugin.name] {
                match tokio::time::timeout(
                    Duration::from_secs(20),
                    multiplexer.jg_bundle_raw(candidate),
                )
                .await
                {
                    Ok(Ok(raw)) => {
                        println!("bundle via {candidate} bytes: {}", raw.len());
                        println!("bundle magic: {:02X?}", &raw[..raw.len().min(16)]);
                        let _ = std::fs::write(format!("/tmp/jg_{candidate}.gz"), &raw);
                    }
                    Ok(Err(err)) => println!("bundle via {candidate} error: {err}"),
                    Err(_) => println!("bundle via {candidate} timeout"),
                }
            }
        }
        if let Some(plugin) = plugins.first() {
            match tokio::time::timeout(
                Duration::from_secs(20),
                multiplexer.jg_bundle_raw(&plugin.unique),
            )
            .await
            {
                Ok(Ok(raw)) => {
                    println!("bundle {} bytes: {}", plugin.name, raw.len());
                    println!("bundle header: {:02X?}", &raw[..raw.len().min(16)]);
                    match rustbox_protocol::m2_session::decode_jg_bundle(&raw) {
                        Ok(entries) => println!("bundle entries: {}", entries.len()),
                        Err(err) => println!("bundle decode error: {err}"),
                    }
                }
                Ok(Err(err)) => println!("bundle error: {err}"),
                Err(_) => println!("bundle timeout"),
            }
        }
    }
    match tokio::time::timeout(Duration::from_secs(20), multiplexer.jg_plugin_list_raw()).await {
        Ok(Ok(raw)) => {
            println!("mproxy list bytes: {}", raw.len());
            let preview: String = String::from_utf8_lossy(&raw).chars().take(800).collect();
            println!("mproxy list preview: {preview}");
        }
        Ok(Err(err)) => println!("mproxy raw error: {err}"),
        Err(_) => println!("mproxy raw timeout"),
    }
    for line in trace.lines() {
        println!("trace: {line}");
    }
}

#[tokio::test]
#[ignore = "requires local QEMU CHR lab from scripts/chr-lab.sh"]
async fn winbox_handler_inventory_probe() {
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

    for attempt in 0..4 {
        let report =
            tokio::time::timeout(Duration::from_secs(240), multiplexer.refresh_jg_catalog())
                .await
                .expect("catalog timeout")
                .expect("catalog error");
        if multiplexer
            .jg_catalog()
            .resolve("/interface/print")
            .is_some()
        {
            println!("inventory: catalog attempt {attempt} -> {report:?}");
            break;
        }
        println!("inventory: attempt {attempt} incomplete -> {report:?}");
    }
    let catalog = multiplexer.jg_catalog();

    for path in catalog
        .paths()
        .into_iter()
        .filter(|path| path.starts_with("/interface"))
        .take(12)
    {
        let Some(entry) = catalog.get(&path) else {
            continue;
        };
        let mut message = M2Message::new();
        message
            .push(M2Key::SYS_TO, M2Value::U32Array(entry.sys_to.clone()))
            .push(M2Key::SYS_FROM, M2Value::U32Array(vec![0, 0]))
            .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
            .push(
                M2Key::SYS_CMD,
                M2Value::U32(rustbox_protocol::m2_session::M2_CMD_GETALL),
            )
            .push(
                M2Key::new(0xFE, rustbox_protocol::m2_session::M2_RECORD_FLAGS_KEY),
                M2Value::U32(rustbox_protocol::m2_session::M2_GETALL_FLAGS),
            );
        let Ok(mut probe) = multiplexer.execute_raw(message).await else {
            continue;
        };
        let mut rows = 0usize;
        let outcome = loop {
            match tokio::time::timeout(Duration::from_secs(6), probe.next()).await {
                Ok(Some(ApiReply::Record(_))) => rows += 1,
                Ok(Some(ApiReply::Done { .. })) | Ok(None) => break String::from("done"),
                Ok(Some(ApiReply::Error(err))) => break format!("error {err}"),
                Err(_) => {
                    let _ = probe.cancel().await;
                    break String::from("timeout");
                }
            }
        };
        println!("inventory: {path} {:?} rows={rows} {outcome}", entry.sys_to);
    }
}

/// mepty flow control: terminal output larger than the server's ~8 KiB
/// buffer only completes when the client ACKs received bytes cumulatively
/// (`key_3`, no `key_2`). A sentinel-wrapped 16 KiB payload proves the ACK
/// path: without ACKs the server pauses and `terminal_exec` would time out.
#[tokio::test]
#[ignore = "requires local QEMU CHR lab from scripts/chr-lab.sh"]
async fn winbox_mepty_large_output_ack_probe() {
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

    let multiplexer = transport.into_multiplexer(
        std::sync::Arc::new(Mutex::new(M2Catalog::new())),
        std::sync::Arc::new(Mutex::new(JgCatalog::new())),
    );

    let payload = "x".repeat(16 * 1024);
    let script =
        format!(":put (\"<<<RB_BE\" . \"GIN>>>\" . \"{payload}\" . \"<<<RB_E\" . \"ND>>>\")");
    let output = tokio::time::timeout(Duration::from_secs(60), multiplexer.terminal_exec(&script))
        .await
        .expect("mepty large-output exec timed out")
        .expect("mepty large-output exec failed");
    println!("mepty: large-output bytes = {}", output.len());
    assert!(
        output.len() >= 16 * 1024,
        "large mepty output truncated: {} bytes",
        output.len()
    );
    assert_eq!(multiplexer.fallback_count(), 0);
}

/// Direct `execute_raw` getall diagnostic (separate from the primary
/// multiplexer test): tries handler/command variants against the
/// interface handlers and dumps the wire trace so response shape
/// (record array vs user fields vs trap vs empty terminal) is visible.
#[tokio::test]
#[ignore = "requires local QEMU CHR lab from scripts/chr-lab.sh"]
async fn winbox_direct_getall_diagnostic() {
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

    // First-message getall: exactly the tik4net PoC sequence
    // (EC-SRP5 auth, then immediately NativeGetAll — no init exchange,
    // no mproxy session beforehand).
    {
        let mut msg = M2Message::new();
        msg.push(M2Key::SYS_TO, M2Value::U32Array(vec![20, 0]))
            .push(M2Key::SYS_FROM, M2Value::U32Array(vec![0, 8]))
            .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
            .push(M2Key::SYS_REQID, M2Value::U8(1))
            .push(M2Key::SYS_CMD, M2Value::U32(0x00FE_0004))
            .push(
                M2Key::new(0xFE, rustbox_protocol::m2_session::M2_RECORD_FLAGS_KEY),
                M2Value::U32(rustbox_protocol::m2_session::M2_GETALL_FLAGS),
            );
        let hex: String = msg.encode().iter().map(|b| format!("{b:02X}")).collect();
        println!("direct[first-msg getall]: TX {hex}");
        transport
            .send_message(&msg)
            .await
            .expect("first getall send");
        match tokio::time::timeout(Duration::from_secs(10), transport.recv_message()).await {
            Ok(Ok(Some(reply))) => {
                let arrays: Vec<usize> = reply
                    .entries()
                    .iter()
                    .filter_map(|e| match &e.value {
                        M2Value::MessageArray(items) => Some(items.len()),
                        _ => None,
                    })
                    .collect();
                println!(
                    "direct[first-msg getall]: status={:?} entries={} recordArrays={arrays:?}",
                    reply.get_u32(M2Key::SYS_STATUS),
                    reply.entries().len()
                );
                for entry in reply.entries() {
                    if let M2Value::MessageArray(items) = &entry.value {
                        for item in items.iter().take(1) {
                            println!(
                                "direct[first-msg getall]: record entries={}",
                                item.entries().len()
                            );
                            for f in item.entries() {
                                println!(
                                    "direct[first-msg getall]: field ns={} key={} (0x{:x}) type={}",
                                    f.key.namespace,
                                    f.key.key,
                                    f.key.key,
                                    match &f.value {
                                        M2Value::Bool(_) => "bool",
                                        M2Value::U32(_) => "u32",
                                        M2Value::U8(_) => "u8",
                                        M2Value::U64(_) => "u64",
                                        M2Value::Str(_) => "str",
                                        M2Value::Raw(_) => "raw",
                                        M2Value::Message(_) => "msg",
                                        M2Value::U32Array(_) => "u32arr",
                                        M2Value::StrArray(_) => "strarr",
                                        M2Value::MessageArray(_) => "msgarr",
                                        M2Value::BoolArray(_) => "boolarr",
                                        M2Value::U64Array(_) => "u64arr",
                                        M2Value::Addr6Array(_) => "addr6arr",
                                        M2Value::RawArray(_) => "rawarr",
                                    }
                                );
                            }
                        }
                    }
                }
            }
            _ => println!("direct[first-msg getall]: no reply"),
        }
    }

    // Python-reference attach: [13,4] cmd7 with SYS_REQID=0 before any
    // other request; inspect the allocated source id in the reply.
    let mut allocated_src = 8u32;
    {
        let mut init = M2Message::new();
        init.push(M2Key::SYS_TO, M2Value::U32Array(vec![13, 4]))
            .push(M2Key::SYS_FROM, M2Value::U32Array(vec![0, 8]))
            .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
            .push(M2Key::SYS_REQID, M2Value::U8(0))
            .push(M2Key::SYS_CMD, M2Value::U8(7));
        transport.send_message(&init).await.expect("init send");
        match tokio::time::timeout(Duration::from_secs(10), transport.recv_message()).await {
            Ok(Ok(Some(reply))) => {
                println!(
                    "direct[init reqid0 FROM8]: TO={:?} FROM={:?} entries={}",
                    reply.get(M2Key::SYS_TO),
                    reply.get(M2Key::SYS_FROM),
                    reply.entries().len()
                );
                if let Some(M2Value::U32Array(to)) = reply.get(M2Key::SYS_TO) {
                    if let Some(src) = to.get(1) {
                        allocated_src = *src;
                    }
                }
            }
            _other => println!("direct[init reqid0 FROM8]: no reply"),
        }
        // Getall from the allocated source.
        let mut msg = M2Message::new();
        msg.push(M2Key::SYS_TO, M2Value::U32Array(vec![20, 0]))
            .push(M2Key::SYS_FROM, M2Value::U32Array(vec![0, allocated_src]))
            .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
            .push(M2Key::SYS_REQID, M2Value::U32(1))
            .push(M2Key::SYS_CMD, M2Value::U32(0x00FE_0004))
            .push(
                M2Key::new(0xFE, rustbox_protocol::m2_session::M2_RECORD_FLAGS_KEY),
                M2Value::U32(rustbox_protocol::m2_session::M2_GETALL_FLAGS),
            );
        transport.send_message(&msg).await.expect("manual send");
        match tokio::time::timeout(Duration::from_secs(10), transport.recv_message()).await {
            Ok(Ok(Some(reply))) => {
                println!(
                    "direct[getall FROM=allocated({allocated_src})]: status={:?} entries={}",
                    reply.get_u32(M2Key::SYS_STATUS),
                    reply.entries().len()
                );
            }
            _ => println!("direct[getall FROM=allocated]: no reply"),
        }
        // Discriminator: singleton get on the board-info handler [24,2]
        // (C# GetSingleton = 0xFE000D + flags). If this also returns
        // NotPermitted, the generic-CRUD shape itself is rejected here.
        for (label, sys_to, cmd, flags) in [
            (
                "manual [24,2] GETSINGLETON",
                vec![24, 2],
                0x00FE_000Du32,
                0x1000_0005u32,
            ),
            (
                "manual [20,0] GETALL fullflags",
                vec![20, 0],
                0x00FE_0004,
                0x1004_000Fu32,
            ),
            (
                "manual [44,119] GETALL",
                vec![44, 119],
                0x00FE_0004,
                0x1000_0005,
            ),
        ] {
            let mut msg = M2Message::new();
            msg.push(M2Key::SYS_TO, M2Value::U32Array(sys_to.clone()))
                .push(M2Key::SYS_FROM, M2Value::U32Array(vec![0, allocated_src]))
                .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
                .push(M2Key::SYS_REQID, M2Value::U32(1))
                .push(M2Key::SYS_CMD, M2Value::U32(cmd))
                .push(
                    M2Key::new(0xFE, rustbox_protocol::m2_session::M2_RECORD_FLAGS_KEY),
                    M2Value::U32(flags),
                );
            transport.send_message(&msg).await.expect("manual send");
            match tokio::time::timeout(Duration::from_secs(10), transport.recv_message()).await {
                Ok(Ok(Some(reply))) => {
                    let arr = reply
                        .entries()
                        .iter()
                        .filter(|e| matches!(e.value, M2Value::MessageArray(_)))
                        .count();
                    println!(
                        "direct[{label}]: status={:?} entries={} recordArrays={arr}",
                        reply.get_u32(M2Key::SYS_STATUS),
                        reply.entries().len()
                    );
                }
                _ => println!("direct[{label}]: no reply"),
            }
        }
        // Remaining shape variants: FROM shapes, field order, TO=[20],
        // SYS_CMD U8(4) with flags.
        let variants: Vec<(&str, M2Message)> = {
            let mut v: Vec<(&str, M2Message)> = Vec::new();
            let mk = |from: Vec<u32>, cmd_first: bool, to: Vec<u32>, cmd: M2Value| {
                let mut m = M2Message::new();
                m.push(M2Key::SYS_TO, M2Value::U32Array(to));
                if cmd_first {
                    m.push(M2Key::SYS_CMD, cmd.clone());
                }
                m.push(M2Key::SYS_FROM, M2Value::U32Array(from))
                    .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
                    .push(M2Key::SYS_REQID, M2Value::U32(1));
                if !cmd_first {
                    m.push(M2Key::SYS_CMD, cmd);
                }
                m.push(
                    M2Key::new(0xFE, rustbox_protocol::m2_session::M2_RECORD_FLAGS_KEY),
                    M2Value::U32(rustbox_protocol::m2_session::M2_GETALL_FLAGS),
                );
                m
            };
            v.push((
                "manual FROM=[] REQID-U32",
                mk(vec![], false, vec![20, 0], M2Value::U32(0x00FE_0004)),
            ));
            v.push((
                "manual FROM=[0] REQID-U32",
                mk(vec![0], false, vec![20, 0], M2Value::U32(0x00FE_0004)),
            ));
            v.push((
                "manual CMD-first FROM8",
                mk(vec![0, 8], true, vec![20, 0], M2Value::U32(0x00FE_0004)),
            ));
            v.push((
                "manual TO=[20] GETALL",
                mk(vec![0, 8], false, vec![20], M2Value::U32(0x00FE_0004)),
            ));
            v.push((
                "manual cmdU8(4)+flags",
                mk(vec![0, 8], false, vec![20, 0], M2Value::U8(4)),
            ));
            v
        };
        for (label, msg) in variants {
            transport.send_message(&msg).await.expect("manual send");
            match tokio::time::timeout(Duration::from_secs(10), transport.recv_message()).await {
                Ok(Ok(Some(reply))) => {
                    println!(
                        "direct[{label}]: status={:?} entries={}",
                        reply.get_u32(M2Key::SYS_STATUS),
                        reply.entries().len()
                    );
                    for entry in reply.entries() {
                        if let M2Value::MessageArray(items) = &entry.value {
                            println!("direct[{label}]: record-array {} items", items.len());
                        }
                    }
                }
                _ => println!("direct[{label}]: no reply"),
            }
        }
    }

    // Manual transport-level getall variants (no execute_raw reqid
    // appending): source id and REQID width matrix.
    for (label, from_src, reqid) in [
        ("manual FROM8 REQID-U32", 8u32, M2Value::U32(1)),
        ("manual FROM0 REQID-U32", 0u32, M2Value::U32(2)),
        ("manual FROM8 REQID-U8", 8u32, M2Value::U8(3)),
    ] {
        let mut msg = M2Message::new();
        msg.push(M2Key::SYS_TO, M2Value::U32Array(vec![20, 0]))
            .push(M2Key::SYS_FROM, M2Value::U32Array(vec![0, from_src]))
            .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
            .push(M2Key::SYS_REQID, reqid)
            .push(M2Key::SYS_CMD, M2Value::U32(0x00FE_0004))
            .push(
                M2Key::new(0xFE, rustbox_protocol::m2_session::M2_RECORD_FLAGS_KEY),
                M2Value::U32(rustbox_protocol::m2_session::M2_GETALL_FLAGS),
            );
        transport.send_message(&msg).await.expect("manual send");
        match tokio::time::timeout(Duration::from_secs(10), transport.recv_message()).await {
            Ok(Ok(Some(reply))) => {
                let status = reply.get_u32(M2Key::SYS_STATUS);
                let records = reply
                    .get(M2Key::new(0xFE, 0x0002))
                    .map(|v| format!("{v:?}"))
                    .unwrap_or_default();
                println!(
                    "direct[{label}]: status={status:#010x?} entries={} records={}",
                    reply.entries().len(),
                    &records[..records.len().min(120)]
                );
                for entry in reply.entries() {
                    match &entry.value {
                        M2Value::MessageArray(items) => {
                            println!("direct[{label}]: record-array {} items", items.len())
                        }
                        M2Value::Message(_) => println!("direct[{label}]: embedded msg"),
                        _ => {}
                    }
                }
            }
            _ => println!("direct[{label}]: no reply"),
        }
    }

    // More manual variants: SYS_REQUEST absent/false, MaxObjs present.
    for (label, build) in [
        ("manual no SYS_REQUEST", 0u8),
        ("manual SYS_REQUEST=false", 1u8),
        ("manual with MaxObjs=100", 2u8),
    ] {
        let mut msg = M2Message::new();
        msg.push(M2Key::SYS_TO, M2Value::U32Array(vec![20, 0]))
            .push(M2Key::SYS_FROM, M2Value::U32Array(vec![0, 8]))
            .push(M2Key::SYS_REQID, M2Value::U32(9))
            .push(M2Key::SYS_CMD, M2Value::U32(0x00FE_0004))
            .push(
                M2Key::new(0xFE, rustbox_protocol::m2_session::M2_RECORD_FLAGS_KEY),
                M2Value::U32(rustbox_protocol::m2_session::M2_GETALL_FLAGS),
            );
        match build {
            0 => {}
            1 => {
                msg.push(M2Key::SYS_REQUEST, M2Value::Bool(false));
            }
            _ => {
                msg.push(M2Key::new(0xFE, 0x0018), M2Value::U32(100));
                msg.push(M2Key::SYS_REQUEST, M2Value::Bool(true));
            }
        }
        transport.send_message(&msg).await.expect("manual send");
        match tokio::time::timeout(Duration::from_secs(10), transport.recv_message()).await {
            Ok(Ok(Some(reply))) => {
                println!(
                    "direct[{label}]: status={:?} entries={}",
                    reply.get_u32(M2Key::SYS_STATUS),
                    reply.entries().len()
                );
            }
            _ => println!("direct[{label}]: no reply"),
        }
    }

    // Data-layer login hypothesis (tik4net PoC): after EC-SRP5, the
    // legacy-style login on [13,4] (cmd=4 salt, cmd=1 MD5 login) bound
    // to an mproxy session may establish the permission context that
    // generic CRUD requires. Single-variable test: everything else
    // about the getall request stays byte-identical to the control.
    {
        let password = secrecy::ExposeSecret::expose_secret(&credentials.password).to_string();
        let from8 = M2Value::U32Array(vec![0, 8]);
        let session_field = |id: u32| {
            if id <= 255 {
                M2Value::U8(id as u8)
            } else {
                M2Value::U32(id)
            }
        };
        // Step 1: mproxy session via open "list".
        let mut list_msg = M2Message::new();
        list_msg
            .push(M2Key::SYS_TO, M2Value::U32Array(vec![2, 2]))
            .push(M2Key::SYS_FROM, from8.clone())
            .push(M2Key::SYS_CMD, M2Value::U32(7))
            .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
            .push(M2Key::SYS_REQID, M2Value::U8(1))
            .push(M2Key::new(0x00, 1), M2Value::Str(String::from("list")));
        transport.send_message(&list_msg).await.expect("list send");
        let list_resp = tokio::time::timeout(Duration::from_secs(10), transport.recv_message())
            .await
            .expect("list recv timeout")
            .expect("list recv")
            .expect("list reply");
        let session_id = list_resp.get_u32(M2Key::SESSION_ID);
        println!("direct[data-login]: mproxy session={session_id:?}");
        if let Some(sid) = session_id {
            // Step 2: setup cmd=5 (fire and forget).
            let mut setup = M2Message::new();
            setup
                .push(M2Key::SYS_TO, M2Value::U32Array(vec![2, 2]))
                .push(M2Key::SYS_FROM, from8.clone())
                .push(M2Key::SYS_CMD, M2Value::U32(5))
                .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
                .push(M2Key::SYS_REQID, M2Value::U8(2))
                .push(M2Key::SESSION_ID, session_field(sid));
            transport.send_message(&setup).await.expect("setup send");
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ =
                tokio::time::timeout(Duration::from_millis(500), transport.recv_message()).await;

            // Step 3: salt from [13,4] cmd=4.
            let mut salt_msg = M2Message::new();
            salt_msg
                .push(M2Key::SYS_TO, M2Value::U32Array(vec![13, 4]))
                .push(M2Key::SYS_FROM, from8.clone())
                .push(M2Key::SYS_CMD, M2Value::U32(4))
                .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
                .push(M2Key::SYS_REQID, M2Value::U8(3))
                .push(M2Key::SESSION_ID, session_field(sid));
            transport.send_message(&salt_msg).await.expect("salt send");
            let salt_resp = tokio::time::timeout(Duration::from_secs(10), transport.recv_message())
                .await
                .expect("salt recv timeout")
                .expect("salt recv")
                .expect("salt reply");
            let salt: Option<Vec<u8>> = match salt_resp.get(M2Key::new(0x00, 9)) {
                Some(M2Value::Raw(bytes)) => Some(bytes.clone()),
                Some(M2Value::Str(s)) => Some(s.clone().into_bytes()),
                other => {
                    println!("direct[data-login]: no salt field ({other:?})");
                    None
                }
            };
            if let Some(salt) = salt {
                println!("direct[data-login]: salt {} bytes", salt.len());
                let digest = rustbox_protocol::login::md5_response(&salt, password.as_bytes());
                let mut hash = vec![0u8];
                hash.extend_from_slice(&digest);
                // Step 4: login cmd=1.
                let mut login = M2Message::new();
                login
                    .push(M2Key::SYS_TO, M2Value::U32Array(vec![13, 4]))
                    .push(M2Key::SYS_FROM, from8.clone())
                    .push(M2Key::SYS_CMD, M2Value::U32(1))
                    .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
                    .push(M2Key::SYS_REQID, M2Value::U8(4))
                    .push(M2Key::SESSION_ID, session_field(sid))
                    .push(
                        M2Key::new(0x00, 1),
                        M2Value::Str(credentials.username.clone()),
                    )
                    .push(M2Key::new(0x00, 9), M2Value::Raw(salt.clone()))
                    .push(M2Key::new(0x00, 10), M2Value::Raw(hash));
                transport.send_message(&login).await.expect("login send");
                match tokio::time::timeout(Duration::from_secs(10), transport.recv_message()).await
                {
                    Ok(Ok(Some(reply))) => {
                        println!(
                            "direct[data-login]: login status={:?} entries={}",
                            reply.get_u32(M2Key::SYS_STATUS),
                            reply.entries().len()
                        );
                        for entry in reply.entries() {
                            println!(
                                "direct[data-login]: login field {:?} = {:?}",
                                entry.key,
                                match &entry.value {
                                    M2Value::Str(s) => s.clone(),
                                    M2Value::Raw(b) => format!("raw<{} bytes>", b.len()),
                                    other => format!("{other:?}"),
                                }
                            );
                        }
                    }
                    _ => println!("direct[data-login]: login no reply"),
                }
                // Step 5: getall [20,0] — identical shape to the manual
                // control that was refused before data-layer login.
                let mut msg = M2Message::new();
                msg.push(M2Key::SYS_TO, M2Value::U32Array(vec![20, 0]))
                    .push(M2Key::SYS_FROM, from8.clone())
                    .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
                    .push(M2Key::SYS_REQID, M2Value::U8(5))
                    .push(M2Key::SYS_CMD, M2Value::U32(0x00FE_0004))
                    .push(
                        M2Key::new(0xFE, rustbox_protocol::m2_session::M2_RECORD_FLAGS_KEY),
                        M2Value::U32(rustbox_protocol::m2_session::M2_GETALL_FLAGS),
                    );
                transport.send_message(&msg).await.expect("getall send");
                match tokio::time::timeout(Duration::from_secs(10), transport.recv_message()).await
                {
                    Ok(Ok(Some(reply))) => {
                        let arrays: Vec<usize> = reply
                            .entries()
                            .iter()
                            .filter_map(|e| match &e.value {
                                M2Value::MessageArray(items) => Some(items.len()),
                                _ => None,
                            })
                            .collect();
                        println!(
                            "direct[data-login]: getall status={:?} entries={} recordArrays={arrays:?}",
                            reply.get_u32(M2Key::SYS_STATUS),
                            reply.entries().len()
                        );
                        for entry in reply.entries() {
                            if let M2Value::MessageArray(items) = &entry.value {
                                for item in items.iter().take(2) {
                                    println!(
                                        "direct[data-login]: record {:?}",
                                        item.entries().len()
                                    );
                                }
                            }
                        }
                    }
                    _ => println!("direct[data-login]: getall no reply"),
                }
            }
        }
    }

    let multiplexer = transport.into_multiplexer(
        std::sync::Arc::new(Mutex::new(M2Catalog::with_known_handlers())),
        std::sync::Arc::new(Mutex::new(JgCatalog::new())),
    );
    // Dump the roteros bundle for offline JG-structure inspection.
    if let Ok(raw) = multiplexer.jg_bundle_raw("roteros-f712676ed80b.jg").await {
        let _ = std::fs::write("/tmp/jg_roteros.gz", &raw);
        println!("direct: roteros bundle {} bytes", raw.len());
    }
    if let Ok(raw) = multiplexer.jg_bundle_raw("ppp-0e7aacafe7ee.jg").await {
        let _ = std::fs::write("/tmp/jg_ppp.gz", &raw);
        println!("direct: ppp bundle {} bytes", raw.len());
    }
    let trace = multiplexer.trace_handle();
    trace.set_enabled(true);

    async fn probe(
        multiplexer: &M2Multiplexer,
        label: &str,
        sys_to: Vec<u32>,
        cmd_value: M2Value,
        with_flags: bool,
    ) {
        probe_session(multiplexer, label, sys_to, cmd_value, with_flags, None).await;
    }

    async fn probe_session(
        multiplexer: &M2Multiplexer,
        label: &str,
        sys_to: Vec<u32>,
        cmd_value: M2Value,
        with_flags: bool,
        session_id: Option<u8>,
    ) {
        let mut message = M2Message::new();
        message
            .push(M2Key::SYS_TO, M2Value::U32Array(sys_to.clone()))
            .push(M2Key::SYS_FROM, M2Value::U32Array(vec![0, 0]))
            .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
            .push(M2Key::SYS_CMD, cmd_value);
        if let Some(session_id) = session_id {
            message.push(M2Key::SESSION_ID, M2Value::U8(session_id));
        }
        if with_flags {
            message.push(
                M2Key::new(0xFE, rustbox_protocol::m2_session::M2_RECORD_FLAGS_KEY),
                M2Value::U32(rustbox_protocol::m2_session::M2_GETALL_FLAGS),
            );
        }
        let mut stream = multiplexer.execute_raw(message).await.expect("execute_raw");
        let mut rows = 0usize;
        let outcome = loop {
            match tokio::time::timeout(Duration::from_secs(6), stream.next()).await {
                Ok(Some(ApiReply::Record(row))) => {
                    rows += 1;
                    if rows <= 2 {
                        println!("direct[{label}]: record {row:?}");
                    }
                }
                Ok(Some(ApiReply::Done { .. })) | Ok(None) => break String::from("done"),
                Ok(Some(ApiReply::Error(err))) => break format!("error {err}"),
                Err(_) => {
                    let _ = stream.cancel().await;
                    break String::from("timeout");
                }
            }
        };
        println!("direct[{label}]: sys_to={sys_to:?} rows={rows} {outcome}");
    }

    let getall = M2Value::U32(rustbox_protocol::m2_session::M2_CMD_GETALL);
    probe(
        &multiplexer,
        "20,0 GETALL+flags",
        vec![20, 0],
        getall.clone(),
        true,
    )
    .await;
    probe(
        &multiplexer,
        "20,0 GETALL",
        vec![20, 0],
        getall.clone(),
        false,
    )
    .await;
    probe(
        &multiplexer,
        "20,0 cmd7",
        vec![20, 0],
        M2Value::U8(7),
        false,
    )
    .await;
    probe(
        &multiplexer,
        "44,119 cmd7",
        vec![44, 119],
        M2Value::U8(7),
        false,
    )
    .await;
    probe(
        &multiplexer,
        "44,119 GETALL+flags",
        vec![44, 119],
        getall.clone(),
        true,
    )
    .await;
    probe(
        &multiplexer,
        "13,4 cmd7 control",
        vec![13, 4],
        M2Value::U8(7),
        false,
    )
    .await;
    probe(
        &multiplexer,
        "13,4 GETALL+flags control",
        vec![13, 4],
        getall.clone(),
        true,
    )
    .await;
    probe(
        &multiplexer,
        "44,96 GETALL+flags",
        vec![44, 96],
        getall.clone(),
        true,
    )
    .await;
    probe(
        &multiplexer,
        "44,96 cmd7",
        vec![44, 96],
        M2Value::U8(7),
        false,
    )
    .await;
    probe_session(
        &multiplexer,
        "20,0 GETALL+flags sid0",
        vec![20, 0],
        getall.clone(),
        true,
        Some(0),
    )
    .await;

    // Cmd matrix: find any SYS_CMD shape [20,0] accepts (rows>0 or a
    // reply without the 0x00FE0009 status). Controls included.
    for cmd in [1u8, 2, 3, 4, 5, 6, 8] {
        probe(
            &multiplexer,
            &format!("20,0 cmd{cmd} U8"),
            vec![20, 0],
            M2Value::U8(cmd),
            false,
        )
        .await;
    }
    for cmd in [0x00FE_0002u32, 0x00FE_0003, 0x00FE_0005, 0x00FE_0006] {
        probe(
            &multiplexer,
            &format!("20,0 cmd{cmd:#x} U32"),
            vec![20, 0],
            M2Value::U32(cmd),
            false,
        )
        .await;
    }
    probe(
        &multiplexer,
        "44,119 cmd1 U8",
        vec![44, 119],
        M2Value::U8(1),
        false,
    )
    .await;
    probe(
        &multiplexer,
        "44,119 cmd2 U8",
        vec![44, 119],
        M2Value::U8(2),
        false,
    )
    .await;

    async fn probe_kv(
        multiplexer: &M2Multiplexer,
        label: &str,
        sys_to: Vec<u32>,
        cmd_value: M2Value,
        extras: &[(u16, M2Value)],
    ) {
        let mut message = M2Message::new();
        message
            .push(M2Key::SYS_TO, M2Value::U32Array(sys_to.clone()))
            .push(M2Key::SYS_FROM, M2Value::U32Array(vec![0, 0]))
            .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
            .push(M2Key::SYS_CMD, cmd_value);
        for (key_id, value) in extras {
            message.push(M2Key::new(0x00, *key_id), value.clone());
        }
        let mut stream = multiplexer.execute_raw(message).await.expect("execute_raw");
        let mut rows = 0usize;
        let outcome = loop {
            match tokio::time::timeout(Duration::from_secs(6), stream.next()).await {
                Ok(Some(ApiReply::Record(row))) => {
                    rows += 1;
                    if rows <= 2 {
                        println!("direct[{label}]: record {row:?}");
                    }
                }
                Ok(Some(ApiReply::Done { .. })) | Ok(None) => break String::from("done"),
                Ok(Some(ApiReply::Error(err))) => break format!("error {err}"),
                Err(_) => {
                    let _ = stream.cancel().await;
                    break String::from("timeout");
                }
            }
        };
        println!("direct[{label}]: sys_to={sys_to:?} rows={rows} {outcome}");
    }

    let flags = (
        rustbox_protocol::m2_session::M2_RECORD_FLAGS_KEY,
        M2Value::U32(rustbox_protocol::m2_session::M2_GETALL_FLAGS),
    );
    // flags live in session namespace; probe_kv extras are user-ns, so
    // pass flags via session probe instead for the flags variants.
    let _ = flags;
    probe(
        &multiplexer,
        "20,0 cmd3+flags",
        vec![20, 0],
        M2Value::U8(3),
        true,
    )
    .await;
    probe(
        &multiplexer,
        "20,0 cmd2+flags",
        vec![20, 0],
        M2Value::U8(2),
        true,
    )
    .await;
    probe(
        &multiplexer,
        "44,119 cmd3 U8",
        vec![44, 119],
        M2Value::U8(3),
        false,
    )
    .await;
    probe(
        &multiplexer,
        "44,96 cmd3 U8",
        vec![44, 96],
        M2Value::U8(3),
        false,
    )
    .await;
    probe(
        &multiplexer,
        "13,4 cmd3 U8 control",
        vec![13, 4],
        M2Value::U8(3),
        false,
    )
    .await;
    probe_kv(
        &multiplexer,
        "20,0 cmd2 U32",
        vec![20, 0],
        M2Value::U32(2),
        &[],
    )
    .await;
    probe_kv(
        &multiplexer,
        "20,0 cmd2 key1=u32(1)",
        vec![20, 0],
        M2Value::U8(2),
        &[(1, M2Value::U32(1))],
    )
    .await;
    probe_kv(
        &multiplexer,
        "20,0 cmd2 key1=str(ether1)",
        vec![20, 0],
        M2Value::U8(2),
        &[(1, M2Value::Str(String::from("ether1")))],
    )
    .await;
    probe_kv(
        &multiplexer,
        "20,0 cmd2 key1=u8(1)",
        vec![20, 0],
        M2Value::U8(2),
        &[(1, M2Value::U8(1))],
    )
    .await;

    // Sequential state: establish via [13,4] cmd7 first, then retry.
    probe(
        &multiplexer,
        "seq [13,4] cmd7 init",
        vec![13, 4],
        M2Value::U8(7),
        false,
    )
    .await;
    probe(
        &multiplexer,
        "seq [20,0] cmd7 after init",
        vec![20, 0],
        M2Value::U8(7),
        false,
    )
    .await;
    probe(
        &multiplexer,
        "seq [20,0] GETALL+flags after init",
        vec![20, 0],
        getall.clone(),
        true,
    )
    .await;
    probe(
        &multiplexer,
        "seq [20,0] cmd3 again",
        vec![20, 0],
        M2Value::U8(3),
        false,
    )
    .await;
    probe(
        &multiplexer,
        "seq [20,0] GETALL+flags after cmd3",
        vec![20, 0],
        getall,
        true,
    )
    .await;

    // Proxy-open hypotheses: [13,4] cmd7 carrying the target handler,
    // and SYS_FROM echoing the target handler itself.
    probe_kv(
        &multiplexer,
        "13,4 cmd7 key1=[20,0]",
        vec![13, 4],
        M2Value::U8(7),
        &[(1, M2Value::U32Array(vec![20, 0]))],
    )
    .await;
    probe_kv(
        &multiplexer,
        "20,0 cmd7 key1=str(Interface)",
        vec![20, 0],
        M2Value::U8(7),
        &[(1, M2Value::Str(String::from("Interface")))],
    )
    .await;
    {
        let mut message = M2Message::new();
        message
            .push(M2Key::SYS_TO, M2Value::U32Array(vec![20, 0]))
            .push(M2Key::SYS_FROM, M2Value::U32Array(vec![20, 0]))
            .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
            .push(M2Key::SYS_CMD, M2Value::U8(7));
        let mut stream = multiplexer.execute_raw(message).await.expect("execute_raw");
        let mut rows = 0usize;
        loop {
            match tokio::time::timeout(Duration::from_secs(6), stream.next()).await {
                Ok(Some(ApiReply::Record(row))) => {
                    rows += 1;
                    println!("direct[20,0 cmd7 FROM=20,0]: record {row:?}");
                }
                Ok(Some(ApiReply::Done { .. })) | Ok(None) => break,
                Ok(Some(ApiReply::Error(_err))) => break,
                Err(_) => {
                    let _ = stream.cancel().await;
                    break;
                }
            }
        }
        println!("direct[20,0 cmd7 FROM=20,0]: rows={rows}");
    }

    // Getall encoding variants: flags namespace and SYS_CMD width.
    async fn probe_raw(multiplexer: &M2Multiplexer, label: &str, build: impl Fn() -> M2Message) {
        let mut stream = multiplexer.execute_raw(build()).await.expect("execute_raw");
        let mut rows = 0usize;
        loop {
            match tokio::time::timeout(Duration::from_secs(6), stream.next()).await {
                Ok(Some(ApiReply::Record(row))) => {
                    rows += 1;
                    if rows <= 2 {
                        println!("direct[{label}]: record {row:?}");
                    }
                }
                Ok(Some(ApiReply::Done { .. })) | Ok(None) => break,
                Ok(Some(ApiReply::Error(err))) => {
                    println!("direct[{label}]: error {err}");
                    break;
                }
                Err(_) => {
                    let _ = stream.cancel().await;
                    break;
                }
            }
        }
        println!("direct[{label}]: rows={rows}");
    }

    fn base(sys_to: Vec<u32>, cmd: M2Value) -> M2Message {
        let mut m = M2Message::new();
        m.push(M2Key::SYS_TO, M2Value::U32Array(sys_to))
            .push(M2Key::SYS_FROM, M2Value::U32Array(vec![0, 0]))
            .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
            .push(M2Key::SYS_CMD, cmd);
        m
    }

    probe_raw(&multiplexer, "20,0 GETALL flagsFF", || {
        let mut m = base(vec![20, 0], M2Value::U32(0x00FE_0004));
        m.push(M2Key::new(0xFF, 0x000C), M2Value::U32(0x1000_0005));
        m
    })
    .await;
    probe_raw(&multiplexer, "20,0 GETALL flagsUSER", || {
        let mut m = base(vec![20, 0], M2Value::U32(0x00FE_0004));
        m.push(M2Key::new(0x00, 0x000C), M2Value::U32(0x1000_0005));
        m
    })
    .await;
    probe_raw(&multiplexer, "20,0 cmd4U32+flagsFE", || {
        let mut m = base(vec![20, 0], M2Value::U32(4));
        m.push(M2Key::new(0xFE, 0x000C), M2Value::U32(0x1000_0005));
        m
    })
    .await;
    probe_raw(&multiplexer, "20,0 cmd4U32 noflags", || {
        base(vec![20, 0], M2Value::U32(4))
    })
    .await;
    probe_raw(&multiplexer, "20,0 SUBSCRIBE", || {
        base(vec![20, 0], M2Value::U32(0x00FE_0012))
    })
    .await;
    probe_raw(&multiplexer, "20,0 GETALL+flags after SUBSCRIBE", || {
        let mut m = base(vec![20, 0], M2Value::U32(0x00FE_0004));
        m.push(M2Key::new(0xFE, 0x000C), M2Value::U32(0x1000_0005));
        m
    })
    .await;
    probe_raw(&multiplexer, "20,0 GETALL full-read-flags", || {
        let mut m = base(vec![20, 0], M2Value::U32(0x00FE_0004));
        // base | refreshfilter(262154) | stats(2)
        m.push(M2Key::new(0xFE, 0x000C), M2Value::U32(0x1004_000F));
        m
    })
    .await;
    for src in [1u32, 8, 2] {
        probe_raw(&multiplexer, &format!("20,0 GETALL FROM=[0,{src}]"), {
            move || {
                let mut m = M2Message::new();
                m.push(M2Key::SYS_TO, M2Value::U32Array(vec![20, 0]))
                    .push(M2Key::SYS_FROM, M2Value::U32Array(vec![0, src]))
                    .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
                    .push(M2Key::SYS_CMD, M2Value::U32(0x00FE_0004))
                    .push(M2Key::new(0xFE, 0x000C), M2Value::U32(0x1000_0005));
                m
            }
        })
        .await;
    }

    for line in trace.lines() {
        if line.contains("RX") {
            println!("trace: {line}");
        }
    }
}
