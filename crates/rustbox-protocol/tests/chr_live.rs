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
//! `127.0.0.1:18291`, user `admin`, empty password. Override with
//! `CHR_API`, `CHR_WINBOX`, `CHR_USER`, `CHR_PASS`.

use std::{sync::Mutex, time::Duration};

use rustbox_protocol::{
    diagnostics::safe_mode_take_words,
    m2::M2Catalog,
    m2_session::{JgCatalog, M2Multiplexer},
    session::{ApiReply, Credentials, RouterOsSession},
    transport::{M2Transport, RouterBackend},
};
use rustbox_storage::CatalogCache;

fn api_address() -> String {
    std::env::var("CHR_API").unwrap_or_else(|_| String::from("127.0.0.1:18728"))
}

fn winbox_address() -> String {
    std::env::var("CHR_WINBOX").unwrap_or_else(|_| String::from("127.0.0.1:18291"))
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
    transport
        .login(
            &credentials.username,
            secrecy::ExposeSecret::expose_secret(&credentials.password),
        )
        .await
        .expect("EC-SRP5 login");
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

    let mut stream = multiplexer
        .execute(vec![b"/interface/print".to_vec()])
        .await
        .expect("interface query");
    let mut rows = 0usize;
    while let Some(reply) = stream.next().await {
        match reply {
            ApiReply::Record(_) => rows += 1,
            ApiReply::Done { .. } => break,
            ApiReply::Error(err) => panic!("interface query failed: {err}"),
        }
    }
    assert!(rows > 0, "at least one interface expected on CHR");
}
