//! Binding BitTorrent to one network interface, the kill switch for VPN use.
//!
//! A seed listens on 127.0.0.1. A downloader bound to the loopback interface reaches
//! it; a downloader bound to any other interface cannot, because the operating system
//! will not route bound traffic anywhere else. That is the property a VPN user relies
//! on: if the VPN interface is the binding, nothing leaves through another one.

mod common;

// Each import is limited to the platforms whose tests use it, so no build warns.
#[cfg(target_os = "linux")]
use std::time::Duration;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use common::{seed_one_file, wait_for};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use fc_torrent::InterfaceState;
use fc_torrent::{EngineConfig, TorrentEngine, TorrentError};

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn loopback() -> &'static str {
    if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_engine_refuses_to_start_bound_to_a_missing_interface() {
    let dir = tempfile::tempdir().unwrap();
    let result = TorrentEngine::start(EngineConfig {
        bind_interface: Some("fcopy-nope0".into()),
        ..EngineConfig::new(dir.path())
    })
    .await;
    match result {
        Err(TorrentError::InterfaceMissing(name)) => assert_eq!(name, "fcopy-nope0"),
        // Only where the engine cannot bind at all, such as Windows.
        Err(TorrentError::BindUnsupported) if !fc_torrent::interface::BINDING_SUPPORTED => {}
        Err(other) => panic!("unexpected error: {other}"),
        Ok(_) => panic!("a missing interface must stop the engine from starting"),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread")]
async fn a_download_bound_to_loopback_reaches_a_loopback_seed() {
    let seed_dir = tempfile::tempdir().unwrap();
    let leech_dir = tempfile::tempdir().unwrap();
    let (seed, _, torrent, peer) = seed_one_file(seed_dir.path(), "bound.bin", 256 * 1024).await;

    let leech = TorrentEngine::start(EngineConfig {
        bind_interface: Some(loopback().into()),
        ..EngineConfig::new(leech_dir.path())
    })
    .await
    .expect("leech engine bound to loopback");
    let binding = leech.binding().expect("the session reports its binding");
    assert_eq!(binding.interface, loopback());
    assert_eq!(binding.state, InterfaceState::Present);

    let id = leech
        .add_torrent_bytes(torrent, false, vec![peer])
        .await
        .expect("add to leech");
    let done = wait_for(&leech, id, 90, |s| s.finished).await;
    assert_eq!(done.percent(), 100.0);

    leech.shutdown().await;
    seed.shutdown().await;
}

/// An interface other than loopback that is up, to bind to. `None` when the machine
/// has none, in which case the leak test cannot run.
#[cfg(target_os = "linux")]
fn another_interface_that_is_up() -> Option<String> {
    let mut names: Vec<String> = std::fs::read_dir("/sys/class/net")
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name != "lo")
        .filter(|name| {
            std::fs::read_to_string(format!("/sys/class/net/{name}/operstate"))
                .is_ok_and(|s| s.trim() == "up")
        })
        .collect();
    names.sort();
    names.into_iter().next()
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn traffic_bound_to_another_interface_never_reaches_a_loopback_peer() {
    let Some(other) = another_interface_that_is_up() else {
        eprintln!("skipped: no interface other than loopback is up");
        return;
    };
    let seed_dir = tempfile::tempdir().unwrap();
    let leech_dir = tempfile::tempdir().unwrap();
    let (seed, _, torrent, peer) = seed_one_file(seed_dir.path(), "leak.bin", 256 * 1024).await;

    let leech = TorrentEngine::start(EngineConfig {
        bind_interface: Some(other.clone()),
        ..EngineConfig::new(leech_dir.path())
    })
    .await
    .unwrap_or_else(|e| panic!("leech engine bound to {other}: {e}"));
    let id = leech
        .add_torrent_bytes(torrent, false, vec![peer])
        .await
        .expect("add to leech");

    // The unbound route to the seed is loopback. Bound to `other`, the system has no
    // route to it, so not one byte may arrive. The bound-to-loopback test shows the
    // same transfer finishes in well under this time when the route is allowed.
    tokio::time::sleep(Duration::from_secs(10)).await;
    let status = leech.status(id).expect("transfer exists");
    assert!(
        !status.finished && status.percent() == 0.0,
        "bound to {other}, the download must not reach a loopback peer: {status:?}"
    );

    leech.shutdown().await;
    seed.shutdown().await;
}
