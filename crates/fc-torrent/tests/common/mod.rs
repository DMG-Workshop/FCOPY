//! Helpers shared by the integration tests: a loopback seed and polling.

// Each test file uses a different subset of these helpers.
#![allow(dead_code)]

use std::net::{SocketAddr, TcpListener};
use std::time::{Duration, Instant};

use fc_torrent::{EngineConfig, TorrentEngine, TorrentStatus};

pub fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

pub fn data(len: usize) -> Vec<u8> {
    let mut x: u32 = 0x9e37_79b9;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

/// Poll until `done` holds for the transfer, or give up.
pub async fn wait_for(
    engine: &TorrentEngine,
    id: usize,
    secs: u64,
    done: impl Fn(&TorrentStatus) -> bool,
) -> TorrentStatus {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        let s = engine.status(id).expect("transfer exists");
        if done(&s) {
            return s;
        }
        assert!(Instant::now() < deadline, "timed out; last status: {s:?}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// A seeding engine with one file, and the `.torrent` for it.
pub async fn seed_one_file(
    dir: &std::path::Path,
    name: &str,
    len: usize,
) -> (TorrentEngine, usize, Vec<u8>, SocketAddr) {
    let source = dir.join(name);
    std::fs::write(&source, data(len)).unwrap();
    let torrent = TorrentEngine::create_file_torrent(&source, Some(name))
        .await
        .unwrap();
    let port = free_port();
    let seed = TorrentEngine::start(EngineConfig {
        listen_port: Some(port),
        ..EngineConfig::new(dir)
    })
    .await
    .unwrap();
    let id = seed
        .add_torrent_bytes(torrent.clone(), false, vec![])
        .await
        .unwrap();
    wait_for(&seed, id, 60, |s| s.finished).await;
    (seed, id, torrent, SocketAddr::from(([127, 0, 0, 1], port)))
}
