# fcopy: project context for Claude Code

A TeraCopy-style file copy and verify tool in Rust for Windows, macOS and Linux.
It started in a claude.ai conversation. This file carries that context over:
what exists, the decisions behind it, and the exact plan for the unfinished
remote-transfer work.

## Workspace

```
crates/
  fc-engine/   core library: no UI, no async. Copy pipeline, checksums, space check,
               Retry/Skip/Cancel recovery, pause/resume/skip, rate limiter, queue,
               telemetry, platform layer (long paths, names, metadata, ACLs)
  fc-cli/      `fcopy` binary (clap): copy / hash / check
  fc-gui/      `fcopy-gui` binary (egui 0.32): dashboard, queue, log drawer, decisions,
               desktop integration (--install-integration)
  fc-remote/   QUIC (quinn) remote transfer, SCRAM-Argon2 auth, discovery, history, recovery
  fc-torrent/  BitTorrent engine over librqbit; its own lane beside the copy queue
  fc-agent/    `fcopy-agent` binary: the paired-PC service (init, serve, users, shares)
  fc-web/      axum web console (HTTPS); read-only storage views only
  fc-storage/  storage toolkit: disk inspection, SMART health, safety rules, wipe engine.
               Writing to disks is behind the `storage-destructive` feature (off by
               default) and runs only in the `fcopy-storage-worker` binary
packaging/     .desktop/servicemenu/nemo, PKGBUILD, deb/rpm metadata (in fc-gui/Cargo.toml),
               Windows manifest/.rc/.reg, macOS Info.plist + bundle README, icon,
               linux/org.fcopy.storage.policy (polkit action for the storage worker)
docs/          PLATFORM.md (OS quirks guide), decisions/ (product decisions, brand),
               specs/ (pairing-v1), testing/ (manual checklists), gui-screenshot.png
```

Dependency direction: `fc-cli`, `fc-gui`, `fc-web` → `fc-remote` → `fc-engine`;
`fc-cli`, `fc-gui`, `fc-web` → `fc-storage` (no workspace dependencies). Nothing
depends upward; `fc-engine` must stay UI-free and sync. Only `fc-gui` can enable
`storage-destructive`; `fc-web` must never do so (product decision 2: the web
dashboard is never destructive).

## Commands

```sh
cargo test --workspace              # 127 on Linux, 117 on Windows; all passing
cargo clippy --workspace --all-targets   # zero warnings expected
cargo run -p fc-cli -- copy SRC... DEST [--verify readback] [--limit 10MB] [--on-error ask|auto|skip|cancel]
cargo run -p fc-gui -- [--limit 20MB] [--verify] SRC... DEST
```

Headless GUI check (Linux): `Xvfb :99 &` then `DISPLAY=:99 LIBGL_ALWAYS_SOFTWARE=1 fcopy-gui …`
and take screenshots with `import -window root`.

## Conventions and decisions (keep these)

- MSRV 1.85, edition 2024. egui pinned to 0.32 (0.37 needs Rust 1.95).
- Prefer complete-file edits; the owner reviews whole files.
- Platform code: pure functions (tested everywhere) plus thin `#[cfg]` adapters.
  **Windows (MSVC, Win 11) builds and passes** `cargo test --workspace` + clippy
  (117 tests; the rest are `cfg(unix)`). That first Windows run found read-back
  verify breaking on the `FILE_FLAG_NO_BUFFERING` handle (unaligned tail read),
  now fixed. **macOS is compiled and tested in CI** (since 2026-10-30): the `macos`
  job in `.github/workflows/linux-release.yml` runs `cargo test --locked --workspace`
  and clippy `-D warnings` on arm64 and Intel, then smoke-tests the DMG (signed
  bundle, CLI read-back copy, GUI startup). Windows runs the same test and clippy
  steps in CI. Interactive desktop integration (Explorer context menu, `.rc`
  embedding, Finder Quick Actions, Dock drops) is built but not exercised.
- Copies write `name.fcpart`, then fsync, then read-back verify (cache dropped),
  then metadata, then permissions **last** (Windows read-only cleanup), then an
  atomic rename.
- A failed fsync is never retried on the same fd (fsyncgate): the whole file is re-copied.
- Metadata never fails a copy; it produces warnings instead.
- Queue: commands go through `Mutex<QState>` + `Condvar`; events go out on an `mpsc`
  channel; telemetry is throttled at the source (~10 Hz). The GUI drains with
  `try_recv` and repaints via the `on_event` → `request_repaint` hook.
- Desktop integration always launches `fcopy-gui --sources <paths…>`; without
  `--sources` the last selected file would be taken as the destination.

## Benchmarks (cloud VM, ext4, cold cache, timings include `sync`)

| Case | cp | fcopy |
|---|---|---|
| 2 GiB single file | 1.94 s best | 1.67 s (default, 1 MiB × 4) |
| 2 GiB + verify | cp + drop cache + cmp: 3.42 s | readback xxh3: 2.23 s; sha256: 4.31 s; md5: 8.35 s |
| 20k small files | 1.27 s | 1.76 s (**slower**: per-file thread hand-off + metadata) |
| 20k small files + readback | n/a | 7.1 s (**fsync per file dominates**) |

Known performance to-dos: batch read-back durability work (`syncfs`/batched
fsync), parallel small files, kernel fast paths
(reflink/`copy_file_range`/`CopyFileExW`/`clonefile`). A Windows 20k × 128 B
before/after experiment of reducing the buffer-pool lease for inline copies was
noisy and showed no improvement (median 29.9 s baseline vs 31.2 s modified); that
change was dropped. Avoid retaining the optimization without a reproducible win.

## fc-remote status

Done and tested (26 unit tests):
- `protocol.rs`: framing `[u32 len][kind][payload]`; MSG = postcard `Message`, DATA = `u64 offset ‖ bytes`; ALPN `fcopy/1`, port 47800
- `crypto.rs`: SCRAM with Argon2id KDF + TLS-exporter channel binding, decoy verifiers, fingerprints
- `tls.rs`: self-signed identity (rcgen), `PinnedVerifier` (TOFU / pin / hard fail on change), QUIC transport config
- `config.rs`: `AgentConfig` (shares, accounts interactive/unattended, LAN-only default allowlist, limits), 0600 writes, `KnownHosts`
- `access.rs`: per-IP + per-account login lockout, single-use session tokens
- `server.rs`: accept loop (allowlist + lockout refusal before TLS), auth, control
  stream (pause/resume both ways; the server enforces pause via flow control), per-file
  streams with contiguous-offset checks, `O_NOFOLLOW` temp files, symlink-escape
  check, resume from `.fcpart` + `.fcpart.id` (64 KiB aligned), server-side re-read
  verify, `TestHooks::drop_after_bytes` for dropout tests

Engine hooks already added for remote: `TransferBackend` trait + `Target::Backend`
(queue plans with *relative* dst paths and calls `backend.run`), public `Progress`
per-file hooks, `Progress::count_file` (for concurrent small files),
`Progress::set_link(LinkStats)` → `Snapshot.link`, `RateLimiter::reserve` (async-friendly),
`Digest::new`, `CopyError::Backend`.

### Remaining work, in order

1. **`client.rs`**
   - `RemoteSpec::parse("[user@]host[:port]:/share/path")`, including `[ipv6]`. Reject a one-letter head (a `C:/` drive).
   - `Session::open(connector, Option<token>)`: `Endpoint::client`, `PinnedVerifier`. If there is no pin, call the trust callback with the fingerprint **before** auth.
   - SCRAM: `Hello`, then `AuthStart`, `AuthChallenge` (sanity-bound the KDF: m ≤ 1 GiB, t ≤ 10, p ≤ 8), then `ClientKeys::derive` in `spawn_blocking`, then `AuthProof`, then `AuthOk`, then `verify_server`. Token path: `AuthResume`.
   - Control stream: a reader task sets `remote_paused`; a writer gets an mpsc and sends `Pause`/`Resume` when the local `JobControl` pause state changes.
   - `push_file`:
     - `source_id = sha256(path|size|mtime)[..16]`.
     - Open a bi stream and send `FileOffer`; expect `FileAccept{resume_from}`.
     - Hash the local prefix, then stream `DATA` frames.
     - Run send and ack-read concurrently (`try_join!`); update progress on ack.
     - Send `FileEnd{digest}`, expect `FileDone` and compare digests.
     - On skip: `send.reset()`.
   - Gate before each chunk: cancel → `Cancelled`; `take_skip` → `Skipped`; local or remote pause → sleep 50 ms; `limiter.reserve(n)` → `tokio::time::sleep`. Never call the blocking `acquire` inside async code.
   - Errors: `Connection` (retry after reconnect), `Rejected`, `Local`, `Mismatch` (retry once with a fresh `source_id`), `Cancelled`, `Skipped`.
2. **`backend.rs`**: `RemoteBackend` implements `TransferBackend`.
   - Owns a multi-thread tokio `Runtime` and uses `block_on`.
   - `set_job_totals(files, bytes, false)`.
   - Order: dirs (`EntryKind::Dir`), then small files (< 4 MiB) with `buffer_unordered(8)` using `count_file`, then large files sequentially with `begin_file`/`finish_file`.
   - Reconnect loop: token first, then the password; backoff 0.5 s → 10 s, up to 120 s total; stop on cancel. Count reconnects into `LinkStats`.
   - Update `LinkStats` from `conn.stats()` (`path.rtt`, `cwnd`, `lost_packets`).
   - Remote path = `spec.path` + rel components joined with `/`.
   - Algorithm: MD5 → XXH3 (MD5 isn't offered remotely).
   - Needs `futures-util`.
3. **Integration tests** over loopback QUIC (use `crypto::TEST_KDF`-style cheap params in the config):
   - auth ok, wrong password, unknown user (same error), lockout;
   - push a tree byte-identically;
   - `drop_after_bytes`, then auto-reconnect resumes with `resume_from > 0` and the result is identical;
   - path traversal rejected; allowlist refusal; pin mismatch fails; `pause_all` stalls the client.
4. **`fcopy-agent` binary** (clap):
   - `init`, `serve`, `user add|del|list` (password prompt via `rpassword`), `unattended enable` (prints a `generate_access_key()` key once), `share add|del|list`, `allow add|del`, `fingerprint`.
   - Service files: systemd unit (`StateDirectory=fcopy-agent`, `ProtectSystem=strict`, `ReadWritePaths=` for the shares, `NoNewPrivileges`), launchd plist, Windows service via the `windows-service` crate (cfg(windows), unverified).
5. **`discovery.rs`** (mdns-sd 0.21): advertise `_fcopy._udp.local.` with TXT `fp=`, `ver=1`; `browse(timeout) -> Vec<Peer>`. Check the `ServiceEvent` API in the vendored source.
6. **CLI**:
   - `fcopy copy SRC… user@host:/share/dir` with `--password` (warn that it's visible in `ps`), `--password-file`, `FCOPY_PASSWORD`, or a prompt.
   - `--accept-fingerprint SHA256:…`; known_hosts in `config::default_client_dir()`.
   - `fcopy peers`.
7. **GUI**:
   - Remote tab: discovered peers, saved profiles (host, port, user, pinned fingerprint; store no raw passwords; use the OS keyring or prompt).
   - Copy-to selector: Local path / Remote PC.
   - Dashboard link panel when `Snapshot.link` is present: RTT, acked vs sent, reconnects, "paused by remote".

Not planned yet: the Windows 11 modern context menu
(IExplorerCommand + sparse MSIX).

## Status: remote agent work (updated)

Done since the handoff, each with tests:
- Desktop single-instance handoff (`fc-gui/instance.rs`): one GUI queue per client
  config directory, OS file lock plus authenticated bounded loopback IPC, sender-side
  absolute paths, crash-safe ownership and draft-preserving ordered launches.
  Windows foreground permission and native restoration are wired; interactive
  regression script: `packaging/windows/test-single-instance.ps1`.
- `RemoteBackend` (fc-remote/backend.rs): queue jobs to a paired PC. Reconnect with token then password, resume, identity refusal.
- `fcopy-agent` (fc-agent): init, serve, fingerprint, share, user, unattended, allow, service install/uninstall/run (Windows service verified on this PC). systemd and launchd files in packaging/.
- LAN discovery (fc-remote/discovery.rs): advertise and browse `_fcopy._udp.local.`. The agent announces itself when `discovery = true`.
- `fcopy copy SRC user@host:/share/dir` with password from file, env or prompt. `--accept-fingerprint`, trust saved after confirmation. `fcopy peers`.
- Web console: Remote node mode in Add task; HTTPS only. Defaults to the agent's self-signed certificate; `https_server_config_from_pem` and the `serve` example's `--tls-cert`/`--tls-key` options support a supplied PEM chain and unencrypted private key. The example can bind to a LAN interface with `--bind`; plain HTTP is loopback-only.
- Pull (download): `FileRequest`/`FileMeta`/`PullStart`/`ListDir`/`DirListing` messages (appended to
  `Message`, protocol version still 1; an old agent refuses them), `Session::pull_file`/`list_dir`,
  `RemoteBackend::pull` (folder walk, reconnect, resume from `name.fcpart` + `.fcpart.id`), and
  `fcopy copy user@host:/share/path… DEST`. Read-only shares can be pulled from. Server serves only paths
  that canonicalise inside the share; the client rejects any server-supplied name that is not one plain
  component. Sequential (no parallel small files yet), no CLI `--manifest`.
  Tests: fc-remote/tests/pull.rs, fc-cli/tests/remote.rs. Also fixed `pause_all` being ignored with no session connected.
- Queued downloads: `PullBackend` overrides the synchronous `TransferBackend::plan` hook to
  enumerate remote sources on the queue worker, then reports normal per-file results and progress.
  Desktop Add task has a Download from PC mode with an off-thread share/directory browser.
  Web Add task has Download from paired PC; POST `/api/clients/{id}/browse` is admin-only,
  uses the pinned profile and per-operation credentials, and lists only the account's shares.
  Web destinations remain confined to the console host's configured roots.
  Pause/resume, skip, cancel, shared live rate limits, reconnect/resume, and read-back comparison are tested.
- Desktop GUI: Copy to a PC on the network; redesigned window (tab bar, sidebar, queue table, status bar).
- Desktop/web appearance: shared queue-first orange console styling, planned-byte
  progress summary and separate torrent lane. Desktop has a wide-screen telemetry
  monitor; web uses cards and a collapsible monitor on narrow screens. Both offer
  Light/Dark/Low-contrast/High-contrast/System, independent warm tint and manual or
  local-time scheduled Night Shift. System tracks OS light/dark changes. Warmth is
  app-only, takes the stronger filter (never adds them), and changes color accuracy.
  Settings preview immediately; explicit Save persists desktop `appearance.toml`
  or browser-local `fcopy.appearance.v1`. Never send browser appearance to the host.
  `static/console.css` is authored CSS loaded after generated `static/app.css`;
  `appearance.js` loads before `app.js` to apply the initial palette before paint.
  Rebuild `app.css` after changing classes in `index.html` or `app.js`, from inside
  `crates/fc-web/static` (Tailwind also scans the folder it runs in; from the repo
  root it picks up words in Rust sources):
  `npm i --no-save --no-package-lock @tailwindcss/cli@4.3.3 tailwindcss@4.3.3 && npx tailwindcss -i src/app.css -o app.css --minify && rm -rf node_modules`
- File conflicts: desktop/web default to Ask; Replace, Skip, Keep both, Compare and
  job-scoped apply-all work for local copies/uploads/downloads. Compare skips identical
  files and asks again for differences. CLI `--conflict` supports unattended policies.
- Transfer history: shared `fc-remote::history` stores the latest 1,000 finished
  summaries with cross-process locking and atomic private writes, never credentials
  or raw error messages. Desktop `desktop-history.toml` uses a background writer,
  flushed on normal shutdown; web `transfer-history.toml` uses the event-reader
  thread even without subscribers. Desktop sidebar/web History offer search,
  details and confirmed clear. Web GET/DELETE `/api/history` are owner-scoped
  (admins see/clear all); absent `Config.state_dir` means memory-only history.
  Failed writes are surfaced and retried on refresh. No CLI/torrent history.
- Queue recovery: shared `fc-remote::recovery` persists credential-free jobs before
  enqueueing. Desktop `unfinished-desktop-jobs.toml` uses a background worker; web
  `unfinished-jobs.toml` uses `Config.state_dir` (otherwise explicitly memory-only).
  Jobs reopen paused, separate from the live queue, with Resume/Retry/Discard.
  Resume compares destinations, skips identical content and asks for differences;
  compatible remote partials resume with verification. Local interrupted files
  restart from zero. Retry resets unfinished files once, then allows reconnect
  resume. Discard never deletes data. Remote passwords are prompted again; saved
  pins remain mandatory. Cross-process per-job claims prevent duplicate starts.
  Shutdown interruption and failures retain records; success and explicit live
  cancellation/removal clear them. Web GET `/api/recovery` and POST
  `/api/recovery/{id}` enforce ownership/CSRF and current local roots; remote
  recovery is admin-only. No CLI/torrent queue recovery.
- Saved desktop PCs: Remote PCs supports create/edit/remove and background TLS connection
  tests; Add task selects saved profiles for upload/download. `desktop-profiles.toml`
  stores names, targets and explicitly confirmed pins, never passwords. Profile pins
  are bound to their endpoints and separate from web profiles/known_hosts.
- VPN settings: shared catalog of ten consumer VPNs plus Tailscale/ZeroTier. Desktop saves
  app executable links and a VPN target in `vpn-links.toml`; web provides admin-only links
  and hands VPN targets to normal pinned pairing. Tunnels, login, routing and kill switches
  remain managed by the provider's app/OS, not FCOPY. See README for setup.

Still open:
- Windows service: install/start/copy/stop/uninstall previously passed on this PC. Timestamped diagnostics are now written to `service.log` in the agent state directory, with one 2 MiB rotated archive (`service.log.1`). The updated end-to-end script uses isolated temporary state and checks the startup record; this logging assertion still needs an elevated run.
- BitTorrent (fc-torrent, librqbit 9): own lane, not the copy queue, since a torrent
  holds the one-job worker until its download finishes. Web console: admin-only tab
  with magnet and .torrent add (optional peer addresses), pause, resume, remove,
  delete data; rows arrive in telemetry frames. Desktop: BitTorrent tab in
  fc-gui/src/torrent.rs, on its own runtime, with a save-folder field per transfer.
  When the engine fails to start, the tab reads "BitTorrent (off)" and shows the
  error with Retry and the Network settings.
  A magnet is listed at once as "waiting for peers", keeps its id when its file
  list arrives, and both transfers and waiting magnets survive a restart when a
  state directory is given (librqbit persistence plus pending-magnets.json).
  DHT and tracker announces remain off by default for privacy. The desktop
  BitTorrent tab's Network section saves them (with the VPN interface binding) in
  `torrent-network.toml`; `--torrent-dht`/`--torrent-trackers` force them on for one
  session. The web server and serve example take the same flags. With discovery off,
  adding without peer addresses says the transfer will wait, and waiting magnets
  say how to turn discovery on. Binding: `fc-torrent::interface`, Linux and macOS. Waiting magnets can be paused; this
  cancels metadata discovery while preserving the row and id, and resume
  restarts discovery. Loopback coverage verifies this behavior.
- The web console accepts a supplied PEM certificate chain and private key via `https_server_config_from_pem`; the serve example accepts `--tls-cert` and `--tls-key`. A real trusted certificate and DNS name still need to be provisioned by whoever deploys the console.

## Storage toolkit status (fc-storage)

Design records: `docs/decisions/0001-product-decisions.md` (internal disks excluded
until Phase 5; web never destructive; Windows uses a separate service).

Done, with tests:
- Read-only on every build: Linux enumeration (sysfs, mountinfo, swaps), fail-closed
  system-disk detection (`None` = unknown = refuse), SMART via `smartctl --json`,
  safety rules (no serial, internal disk, system disk, protected paths, typed serial),
  wipe engine over `RawIo` (Clear, ClearRandom, Dod3Pass, final verify pass), GPT plan
  validation. `fcopy disks [--health]`; web `/api/storage/disks` and `/health`
  (admin only, no serials) and a read-only Disks tab.
- `storage-destructive` (Linux only): `O_DIRECT|O_EXCL` block writer, `sgdisk` and
  `mkfs.*` with argument lists (never a shell), HMAC-sealed plans with expiry,
  `fcopy-storage-worker` (audit record written before the first write, to
  `/var/lib/fcopy/storage-audit.jsonl`), `worker_client` (pkexec), and the desktop
  Disks tab that erases through it.
- CI job `storage-destructive` (rust.yml) runs the loop-device suites as root;
  they are opt-in locally with `FCOPY_LOOP_TESTS=1`.

Not done or not verified:
- The polkit password prompt and a real erase from the desktop: run
  `docs/testing/storage-erase-ubuntu-26.04-desktop.md` on a desktop machine.
  The policy refuses inactive (remote) sessions without a prompt.
- Partition nodes: some kernels never create them for loop devices, so tests fall
  back to offset loop devices; the partition-node path is untested.
- No macOS or Windows writer yet (Windows: Phase 4 service). MBR (via `sfdisk`, devices
  up to 2 TiB, at most 4 partitions) and GPT (via `sgdisk`) are both written on Linux.
- Open owner decisions: target customer, SSD purge, pairing spec questions, brand.
