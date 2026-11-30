//! The BitTorrent tab. The engine runs on its own small async runtime, so the
//! window never waits on the network: list reads are immediate, and the few
//! engine calls that change state (add, pause, remove) return at once.
//!
//! The pure parts (form checks, peer parsing, labels, network settings) are free
//! of egui and tested headlessly; [`show`] only draws.
//!
//! BitTorrent can be bound to one network interface, such as the one a VPN app
//! creates, and peer discovery (DHT, trackers) can be turned on. Both choices are
//! saved in `torrent-network.toml`. If that file cannot be read, the engine stays
//! off rather than starting unbound. Discovery is off until the user turns it on,
//! because it shows the user's IP address and downloads to other peers.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use eframe::egui::{self, Color32, RichText};
use fc_engine::units::human_rate;
use fc_torrent::interface::{self, BINDING_SUPPORTED};
use fc_torrent::{
    AddOptions, BindingStatus, EngineConfig, InterfaceState, TorrentEngine, TorrentPhase,
    TorrentStatus,
};
use serde::{Deserialize, Serialize};

use crate::app::{accent, bad, dim, ok, warn};

/// Most peer addresses given with one transfer.
const MAX_PEERS: usize = 50;

/// What the add form asks for, after checking.
#[derive(Debug, Clone, PartialEq)]
pub enum Source {
    Magnet(String),
    File(PathBuf),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub source: Source,
    pub peers: Vec<SocketAddr>,
    pub folder: PathBuf,
}

/// The add form's fields, as typed.
#[derive(Debug, Default, Clone)]
pub struct TorrentForm {
    pub magnet: String,
    pub file: String,
    pub peers: String,
    pub folder: String,
}

impl TorrentForm {
    /// Check the fields and turn them into a request. Errors are for the user.
    pub fn request(&self, default_folder: &Path) -> Result<Request, String> {
        let magnet = self.magnet.trim();
        let file = self.file.trim();
        let source = match (magnet.is_empty(), file.is_empty()) {
            (true, true) => {
                return Err("Paste a magnet link, or give the path to a .torrent file.".into());
            }
            (false, false) => return Err("Use a magnet link or a .torrent file, not both.".into()),
            (false, true) if !magnet.starts_with("magnet:?") => {
                return Err("A magnet link starts with magnet:?".into());
            }
            (false, true) => Source::Magnet(magnet.to_string()),
            (true, false) => Source::File(PathBuf::from(file)),
        };
        let peers = parse_peers(&self.peers)?;
        let folder = match self.folder.trim() {
            "" => default_folder.to_path_buf(),
            f => PathBuf::from(f),
        };
        Ok(Request {
            source,
            peers,
            folder,
        })
    }
}

/// `host:port` addresses separated by commas. Empty means none.
pub fn parse_peers(raw: &str) -> Result<Vec<SocketAddr>, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(vec![]);
    }
    let peers: Vec<SocketAddr> = raw
        .split(',')
        .map(|p| {
            p.trim()
                .parse()
                .map_err(|_| format!("not a host:port address: {}", p.trim()))
        })
        .collect::<Result<_, _>>()?;
    if peers.len() > MAX_PEERS {
        return Err(format!("give at most {MAX_PEERS} peers"));
    }
    Ok(peers)
}

/// The one word shown for a transfer's situation.
pub fn phase_label(phase: TorrentPhase) -> &'static str {
    match phase {
        TorrentPhase::WaitingForMetadata => "Waiting for peers",
        TorrentPhase::Checking => "Checking",
        TorrentPhase::Downloading => "Downloading",
        TorrentPhase::Seeding => "Seeding",
        TorrentPhase::Paused => "Paused",
        TorrentPhase::Failed => "Failed",
    }
}

fn phase_color(ui: &egui::Ui, phase: TorrentPhase) -> Color32 {
    match phase {
        TorrentPhase::Downloading => accent(ui),
        TorrentPhase::Seeding => ok(ui),
        TorrentPhase::Paused => warn(ui),
        TorrentPhase::Failed => bad(ui),
        TorrentPhase::WaitingForMetadata | TorrentPhase::Checking => dim(ui),
    }
}

/// The default download folder: the user's Downloads folder, or the working folder.
pub fn default_folder() -> PathBuf {
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
    match home {
        Some(h) => PathBuf::from(h).join("Downloads"),
        None => PathBuf::from("."),
    }
}

/// The saved network choice for the BitTorrent lane.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSettings {
    /// Bind all BitTorrent traffic to this interface. `None` uses any route.
    #[serde(default)]
    pub bind_interface: Option<String>,
    /// Find peers through the DHT. Needed by most magnet links.
    #[serde(default)]
    pub dht: bool,
    /// Announce to the trackers a torrent lists.
    #[serde(default)]
    pub trackers: bool,
}

impl NetworkSettings {
    /// A missing file means nothing was chosen yet. A file that exists but cannot be
    /// read is an error, so a saved binding is never silently dropped.
    pub fn load_from(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        if let Some(name) = &self.bind_interface {
            interface::validate_name(name)?;
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let text = toml::to_string(self).map_err(|e| e.to_string())?;
        fc_remote::config::write_private(path, text.as_bytes()).map_err(|e| e.to_string())
    }
}

fn network_file() -> PathBuf {
    fc_remote::config::default_client_dir().join("torrent-network.toml")
}

/// How a status line should look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Good,
    Bad,
    Quiet,
}

/// The status line for the binding of a running engine.
pub fn binding_message(binding: Option<&BindingStatus>) -> (Tone, String) {
    match binding {
        None => (
            Tone::Quiet,
            "Not bound: BitTorrent uses your normal connection.".into(),
        ),
        Some(b) => match b.state {
            InterfaceState::Present => (
                Tone::Good,
                format!(
                    "Bound to {}. If it disconnects, BitTorrent traffic stops instead of using your normal connection.",
                    b.interface
                ),
            ),
            InterfaceState::Missing => (
                Tone::Bad,
                format!(
                    "{} is not available, so BitTorrent traffic is stopped. Connect the VPN that creates it.",
                    b.interface
                ),
            ),
            InterfaceState::Replaced => (
                Tone::Bad,
                format!(
                    "{} was recreated by the VPN. Restart BitTorrent to send traffic through it again.",
                    b.interface
                ),
            ),
        },
    }
}

/// What to say after adding a transfer. With discovery off and no peer addresses
/// given, nothing can be found, so the user is told how to fix it.
pub fn added_notice(discovery_on: bool, peers_given: bool) -> String {
    if discovery_on || peers_given {
        "Added.".into()
    } else {
        "Added, but peer discovery is off, so it will wait. Turn on the DHT or trackers under Network, or give peer addresses.".into()
    }
}

/// What the interface picker shows for a choice.
pub fn choice_label(choice: Option<&str>) -> String {
    match choice {
        None => "Any network (not bound)".into(),
        Some(name) => name.into(),
    }
}

/// The running engine and the runtime it lives on.
pub struct Lane {
    rt: tokio::runtime::Runtime,
    engine: TorrentEngine,
}

impl Lane {
    /// Start the engine. Waiting magnets and transfers come back from the state folder.
    pub fn start(
        dht: bool,
        trackers: bool,
        bind_interface: Option<String>,
    ) -> Result<Lane, String> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let config = EngineConfig {
            state_dir: Some(fc_remote::config::default_client_dir().join("torrents")),
            dht,
            trackers,
            bind_interface,
            ..EngineConfig::new(default_folder())
        };
        let engine = rt
            .block_on(TorrentEngine::start(config))
            .map_err(|e| e.to_string())?;
        Ok(Lane { rt, engine })
    }

    pub fn list(&self) -> Vec<TorrentStatus> {
        self.engine.list()
    }

    fn add(&self, request: Request) -> Result<usize, String> {
        let opts = AddOptions {
            paused: false,
            peers: request.peers,
            output: Some(request.folder),
        };
        match request.source {
            Source::Magnet(magnet) => self.rt.block_on(self.engine.add_magnet_with(&magnet, opts)),
            Source::File(path) => {
                let bytes = std::fs::read(&path)
                    .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
                self.rt
                    .block_on(self.engine.add_torrent_bytes_with(bytes, opts))
            }
        }
        .map_err(|e| e.to_string())
    }

    fn toggle(&self, row: &TorrentStatus) -> Result<(), String> {
        let phase = row.phase();
        let result = if phase == TorrentPhase::Paused {
            self.rt.block_on(self.engine.resume(row.id))
        } else {
            self.rt.block_on(self.engine.pause(row.id))
        };
        result.map_err(|e| e.to_string())
    }

    fn remove(&self, id: usize, delete_files: bool) -> Result<(), String> {
        self.rt
            .block_on(self.engine.remove(id, delete_files))
            .map_err(|e| e.to_string())
    }

    fn shutdown(&self) {
        self.rt.block_on(self.engine.shutdown());
    }
}

/// Everything the tab shows and does. Owned by the app.
#[derive(Default)]
pub struct Torrents {
    lane: Option<Lane>,
    start_error: Option<String>,
    rows: Vec<TorrentStatus>,
    form: TorrentForm,
    show_form: bool,
    notice: Option<String>,
    /// Launch options (`--torrent-dht`, `--torrent-trackers`). They turn discovery
    /// on for this session whatever the saved settings say.
    forced_dht: bool,
    forced_trackers: bool,
    settings_path: PathBuf,
    /// The saved network choice the engine runs with.
    network: NetworkSettings,
    /// The choices made in the tab, applied with "Apply and restart".
    choice: Option<String>,
    choice_dht: bool,
    choice_trackers: bool,
    interfaces: Vec<String>,
}

impl Torrents {
    /// Start the engine. A failure is shown in the tab rather than stopping the app.
    pub fn start(dht: bool, trackers: bool) -> Torrents {
        Self::start_with(dht, trackers, network_file())
    }

    fn start_with(dht: bool, trackers: bool, settings_path: PathBuf) -> Torrents {
        let mut t = Torrents {
            forced_dht: dht,
            forced_trackers: trackers,
            settings_path,
            interfaces: interface::list(),
            ..Default::default()
        };
        match NetworkSettings::load_from(&t.settings_path) {
            Ok(network) => {
                t.choice = network.bind_interface.clone();
                t.choice_dht = network.dht;
                t.choice_trackers = network.trackers;
                t.network = network;
                t.launch();
            }
            // Fail closed: an unreadable choice might have been a VPN binding.
            Err(e) => {
                t.start_error = Some(format!(
                    "BitTorrent stays off because its network settings could not be read ({e}). Choose a network below and apply it."
                ))
            }
        }
        t
    }

    fn dht_on(&self) -> bool {
        self.forced_dht || self.network.dht
    }

    fn trackers_on(&self) -> bool {
        self.forced_trackers || self.network.trackers
    }

    /// Whether the running engine can find peers by itself.
    pub fn discovery_on(&self) -> bool {
        self.dht_on() || self.trackers_on()
    }

    fn launch(&mut self) {
        match Lane::start(
            self.dht_on(),
            self.trackers_on(),
            self.network.bind_interface.clone(),
        ) {
            Ok(lane) => {
                self.lane = Some(lane);
                self.start_error = None;
            }
            Err(e) => self.start_error = Some(e),
        }
    }

    /// Stop the engine if it runs, and start it again with the saved settings.
    pub fn restart(&mut self) {
        self.shutdown();
        self.rows.clear();
        self.launch();
        self.refresh();
    }

    /// Whether the choices in the tab differ from the saved settings.
    fn network_changed(&self) -> bool {
        self.choice != self.network.bind_interface
            || self.choice_dht != self.network.dht
            || self.choice_trackers != self.network.trackers
    }

    /// Save the choices made in the tab and restart the engine with them.
    fn apply_network(&mut self) {
        let next = NetworkSettings {
            bind_interface: self.choice.clone(),
            dht: self.choice_dht,
            trackers: self.choice_trackers,
        };
        if let Err(e) = next.save_to(&self.settings_path) {
            self.notice = Some(format!("The network choice was not saved: {e}"));
            return;
        }
        self.network = next;
        self.restart();
        let discovery = match (self.dht_on(), self.trackers_on()) {
            (true, true) => "DHT and trackers on",
            (true, false) => "DHT on, trackers off",
            (false, true) => "trackers on, DHT off",
            (false, false) => "peer discovery off",
        };
        self.notice = Some(match (&self.lane, &self.network.bind_interface) {
            (Some(_), Some(name)) => {
                format!("BitTorrent restarted, bound to {name}, with {discovery}.")
            }
            (Some(_), None) => format!("BitTorrent restarted, not bound, with {discovery}."),
            (None, _) => "Saved, but BitTorrent could not start. See above.".into(),
        });
    }

    /// The binding of the running engine.
    pub fn binding(&self) -> Option<BindingStatus> {
        self.lane.as_ref().and_then(|l| l.engine.binding())
    }

    pub fn is_running(&self) -> bool {
        self.lane.is_some()
    }

    /// Re-read the transfers. Called once per frame; reads are cheap.
    pub fn refresh(&mut self) {
        if let Some(lane) = &self.lane {
            self.rows = lane.list();
        }
    }

    /// True while something is changing, so the tab repaints on a timer.
    pub fn is_busy(&self) -> bool {
        self.rows.iter().any(|r| {
            matches!(
                r.phase(),
                TorrentPhase::Downloading
                    | TorrentPhase::Checking
                    | TorrentPhase::WaitingForMetadata
                    | TorrentPhase::Seeding
            )
        })
    }

    pub fn shutdown(&mut self) {
        if let Some(lane) = self.lane.take() {
            lane.shutdown();
        }
    }

    fn submit(&mut self) {
        let Some(lane) = &self.lane else { return };
        match self.form.request(&default_folder()) {
            Err(e) => self.notice = Some(e),
            Ok(request) => {
                let peers_given = !request.peers.is_empty();
                match lane.add(request) {
                    Ok(_) => {
                        self.form.magnet.clear();
                        self.form.file.clear();
                        self.notice = Some(added_notice(self.discovery_on(), peers_given));
                        self.refresh();
                    }
                    Err(e) => self.notice = Some(e),
                }
            }
        }
    }
}

/// Draw the tab: the add form, then the transfers.
pub fn show(ui: &mut egui::Ui, t: &mut Torrents) {
    network_section(ui, t);
    ui.separator();
    if t.lane.is_none() {
        ui.add_space(12.0);
        ui.colored_label(bad(ui), "The BitTorrent engine could not start.");
        if let Some(e) = &t.start_error {
            ui.weak(e);
        }
        if ui.button("Retry").clicked() {
            t.restart();
        }
        if let Some(n) = &t.notice {
            ui.weak(n);
        }
        return;
    }

    ui.horizontal(|ui| {
        ui.strong("BitTorrent transfers");
        if ui
            .button(if t.show_form {
                "Hide form"
            } else {
                "Add magnet or file"
            })
            .clicked()
        {
            t.show_form = !t.show_form;
        }
    });
    if t.show_form {
        add_form(ui, t);
    }
    if let Some(n) = &t.notice {
        ui.weak(n);
    }
    ui.separator();

    if t.rows.is_empty() {
        ui.weak("No BitTorrent transfers. Add a magnet link or a .torrent file.");
        return;
    }
    let discovery_on = t.discovery_on();
    let mut action: Option<(usize, Action)> = None;
    egui::ScrollArea::vertical().show(ui, |ui| {
        egui::Grid::new("torrent_rows")
            .striped(true)
            .num_columns(6)
            .spacing([14.0, 6.0])
            .show(ui, |ui| {
                for h in ["Name", "Progress", "Status", "Down / up", "Peers", ""] {
                    ui.strong(h);
                }
                ui.end_row();
                for row in &t.rows {
                    let name = row.name.clone().unwrap_or_else(|| row.info_hash.clone());
                    ui.vertical(|ui| {
                        ui.label(RichText::new(name).strong());
                        ui.weak(RichText::new(&row.info_hash).small());
                    });
                    let phase = row.phase();
                    if phase == TorrentPhase::WaitingForMetadata {
                        ui.vertical(|ui| {
                            ui.weak("no file list yet");
                            if !discovery_on {
                                ui.colored_label(
                                    warn(ui),
                                    RichText::new(
                                        "Peer discovery is off: turn it on under Network.",
                                    )
                                    .small(),
                                );
                            }
                        });
                    } else {
                        ui.add(
                            egui::ProgressBar::new((row.percent() / 100.0) as f32)
                                .desired_width(160.0)
                                .show_percentage(),
                        );
                    }
                    ui.vertical(|ui| {
                        ui.colored_label(phase_color(ui, phase), phase_label(phase));
                        if let Some(e) = &row.error {
                            ui.colored_label(bad(ui), RichText::new(e).small());
                        }
                    });
                    ui.label(format!(
                        "{} / {}",
                        human_rate(row.download_mbps * 1024.0 * 1024.0),
                        human_rate(row.upload_mbps * 1024.0 * 1024.0)
                    ));
                    ui.label(row.live_peers.to_string());
                    ui.horizontal(|ui| {
                        if phase != TorrentPhase::WaitingForMetadata
                            && phase != TorrentPhase::Failed
                            && ui
                                .small_button(if phase == TorrentPhase::Paused {
                                    "Resume"
                                } else {
                                    "Pause"
                                })
                                .clicked()
                        {
                            action = Some((row.id, Action::Toggle));
                        }
                        if ui.small_button("Remove").clicked() {
                            action = Some((row.id, Action::Remove));
                        }
                        if phase != TorrentPhase::WaitingForMetadata
                            && ui.small_button("Delete data").clicked()
                        {
                            action = Some((row.id, Action::DeleteData));
                        }
                    });
                    ui.end_row();
                }
            });
    });

    if let Some((id, act)) = action {
        let Some(lane) = &t.lane else { return };
        let result = match act {
            Action::Toggle => match t.rows.iter().find(|r| r.id == id) {
                Some(row) => lane.toggle(row),
                None => Ok(()),
            },
            Action::Remove => lane.remove(id, false),
            Action::DeleteData => lane.remove(id, true),
        };
        t.notice = result.err();
        t.refresh();
    }
}

#[derive(Clone, Copy)]
enum Action {
    Toggle,
    Remove,
    DeleteData,
}

/// The binding status and the interface picker.
fn network_section(ui: &mut egui::Ui, t: &mut Torrents) {
    ui.strong("Network");
    ui.horizontal_wrapped(|ui| {
        ui.label("Find peers");
        ui.checkbox(&mut t.choice_dht, "through the DHT");
        ui.checkbox(&mut t.choice_trackers, "by announcing to trackers");
    });
    if t.forced_dht || t.forced_trackers {
        ui.weak("A launch option turned discovery on for this session.");
    }
    ui.weak("Magnet links need the DHT or trackers to find peers, unless you give peer addresses. Both show your IP address and what you download to other peers and trackers; bind BitTorrent to a VPN where you can.");
    if BINDING_SUPPORTED {
        binding_controls(ui, t);
    } else {
        ui.weak("Binding BitTorrent to a VPN interface is available on Linux and macOS. On this system, use your VPN app's own kill switch.");
    }
    if ui
        .add_enabled(
            t.network_changed(),
            egui::Button::new("Apply and restart BitTorrent"),
        )
        .clicked()
    {
        t.apply_network();
    }
}

/// The binding status and the interface picker, where binding is supported.
fn binding_controls(ui: &mut egui::Ui, t: &mut Torrents) {
    if t.lane.is_some() {
        let binding = t.binding();
        let (tone, text) = binding_message(binding.as_ref());
        let color = match tone {
            Tone::Good => ok(ui),
            Tone::Bad => bad(ui),
            Tone::Quiet => dim(ui),
        };
        ui.horizontal_wrapped(|ui| {
            ui.colored_label(color, text);
            if binding.is_some_and(|b| b.state == InterfaceState::Replaced)
                && ui.button("Restart BitTorrent").clicked()
            {
                t.restart();
            }
        });
    }
    ui.horizontal_wrapped(|ui| {
        ui.label("Bind to interface");
        egui::ComboBox::from_id_salt("torrent_bind_interface")
            .selected_text(choice_label(t.choice.as_deref()))
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut t.choice, None, choice_label(None));
                // Keep the saved name selectable while its VPN is down and it is not listed.
                let mut names = t.interfaces.clone();
                if let Some(saved) = &t.network.bind_interface {
                    if !names.contains(saved) {
                        names.push(saved.clone());
                    }
                }
                for name in names {
                    let label = choice_label(Some(&name));
                    ui.selectable_value(&mut t.choice, Some(name), label);
                }
            });
        if ui.button("Refresh list").clicked() {
            t.interfaces = interface::list();
        }
    });
    ui.weak("Pick the interface your VPN app creates, such as wg0 or tun0 (utun on macOS). FCOPY does not start the VPN; while the interface is missing, BitTorrent traffic stays stopped.");
}

fn add_form(ui: &mut egui::Ui, t: &mut Torrents) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        egui::Grid::new("torrent_form").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
            ui.label("Magnet link");
            ui.add(egui::TextEdit::singleline(&mut t.form.magnet).hint_text("magnet:?xt=urn:btih:…").desired_width(f32::INFINITY));
            ui.end_row();
            ui.label(".torrent file");
            ui.add(egui::TextEdit::singleline(&mut t.form.file).hint_text("path to a .torrent file").desired_width(f32::INFINITY));
            ui.end_row();
            ui.label("Peers");
            ui.add(egui::TextEdit::singleline(&mut t.form.peers).hint_text("host:port, comma separated; needed when trackers are off").desired_width(f32::INFINITY));
            ui.end_row();
            ui.label("Save to");
            let folder_hint = default_folder().display().to_string();
            ui.add(egui::TextEdit::singleline(&mut t.form.folder).hint_text(folder_hint).desired_width(f32::INFINITY));
            ui.end_row();
        });
        ui.horizontal(|ui| {
            if ui.button("Add transfer").clicked() {
                t.submit();
            }
        });
        ui.weak("Peer discovery stays off unless enabled at launch with --torrent-dht or --torrent-trackers; discovery can expose your IP and info hash.");
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder() -> PathBuf {
        PathBuf::from("/downloads")
    }

    #[test]
    fn peers_are_parsed_and_checked() {
        assert_eq!(parse_peers("").unwrap(), vec![]);
        let two = parse_peers(" 10.0.0.2:6881 , 127.0.0.1:51413 ").unwrap();
        assert_eq!(two.len(), 2);
        assert!(parse_peers("not-an-address").is_err());
        let many = (0..=MAX_PEERS)
            .map(|i| format!("10.0.0.{}:6881", i % 250 + 1))
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_peers(&many).is_err(), "too many peers");
    }

    #[test]
    fn a_form_needs_exactly_one_source() {
        let empty = TorrentForm::default();
        assert!(empty.request(&folder()).is_err());

        let both = TorrentForm {
            magnet: "magnet:?xt=urn:btih:00".into(),
            file: "a.torrent".into(),
            ..Default::default()
        };
        assert!(both.request(&folder()).is_err());

        let not_magnet = TorrentForm {
            magnet: "https://example.com".into(),
            ..Default::default()
        };
        assert!(not_magnet.request(&folder()).is_err());
    }

    #[test]
    fn a_valid_form_becomes_a_request_with_the_default_folder() {
        let magnet = TorrentForm {
            magnet: "  magnet:?xt=urn:btih:00  ".into(),
            ..Default::default()
        };
        let r = magnet.request(&folder()).unwrap();
        assert_eq!(r.source, Source::Magnet("magnet:?xt=urn:btih:00".into()));
        assert_eq!(r.folder, folder());

        let file = TorrentForm {
            file: "/tmp/x.torrent".into(),
            folder: "/data".into(),
            ..Default::default()
        };
        let r = file.request(&folder()).unwrap();
        assert_eq!(r.source, Source::File(PathBuf::from("/tmp/x.torrent")));
        assert_eq!(
            r.folder,
            PathBuf::from("/data"),
            "a typed folder wins over the default"
        );
    }

    #[test]
    fn every_phase_has_a_label() {
        for p in [
            TorrentPhase::WaitingForMetadata,
            TorrentPhase::Checking,
            TorrentPhase::Downloading,
            TorrentPhase::Seeding,
            TorrentPhase::Paused,
            TorrentPhase::Failed,
        ] {
            assert!(!phase_label(p).is_empty());
        }
    }

    #[test]
    fn network_settings_round_trip_and_a_missing_file_means_unbound() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("torrent-network.toml");
        assert_eq!(
            NetworkSettings::load_from(&path).unwrap(),
            NetworkSettings::default()
        );
        let bound = NetworkSettings {
            bind_interface: Some("wg0".into()),
            ..Default::default()
        };
        bound.save_to(&path).unwrap();
        assert_eq!(NetworkSettings::load_from(&path).unwrap(), bound);
    }

    #[test]
    fn discovery_choices_are_saved_and_older_files_load_with_discovery_off() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("torrent-network.toml");
        // A file written before discovery could be chosen holds only the binding.
        std::fs::write(&path, "bind_interface = \"wg0\"\n").unwrap();
        let old = NetworkSettings::load_from(&path).unwrap();
        assert_eq!(old.bind_interface.as_deref(), Some("wg0"));
        assert!(!old.dht && !old.trackers);

        let on = NetworkSettings {
            bind_interface: None,
            dht: true,
            trackers: true,
        };
        on.save_to(&path).unwrap();
        assert_eq!(NetworkSettings::load_from(&path).unwrap(), on);
    }

    #[test]
    fn adding_without_discovery_or_peers_says_it_will_wait() {
        assert_eq!(added_notice(true, false), "Added.");
        assert_eq!(added_notice(false, true), "Added.");
        let waiting = added_notice(false, false);
        assert!(waiting.contains("peer discovery is off"), "{waiting}");
        assert!(waiting.contains("under Network"), "{waiting}");
    }

    #[test]
    fn launch_flags_turn_discovery_on_whatever_is_saved() {
        let dir = tempfile::tempdir().unwrap();
        // A settings file that cannot be read keeps the engine off, so this test
        // needs no network: only the discovery state is checked.
        let path = dir.path().join("torrent-network.toml");
        std::fs::write(&path, "not toml [").unwrap();
        let plain = Torrents::start_with(false, false, path.clone());
        assert!(!plain.discovery_on());
        let forced = Torrents::start_with(true, false, path);
        assert!(forced.discovery_on());
    }

    #[test]
    fn a_changed_discovery_box_enables_apply() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("torrent-network.toml");
        std::fs::write(&path, "not toml [").unwrap();
        let mut t = Torrents::start_with(false, false, path);
        assert!(!t.network_changed());
        t.choice_dht = true;
        assert!(t.network_changed());
        t.choice_dht = false;
        t.choice_trackers = true;
        assert!(t.network_changed());
    }

    #[test]
    fn an_unreadable_settings_file_is_an_error_not_a_silent_unbind() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("torrent-network.toml");
        std::fs::write(&path, "bind_interface = [not toml").unwrap();
        assert!(NetworkSettings::load_from(&path).is_err());
    }

    #[test]
    fn a_malformed_interface_name_is_not_saved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("torrent-network.toml");
        let bad_name = NetworkSettings {
            bind_interface: Some("wg 0".into()),
            ..Default::default()
        };
        assert!(bad_name.save_to(&path).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn the_engine_stays_off_when_the_settings_cannot_be_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("torrent-network.toml");
        std::fs::write(&path, "bind_interface = [not toml").unwrap();
        let t = Torrents::start_with(false, false, path);
        assert!(!t.is_running());
        assert!(t.start_error.as_deref().unwrap().contains("stays off"));
    }

    #[test]
    fn the_engine_stays_off_when_its_interface_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("torrent-network.toml");
        NetworkSettings {
            bind_interface: Some("fcopy-nope0".into()),
            ..Default::default()
        }
        .save_to(&path)
        .unwrap();
        let t = Torrents::start_with(false, false, path);
        assert!(!t.is_running());
        let error = t.start_error.unwrap();
        if BINDING_SUPPORTED {
            assert!(error.contains("fcopy-nope0"), "{error}");
        } else {
            assert!(error.contains("not supported"), "{error}");
        }
        assert_eq!(t.choice.as_deref(), Some("fcopy-nope0"));
    }

    #[test]
    fn status_lines_say_whether_traffic_can_flow() {
        assert_eq!(binding_message(None).0, Tone::Quiet);
        let status = |state| BindingStatus {
            interface: "wg0".into(),
            state,
        };
        let (tone, text) = binding_message(Some(&status(InterfaceState::Present)));
        assert_eq!(tone, Tone::Good);
        assert!(text.contains("traffic stops"));
        let (tone, text) = binding_message(Some(&status(InterfaceState::Missing)));
        assert_eq!(tone, Tone::Bad);
        assert!(text.contains("Connect the VPN"));
        let (tone, text) = binding_message(Some(&status(InterfaceState::Replaced)));
        assert_eq!(tone, Tone::Bad);
        assert!(text.contains("Restart BitTorrent"));
        assert_eq!(choice_label(None), "Any network (not bound)");
        assert_eq!(choice_label(Some("wg0")), "wg0");
    }

    #[test]
    fn the_tab_renders_with_the_engine_off_and_offers_the_network_choice() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("torrent-network.toml");
        NetworkSettings {
            bind_interface: Some("fcopy-nope0".into()),
            ..Default::default()
        }
        .save_to(&path)
        .unwrap();
        let mut t = Torrents::start_with(false, false, path);
        let ctx = egui::Context::default();
        let output = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| show(ui, &mut t));
        });
        assert!(!output.shapes.is_empty());
        assert!(!t.is_running());
    }

    #[test]
    fn a_lane_lists_a_waiting_magnet_in_its_folder() {
        // This runs against the real engine, so keep the state folder out of the user's profile.
        let dir = tempfile::tempdir().unwrap();
        let config = EngineConfig {
            state_dir: Some(dir.path().join("state")),
            ..EngineConfig::new(dir.path().join("out"))
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let engine = rt.block_on(TorrentEngine::start(config)).unwrap();
        let lane = Lane { rt, engine };

        let request = Request {
            source: Source::Magnet(
                "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=wait".into(),
            ),
            peers: vec![],
            folder: dir.path().join("out"),
        };
        let id = lane.add(request).unwrap();
        let rows = lane.list();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, id);
        assert_eq!(rows[0].phase(), TorrentPhase::WaitingForMetadata);
        lane.shutdown();
    }
}
