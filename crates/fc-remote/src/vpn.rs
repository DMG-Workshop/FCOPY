//! Private networks (Tailscale, ZeroTier) that reach a paired PC without opening
//! ports: app links and local desktop preferences. Their apps manage the tunnels.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize)]
pub struct Provider {
    pub id: &'static str,
    pub name: &'static str,
    pub download: &'static str,
    pub guide: &'static str,
    pub mesh: Option<Mesh>,
}

#[derive(Debug, Serialize)]
pub struct Mesh {
    pub dashboard: &'static str,
    pub instructions: &'static str,
    pub example: &'static str,
}

/// The private networks FCOPY explains how to pair across. Not an endorsement.
pub const PROVIDERS: &[Provider] = &[
    Provider {
        id: "tailscale",
        name: "Tailscale",
        download: "https://tailscale.com/download",
        guide: "https://tailscale.com/docs/how-to/quickstart",
        mesh: Some(Mesh {
            dashboard: "https://console.tailscale.com/admin/machines",
            instructions: "Install Tailscale on both PCs and sign in to the same tailnet. Use the remote PC's Tailscale IP or MagicDNS name.",
            example: "alice@nas.tailnet-name.ts.net:47800:/backup",
        }),
    },
    Provider {
        id: "zerotier",
        name: "ZeroTier",
        download: "https://www.zerotier.com/download/",
        guide: "https://docs.zerotier.com/start/",
        mesh: Some(Mesh {
            dashboard: "https://my.zerotier.com/",
            instructions: "Install ZeroTier on both PCs, join the same private network, and authorize both members in ZeroTier Central. Use the remote PC's managed IP.",
            example: "alice@10.147.17.2:47800:/backup",
        }),
    },
];

pub fn provider(id: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.id == id)
}

/// No VPN passwords, access tokens, or shell arguments are stored here.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct DesktopLinks {
    #[serde(default)]
    pub apps: BTreeMap<String, PathBuf>,
    #[serde(default)]
    pub target: String,
}

impl DesktopLinks {
    pub fn load(path: &Path) -> io::Result<Self> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e),
        };
        let mut links: Self =
            toml::from_str(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        // Links saved for services no longer offered (consumer VPNs, removed with
        // BitTorrent) are dropped instead of making the whole file unreadable.
        links.apps.retain(|id, _| provider(id).is_some());
        links.validate()?;
        Ok(links)
    }

    fn validate(&self) -> io::Result<()> {
        for (id, path) in &self.apps {
            if provider(id).is_none() || !path.is_absolute() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "VPN app links need a known provider and an absolute path",
                ));
            }
        }
        if !self.target.is_empty() {
            crate::client::RemoteSpec::parse(&self.target)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        }
        Ok(())
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        self.validate()?;
        let text = toml::to_string_pretty(self).map_err(io::Error::other)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        crate::config::write_private(path, text.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_is_tailscale_and_zerotier_with_pairing_guidance() {
        let ids: Vec<&str> = PROVIDERS.iter().map(|p| p.id).collect();
        assert_eq!(ids, ["tailscale", "zerotier"]);
        assert!(PROVIDERS.iter().all(|p| p.mesh.is_some()));
        let mut ids = std::collections::HashSet::new();
        for p in PROVIDERS {
            assert!(ids.insert(p.id));
            for url in [p.download, p.guide]
                .into_iter()
                .chain(p.mesh.as_ref().map(|m| m.dashboard))
            {
                assert!(url.starts_with("https://"));
            }
            if let Some(mesh) = &p.mesh {
                crate::client::RemoteSpec::parse(mesh.example).unwrap();
            }
        }
    }

    #[test]
    fn links_round_trip_and_missing_files_are_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vpn.toml");
        let mut links = DesktopLinks::load(&path).unwrap();
        assert!(links.apps.is_empty());
        links
            .apps
            .insert("tailscale".into(), dir.path().join("vpn-app"));
        links.target = "alice@[fd7a:115c:a1e0::1]:47800:/backup".into();
        links.save(&path).unwrap();
        let loaded = DesktopLinks::load(&path).unwrap();
        assert_eq!(loaded.apps, links.apps);
        assert_eq!(loaded.target, links.target);
        links.target.clear();
        links.save(&path).unwrap();
        assert!(DesktopLinks::load(&path).unwrap().target.is_empty());
        links.target = "alice@host:/../outside".into();
        assert!(links.save(&path).is_err());
        links.target.clear();
        links.apps.insert("tailscale".into(), "relative.exe".into());
        assert!(links.save(&path).is_err());
        links.apps = loaded.apps.clone();
        links.apps.insert("unknown".into(), dir.path().join("app"));
        assert!(links.save(&path).is_err());
        assert_eq!(DesktopLinks::load(&path).unwrap().apps, loaded.apps);
        std::fs::write(&path, "invalid = [").unwrap();
        assert!(DesktopLinks::load(&path).is_err());
    }

    #[test]
    fn links_to_removed_services_are_dropped_when_loading() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vpn.toml");
        let app = dir.path().join("app");
        let text = format!(
            "target = \"\"\n[apps]\nnordvpn = {:?}\ntailscale = {:?}\n",
            app.display().to_string(),
            app.display().to_string()
        );
        std::fs::write(&path, text).unwrap();
        let links = DesktopLinks::load(&path).unwrap();
        assert_eq!(links.apps.keys().collect::<Vec<_>>(), vec!["tailscale"]);
    }
}
