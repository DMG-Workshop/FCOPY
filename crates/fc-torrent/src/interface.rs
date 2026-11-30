//! Binding BitTorrent to one network interface, such as the one a VPN app creates.
//!
//! The binding is a kill switch enforced by the operating system: every socket the
//! session opens (peers, DHT, UDP and HTTP trackers, local peer discovery) is bound to
//! the interface, with `SO_BINDTODEVICE` on Linux and `IP_BOUND_IF` on macOS. If the
//! interface goes away, traffic stops instead of falling back to the normal
//! connection. Windows has no equivalent in the engine, so binding is refused there.
//!
//! FCOPY does not create or manage the tunnel. The VPN provider's app does that.

/// Whether this build can bind BitTorrent to an interface.
pub const BINDING_SUPPORTED: bool = cfg!(any(target_os = "linux", target_os = "macos"));

/// The longest interface name the kernel accepts (`IFNAMSIZ` is 16, with the NUL).
const MAX_NAME: usize = 15;

/// Where the bound interface stands now, compared with when the session started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceState {
    /// The interface exists with the index the session bound to.
    Present,
    /// No interface has that name. Bound traffic cannot flow.
    Missing,
    /// An interface with that name exists, but it was recreated with a new index,
    /// as many VPN apps do when they reconnect. Sockets the session already holds
    /// still point at the old one, so BitTorrent must be restarted.
    Replaced,
}

/// The interface a running session is bound to, and its state now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingStatus {
    pub interface: String,
    pub state: InterfaceState,
}

/// Checks an interface name before it reaches the operating system.
pub fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("the interface name is empty".into());
    }
    if name.len() > MAX_NAME {
        return Err(format!(
            "the interface name {name:?} is longer than {MAX_NAME} bytes"
        ));
    }
    if !name.bytes().all(|b| b.is_ascii_graphic() && b != b'/') {
        return Err(format!(
            "the interface name {name:?} may hold only visible ASCII characters other than /"
        ));
    }
    Ok(())
}

/// The kernel's index for the interface, or `None` if there is none by that name.
#[cfg(unix)]
pub fn index_of(name: &str) -> Option<u32> {
    let c_name = std::ffi::CString::new(name).ok()?;
    // SAFETY: `c_name` is a valid NUL-terminated string for the duration of the call.
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    (index != 0).then_some(index)
}

#[cfg(not(unix))]
pub fn index_of(_name: &str) -> Option<u32> {
    None
}

/// The names of the network interfaces on this machine, sorted, for a UI to offer.
#[cfg(unix)]
pub fn list() -> Vec<String> {
    let mut names = Vec::new();
    // SAFETY: `if_nameindex` returns an array ended by an entry with index 0 and a
    // null name, or null on failure. It is freed once, below, after the last read.
    unsafe {
        let head = libc::if_nameindex();
        if head.is_null() {
            return names;
        }
        let mut entry = head;
        while (*entry).if_index != 0 && !(*entry).if_name.is_null() {
            let name = std::ffi::CStr::from_ptr((*entry).if_name);
            names.push(name.to_string_lossy().into_owned());
            entry = entry.add(1);
        }
        libc::if_freenameindex(head);
    }
    names.sort();
    names.dedup();
    names
}

#[cfg(not(unix))]
pub fn list() -> Vec<String> {
    Vec::new()
}

/// Compares the interface now with the index the session bound to.
pub fn state(name: &str, bound_index: u32) -> InterfaceState {
    match index_of(name) {
        None => InterfaceState::Missing,
        Some(index) if index == bound_index => InterfaceState::Present,
        Some(_) => InterfaceState::Replaced,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_checked_before_they_reach_the_system() {
        assert!(validate_name("wg0").is_ok());
        assert!(validate_name("tun0").is_ok());
        assert!(validate_name("utun3").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name("a-name-that-is-too-long").is_err());
        assert!(validate_name("wg 0").is_err());
        assert!(validate_name("../etc").is_err());
        assert!(validate_name("wg\u{0}").is_err());
        assert!(validate_name("wg\u{e9}").is_err());
    }

    #[test]
    fn binding_is_offered_only_where_the_engine_can_enforce_it() {
        assert_eq!(
            BINDING_SUPPORTED,
            cfg!(target_os = "linux") || cfg!(target_os = "macos")
        );
    }

    #[cfg(unix)]
    fn loopback() -> &'static str {
        if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_loopback_interface_is_listed_and_has_an_index() {
        assert!(list().iter().any(|n| n == loopback()), "{:?}", list());
        assert!(index_of(loopback()).is_some());
        assert_eq!(index_of("fcopy-nope0"), None);
    }

    #[cfg(unix)]
    #[test]
    fn the_state_tells_present_missing_and_replaced_apart() {
        let index = index_of(loopback()).unwrap();
        assert_eq!(state(loopback(), index), InterfaceState::Present);
        assert_eq!(state(loopback(), index + 1000), InterfaceState::Replaced);
        assert_eq!(state("fcopy-nope0", index), InterfaceState::Missing);
    }
}
