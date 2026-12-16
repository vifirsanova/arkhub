//! Minimal, synchronous Linux VPN-interface awareness.
//!
//! There is no tunnel establishment, kill-switch daemon, detection heuristic,
//! background monitor, or cross-platform binding abstraction. Checks happen at
//! manager construction, before each connect, and immediately before an
//! outbound socket is used.

use crate::transport::TransportError;
#[cfg(target_os = "linux")]
use std::{ffi::CString, fs, os::fd::AsRawFd};

/// Injectable OS facts for portable tests.
pub trait InterfaceProbe: Send + Sync {
    fn interface_exists_and_up(&self, name: &str) -> bool;
    fn binding_supported(&self) -> bool;

    fn check_binding(&self, name: &str) -> Result<(), TransportError> {
        if !self.binding_supported() {
            return Err(TransportError::InterfaceBindingUnsupported);
        }
        if !is_safe_interface_name(name) || !self.interface_exists_and_up(name) {
            return Err(TransportError::VpnInterfaceUnavailable);
        }
        Ok(())
    }
}

/// Real OS probe. On Linux it uses `if_nametoindex`, `operstate`, and `flags`.
/// On every other OS it fails closed: required interfaces cannot be verified
/// and socket binding is unsupported.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemInterfaceProbe;

impl InterfaceProbe for SystemInterfaceProbe {
    fn interface_exists_and_up(&self, name: &str) -> bool {
        interface_exists_and_up(name)
    }

    fn binding_supported(&self) -> bool {
        binding_supported()
    }
}

/// True only for Linux, the only OS where this crate applies `SO_BINDTODEVICE`.
pub fn binding_supported() -> bool {
    cfg!(target_os = "linux")
}

/// Reject names that could escape `/sys/class/net/...` or contain NUL.
pub fn is_safe_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\0')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}

/// Linux: `if_nametoindex` proves existence; `operstate` and `IFF_UP` prove
/// administrative up state. Linux loopback reports `unknown` operstate, so
/// `unknown` is accepted only together with the `IFF_UP` flag.
#[cfg(target_os = "linux")]
pub fn interface_exists_and_up(name: &str) -> bool {
    if !is_safe_interface_name(name) {
        return false;
    }
    let Ok(c_name) = CString::new(name.as_bytes()) else {
        return false;
    };
    // SAFETY: c_name is a valid NUL-terminated C string and is only read.
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if index == 0 {
        return false;
    }

    let base = format!("/sys/class/net/{name}");
    let Ok(operstate) = fs::read_to_string(format!("{base}/operstate")) else {
        return false;
    };
    if !matches!(operstate.trim(), "up" | "unknown") {
        return false;
    }
    let Ok(flags_text) = fs::read_to_string(format!("{base}/flags")) else {
        return false;
    };
    let flags_text = flags_text.trim();
    let digits = flags_text
        .strip_prefix("0x")
        .or_else(|| flags_text.strip_prefix("0X"))
        .unwrap_or(flags_text);
    let Ok(flags) = u32::from_str_radix(digits, 16) else {
        return false;
    };
    flags & (libc::IFF_UP as u32) != 0
}

/// Non-Linux: no cross-platform interface abstraction is provided.
#[cfg(not(target_os = "linux"))]
pub fn interface_exists_and_up(_name: &str) -> bool {
    false
}

/// Fail-closed preflight for an effective outbound binding request.
pub fn check_binding_request(interface: Option<&str>) -> Result<(), TransportError> {
    match interface {
        Some(name) => SystemInterfaceProbe.check_binding(name),
        None => Ok(()),
    }
}

/// Apply `SO_BINDTODEVICE` to an already-created outbound socket on Linux.
/// Never falls back to an unbound socket.
#[cfg(target_os = "linux")]
pub fn bind_socket_to_interface<S>(socket: &S, interface: &str) -> Result<(), TransportError>
where
    S: AsRawFd,
{
    if !binding_supported() {
        return Err(TransportError::InterfaceBindingUnsupported);
    }
    if !is_safe_interface_name(interface) || !interface_exists_and_up(interface) {
        return Err(TransportError::VpnInterfaceUnavailable);
    }
    let c_name = CString::new(interface.as_bytes())
        .map_err(|_| TransportError::VpnInterfaceUnavailable)?;
    let opt_len = c_name.as_bytes_with_nul().len() as libc::socklen_t;
    // SAFETY: fd is owned by the caller for the duration of this call; c_name
    // is a valid NUL-terminated string; SO_BINDTODEVICE expects this byte range.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            c_name.as_ptr() as *const libc::c_void,
            opt_len,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(TransportError::InterfaceBindingFailed {
            interface: interface.to_owned(),
            reason: std::io::Error::last_os_error().to_string(),
        })
    }
}

/// Non-Linux binding is explicitly unsupported; callers get an error, not a
/// silent default-route connection.
#[cfg(not(target_os = "linux"))]
pub fn bind_socket_to_interface<S>(
    _socket: &S,
    _interface: &str,
) -> Result<(), TransportError> {
    Err(TransportError::InterfaceBindingUnsupported)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn linux_loopback_exists_and_a_fake_wg_interface_does_not() {
        assert!(interface_exists_and_up("lo"));
        assert!(!interface_exists_and_up("wg-nonexistent"));
    }
}
