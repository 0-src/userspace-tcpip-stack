use std::{ffi::c_short, fs::File, io, os::fd::FromRawFd};

const IFNAMSIZ: usize = 16;
const IFF_TAP: c_short = 0x0002;
const IFF_NO_PI: c_short = 0x1000;
// TUNSETIFF = _IOW('T', 202, int); see <linux/if_tun.h> and
// <asm-generic/ioctl.h> for the encoding this expands to.
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

#[repr(C)]
struct IfReq {
    name: [libc::c_char; IFNAMSIZ],
    flags: c_short,
    _pad: [u8; 14],
}

/// Creates (or attaches to) a Linux TAP device, returning the open fd as a
/// `File` (read = incoming Ethernet frames, write = outgoing) and the
/// kernel-assigned interface name. Requires CAP_NET_ADMIN (root) — both
/// opening /dev/net/tun and the TUNSETIFF ioctl are privileged.
pub fn create(requested_name: &str) -> io::Result<(File, String)> {
    let fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut ifr = IfReq {
        name: [0; IFNAMSIZ],
        flags: IFF_TAP | IFF_NO_PI,
        _pad: [0; 14],
    };
    for (dst, src) in ifr.name.iter_mut().zip(requested_name.bytes()) {
        *dst = src as libc::c_char;
    }

    let ret = unsafe { libc::ioctl(fd, TUNSETIFF, &mut ifr as *mut IfReq) };
    if ret < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }

    let name = ifr
        .name
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8 as char)
        .collect();

    // SAFETY: `fd` was just opened above and TUNSETIFF succeeded; it's a
    // valid, uniquely-owned fd from here on.
    let file = unsafe { File::from_raw_fd(fd) };
    Ok((file, name))
}
