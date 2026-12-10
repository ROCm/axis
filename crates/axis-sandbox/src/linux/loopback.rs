// Copyright 2026 Advanced Micro Devices, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Private loopback networking for `network.mode: loopback`.
//!
//! The sandbox child enters a new user namespace, which maps only its own
//! user and group, and a new network namespace, then brings up `lo`. The
//! workload can listen and connect on its own 127.0.0.1 and ::1 and has no
//! other interface, so it reaches neither the host's loopback nor any other
//! network. No privilege is needed: the capabilities the child holds inside
//! its new user namespace are dropped before exec, and seccomp refuses any
//! further namespace change.

use std::io::Write;

/// Longest map line: two decimal u32 values, the count and separators.
const MAP_LINE_CAPACITY: usize = 32;

const IFNAMSIZ: usize = 16;

/// `struct ifreq` as the kernel reads it for `SIOCGIFFLAGS` and
/// `SIOCSIFFLAGS`: a name, then a union whose first member here is the flags.
#[repr(C)]
struct IfreqFlags {
    name: [u8; IFNAMSIZ],
    flags: libc::c_short,
    _union_rest: [u8; 22],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoopbackSetupError {
    /// Creating or mapping the user and network namespaces failed.
    EnterNamespaces(i32),
    /// The namespaces exist but `lo` could not be brought up.
    BringUpLoopback(i32),
}

/// What the child needs to enter its private loopback, prepared before fork
/// so the child does not allocate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PrivateLoopback {
    uid_map: MapLine,
    gid_map: MapLine,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MapLine {
    bytes: [u8; MAP_LINE_CAPACITY],
    len: usize,
}

impl MapLine {
    /// The single-line identity map "`id` `id` 1": the id inside the new
    /// namespace is the same id outside it.
    fn identity(id: u32) -> Self {
        let mut bytes = [0u8; MAP_LINE_CAPACITY];
        let mut cursor = std::io::Cursor::new(&mut bytes[..]);
        writeln!(cursor, "{id} {id} 1").expect("map line fits its buffer");
        let len = usize::try_from(cursor.position()).expect("map line length fits usize");
        Self { bytes, len }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl PrivateLoopback {
    /// Maps the effective user and group the child runs as.
    pub(crate) fn for_current_ids() -> Self {
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        Self::for_ids(uid, gid)
    }

    fn for_ids(uid: u32, gid: u32) -> Self {
        Self {
            uid_map: MapLine::identity(uid),
            gid_map: MapLine::identity(gid),
        }
    }

    /// Enters the private user and network namespaces and brings up `lo`.
    ///
    /// # Safety
    ///
    /// Call only in a single-threaded child between fork and exec. It makes
    /// raw syscalls and does not allocate.
    pub(crate) unsafe fn enter(&self) -> Result<(), LoopbackSetupError> {
        unsafe {
            if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) < 0 {
                return Err(LoopbackSetupError::EnterNamespaces(errno()));
            }
            write_proc_file(c"/proc/self/uid_map", self.uid_map.as_bytes())
                .map_err(LoopbackSetupError::EnterNamespaces)?;
            write_proc_file(c"/proc/self/setgroups", b"deny")
                .map_err(LoopbackSetupError::EnterNamespaces)?;
            write_proc_file(c"/proc/self/gid_map", self.gid_map.as_bytes())
                .map_err(LoopbackSetupError::EnterNamespaces)?;
            bring_up_loopback().map_err(LoopbackSetupError::BringUpLoopback)
        }
    }
}

unsafe fn write_proc_file(path: &std::ffi::CStr, contents: &[u8]) -> Result<(), i32> {
    unsafe {
        let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(errno());
        }
        let written = libc::write(fd, contents.as_ptr().cast(), contents.len());
        let result = if written < 0 {
            Err(errno())
        } else if written as usize != contents.len() {
            Err(libc::EIO)
        } else {
            Ok(())
        };
        libc::close(fd);
        result
    }
}

unsafe fn bring_up_loopback() -> Result<(), i32> {
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(errno());
        }
        let mut request = IfreqFlags {
            name: [0; IFNAMSIZ],
            flags: 0,
            _union_rest: [0; 22],
        };
        request.name[..2].copy_from_slice(b"lo");
        let request_ptr: *mut IfreqFlags = &mut request;
        let result = if libc::ioctl(fd, libc::SIOCGIFFLAGS as _, request_ptr) < 0 {
            Err(errno())
        } else {
            (*request_ptr).flags |= libc::IFF_UP as libc::c_short;
            if libc::ioctl(fd, libc::SIOCSIFFLAGS as _, request_ptr) < 0 {
                Err(errno())
            } else {
                Ok(())
            }
        };
        libc::close(fd);
        result
    }
}

fn errno() -> i32 {
    super::current_errno()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ifreq_matches_the_kernel_layout() {
        assert_eq!(std::mem::size_of::<IfreqFlags>(), 40);
        assert_eq!(std::mem::offset_of!(IfreqFlags, flags), IFNAMSIZ);
    }

    #[test]
    fn identity_map_names_the_same_id_inside_and_outside() {
        let loopback = PrivateLoopback::for_ids(1000, 1001);
        assert_eq!(loopback.uid_map.as_bytes(), b"1000 1000 1\n");
        assert_eq!(loopback.gid_map.as_bytes(), b"1001 1001 1\n");

        let widest = PrivateLoopback::for_ids(u32::MAX, u32::MAX);
        assert_eq!(widest.uid_map.as_bytes(), b"4294967295 4294967295 1\n");
    }
}
