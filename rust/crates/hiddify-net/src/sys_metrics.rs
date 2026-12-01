use std::io;
use std::net::IpAddr;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SocketOwnerInfo {
    pub pid: u32,
    pub uid: i32,
    pub user_name: String,
    pub process_name: String,
    pub process_path: String,
}

/// Duplicates a POSIX file descriptor with `FD_CLOEXEC` set so `sing-tun` can close its own copy
/// on shutdown without invalidating an external owner's descriptor (e.g. `NEPacketTunnelFlow`).
pub fn dup_fd(fd: i32) -> io::Result<i32> {
    #[cfg(unix)]
    {
        if fd < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid file descriptor: {fd}"),
            ));
        }
        // SAFETY: `dup` and `fcntl` on caller-supplied fd.
        let new_fd = unsafe { libc::dup(fd) };
        if new_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            let flags = libc::fcntl(new_fd, libc::F_GETFD);
            if flags >= 0 {
                let _ = libc::fcntl(new_fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
        }
        Ok(new_fd)
    }
    #[cfg(not(unix))]
    {
        Ok(fd)
    }
}

/// Scans open file descriptors `0..1024` for a Darwin `utun` kernel control socket
/// (`LibboxGetTunnelFileDescriptor` parity for Apple `NEPacketTunnelProvider`).
pub fn find_utun_fd() -> i32 {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        const SYSPROTO_CONTROL: libc::c_int = 2;
        const UTUN_OPT_IFNAME: libc::c_int = 2;

        for fd in 0..1024 {
            let mut buf = [0u8; 32];
            let mut len = buf.len() as libc::socklen_t;
            // SAFETY: `getsockopt` probes whether `fd` is a valid `utun` control socket.
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    SYSPROTO_CONTROL,
                    UTUN_OPT_IFNAME,
                    buf.as_mut_ptr().cast(),
                    &mut len,
                )
            };
            if rc == 0 && len >= 5 && &buf[..4] == b"utun" {
                return fd;
            }
        }
        -1
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        -1
    }
}

/// Returns the current process memory footprint in bytes (`phys_footprint` on Apple platforms to
/// match iOS/macOS Jetsam accounting, RSS on Linux/Android/Windows).
pub fn process_memory_bytes() -> u64 {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        darwin_phys_footprint()
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            if let Some(rss_pages) = statm
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u64>().ok())
            {
                let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
                let ps = if page_size > 0 { page_size as u64 } else { 4096 };
                return rss_pages.saturating_mul(ps);
            }
        }
        0
    }
    #[cfg(target_os = "windows")]
    {
        windows_working_set()
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        target_os = "android",
        target_os = "windows"
    )))]
    {
        0
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn darwin_phys_footprint() -> u64 {
    // `TASK_VM_INFO` = 22 on XNU; `phys_footprint` is at a stable ABI offset in `task_vm_info_data_t`.
    const TASK_VM_INFO: libc::c_int = 22;

    #[repr(C)]
    struct TaskVmInfo {
        virtual_size: u64,
        region_count: i32,
        page_size: i32,
        resident_size: u64,
        resident_size_peak: u64,
        device: u64,
        device_peak: u64,
        internal: u64,
        internal_peak: u64,
        external: u64,
        external_peak: u64,
        reusable: u64,
        reusable_peak: u64,
        purgeable_volatile_pmap: u64,
        purgeable_volatile_resident: u64,
        purgeable_volatile_virtual: u64,
        compressed: u64,
        compressed_peak: u64,
        compressed_lifetime: u64,
        phys_footprint: u64,
        // Trailing rev2+ fields padding so XNU accepts full `TASK_VM_INFO_COUNT` if needed.
        _extra: [u64; 24],
    }

    unsafe extern "C" {
        fn mach_task_self() -> u32;
        fn task_info(
            target_task: u32,
            flavor: libc::c_int,
            task_info_out: *mut u32,
            task_info_out_cnt: *mut u32,
        ) -> libc::c_int;
    }

    let mut info: TaskVmInfo = unsafe { std::mem::zeroed() };
    // `TASK_VM_INFO_REV1_COUNT` (up through `phys_footprint`) is `(offset_of_extra / 4)` = 38 natural_t words.
    let mut count: u32 = ((std::mem::size_of::<TaskVmInfo>() - std::mem::size_of::<[u64; 24]>())
        / std::mem::size_of::<u32>()) as u32;
    let kr = unsafe {
        task_info(
            mach_task_self(),
            TASK_VM_INFO,
            (&mut info as *mut TaskVmInfo).cast::<u32>(),
            &mut count,
        )
    };
    if kr == 0 && info.phys_footprint > 0 {
        return info.phys_footprint;
    }
    if kr == 0 && info.resident_size > 0 {
        return info.resident_size;
    }
    0
}

#[cfg(target_os = "windows")]
fn windows_working_set() -> u64 {
    #[repr(C)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn K32GetProcessMemoryInfo(
            process: *mut core::ffi::c_void,
            ppsmem_counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }

    let mut pmc: ProcessMemoryCounters = unsafe { std::mem::zeroed() };
    pmc.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) };
    if ok != 0 {
        pmc.working_set_size as u64
    } else {
        0
    }
}

/// Resolves the owning process of a local TCP (`6`) or UDP (`17`) socket on macOS via `libproc`.
pub fn find_socket_owner(
    ip_protocol: i32,
    source_ip: IpAddr,
    source_port: u16,
) -> Option<SocketOwnerInfo> {
    #[cfg(target_os = "macos")]
    {
        macos_find_socket_owner(ip_protocol, source_ip, source_port)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (ip_protocol, source_ip, source_port);
        None
    }
}

#[cfg(target_os = "macos")]
fn macos_find_socket_owner(
    ip_protocol: i32,
    source_ip: IpAddr,
    source_port: u16,
) -> Option<SocketOwnerInfo> {
    // Verified XNU 64-bit `struct socket_fdinfo` (`<sys/proc_info.h>`) layout constants:
    const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
    const SOCKINFO_IN: i32 = 1;
    const SOCKINFO_TCP: i32 = 2;
    const SOCKET_FDINFO_SIZE: usize = 792;
    const OFF_VST_UID: usize = 40;
    const OFF_SOI_PROTOCOL: usize = 180;
    const OFF_SOI_KIND: usize = 256;
    const OFF_SOI_PROTO_INI: usize = 264;
    const OFF_INSI_LPORT: usize = OFF_SOI_PROTO_INI + 4;
    const OFF_INSI_VFLAG: usize = OFF_SOI_PROTO_INI + 24;
    const OFF_INSI_LADDR_V6: usize = OFF_SOI_PROTO_INI + 48;
    const OFF_INSI_LADDR_V4: usize = OFF_INSI_LADDR_V6 + 12;

    if source_port == 0 || (ip_protocol != libc::IPPROTO_TCP && ip_protocol != libc::IPPROTO_UDP) {
        return None;
    }

    let num_bytes = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if num_bytes <= 0 {
        return None;
    }
    let cap = (num_bytes as usize) * 2 + 64;
    let mut pids = vec![0i32; cap];
    let count = unsafe {
        libc::proc_listallpids(
            pids.as_mut_ptr().cast(),
            (pids.len() * std::mem::size_of::<i32>()) as libc::c_int,
        )
    };
    if count <= 0 {
        return None;
    }
    pids.truncate(count as usize);

    let want_port_be = source_port.to_be();
    let mut fallback_wildcard_pid: Option<(i32, u32)> = None;

    for &pid in &pids {
        if pid <= 0 {
            continue;
        }
        let buf_size = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDLISTFDS,
                0,
                std::ptr::null_mut(),
                0,
            )
        };
        if buf_size <= 0 {
            continue;
        }
        let fd_elem_size = std::mem::size_of::<libc::proc_fdinfo>();
        let fd_cap = (buf_size as usize) / fd_elem_size + 16;
        let mut fds: Vec<libc::proc_fdinfo> = vec![unsafe { std::mem::zeroed() }; fd_cap];
        let actual_bytes = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast(),
                (fds.len() * fd_elem_size) as libc::c_int,
            )
        };
        if actual_bytes <= 0 {
            continue;
        }
        let fd_count = (actual_bytes as usize) / fd_elem_size;
        for fd_item in &fds[..fd_count] {
            if fd_item.proc_fdtype != (libc::PROX_FDTYPE_SOCKET as u32) {
                continue;
            }
            let mut raw = [0u8; SOCKET_FDINFO_SIZE];
            let got = unsafe {
                libc::proc_pidfdinfo(
                    pid,
                    fd_item.proc_fd,
                    PROC_PIDFDSOCKETINFO,
                    raw.as_mut_ptr().cast(),
                    SOCKET_FDINFO_SIZE as libc::c_int,
                )
            };
            if (got as usize) < SOCKET_FDINFO_SIZE {
                continue;
            }
            let soi_kind = i32::from_ne_bytes(raw[OFF_SOI_KIND..OFF_SOI_KIND + 4].try_into().unwrap());
            let soi_proto =
                i32::from_ne_bytes(raw[OFF_SOI_PROTOCOL..OFF_SOI_PROTOCOL + 4].try_into().unwrap());
            let matches_kind = if ip_protocol == libc::IPPROTO_TCP {
                soi_kind == SOCKINFO_TCP
            } else {
                soi_kind == SOCKINFO_IN && soi_proto == libc::IPPROTO_UDP
            };
            if !matches_kind {
                continue;
            }
            let lport_raw =
                i32::from_ne_bytes(raw[OFF_INSI_LPORT..OFF_INSI_LPORT + 4].try_into().unwrap()) as u16;
            if lport_raw != want_port_be {
                continue;
            }
            let uid = i32::from_ne_bytes(raw[OFF_VST_UID..OFF_VST_UID + 4].try_into().unwrap());
            let vflag = raw[OFF_INSI_VFLAG];
            let v4_bytes: [u8; 4] = raw[OFF_INSI_LADDR_V4..OFF_INSI_LADDR_V4 + 4].try_into().unwrap();
            let v6_bytes: [u8; 16] =
                raw[OFF_INSI_LADDR_V6..OFF_INSI_LADDR_V6 + 16].try_into().unwrap();
            if raw_sockinfo_matches_ip(vflag, v4_bytes, v6_bytes, source_ip) {
                return Some(build_darwin_owner(pid as u32, uid));
            }
            if raw_sockinfo_is_unspecified(vflag, v4_bytes, v6_bytes)
                && fallback_wildcard_pid.is_none()
            {
                fallback_wildcard_pid = Some((uid, pid as u32));
            }
        }
    }

    fallback_wildcard_pid.map(|(uid, pid)| build_darwin_owner(pid, uid))
}

#[cfg(target_os = "macos")]
fn raw_sockinfo_matches_ip(
    vflag: u8,
    v4_bytes: [u8; 4],
    v6_bytes: [u8; 16],
    want: IpAddr,
) -> bool {
    match want {
        IpAddr::V4(v4) => {
            if (vflag & 0x1) != 0 && std::net::Ipv4Addr::from(v4_bytes) == v4 {
                return true;
            }
            if (vflag & 0x2) != 0 {
                if let Some(mapped) = std::net::Ipv6Addr::from(v6_bytes).to_ipv4_mapped() {
                    return mapped == v4;
                }
            }
            false
        }
        IpAddr::V6(v6) => (vflag & 0x2) != 0 && std::net::Ipv6Addr::from(v6_bytes) == v6,
    }
}

#[cfg(target_os = "macos")]
fn raw_sockinfo_is_unspecified(vflag: u8, v4_bytes: [u8; 4], v6_bytes: [u8; 16]) -> bool {
    ((vflag & 0x1) != 0 && v4_bytes == [0u8; 4]) || ((vflag & 0x2) != 0 && v6_bytes == [0u8; 16])
}

#[cfg(target_os = "macos")]
fn build_darwin_owner(pid: u32, uid: i32) -> SocketOwnerInfo {
    let mut path_buf = [0u8; 4096];
    let path_len = unsafe {
        libc::proc_pidpath(
            pid as libc::c_int,
            path_buf.as_mut_ptr().cast(),
            path_buf.len() as u32,
        )
    };
    let process_path = if path_len > 0 {
        String::from_utf8_lossy(&path_buf[..path_len as usize]).into_owned()
    } else {
        String::new()
    };
    let process_name = std::path::Path::new(&process_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();

    let user_name = lookup_unix_username(uid as libc::uid_t);
    SocketOwnerInfo {
        pid,
        uid,
        user_name,
        process_name,
        process_path,
    }
}

#[cfg(target_os = "macos")]
fn lookup_unix_username(uid: libc::uid_t) -> String {
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let mut buf = vec![0u8; 4096];
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            &mut pwd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut result,
        )
    };
    if rc == 0 && !result.is_null() && !pwd.pw_name.is_null() {
        unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) }
            .to_string_lossy()
            .into_owned()
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_bytes_is_positive_on_supported_os() {
        let mem = process_memory_bytes();
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "linux",
            target_os = "windows"
        ))]
        assert!(mem > 100_000, "expected positive memory footprint, got {mem}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn finds_own_tcp_listener_process_owner() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let src = stream.local_addr().unwrap();
        let owner = find_socket_owner(libc::IPPROTO_TCP, src.ip(), src.port())
            .expect("should resolve own socket owner");
        assert_eq!(owner.pid, std::process::id());
        assert!(!owner.process_path.is_empty());
    }
}
