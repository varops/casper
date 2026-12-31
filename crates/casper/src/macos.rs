//! Host readings on macOS, through the kernel calls Activity Monitor uses.
use std::{ffi::CStr, mem, ptr, sync::OnceLock};

/// `mach_host_self` returns a new send right on every call, so it is asked once.
fn host() -> libc::mach_port_t {
    static HOST: OnceLock<libc::mach_port_t> = OnceLock::new();
    #[allow(deprecated)] // The replacement is another crate for one function.
    *HOST.get_or_init(|| unsafe { libc::mach_host_self() })
}

fn sysctl_bytes(name: &CStr) -> Option<Vec<u8>> {
    let mut size = 0;
    // SAFETY: a null buffer only asks for the size.
    let status = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            ptr::null_mut(),
            &mut size,
            ptr::null_mut(),
            0,
        )
    };
    if status != 0 || size == 0 || size > 4096 {
        return None;
    }
    let mut data = vec![0_u8; size];
    // SAFETY: the buffer is `size` bytes long, and the kernel writes at most that.
    let status = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            data.as_mut_ptr().cast(),
            &mut size,
            ptr::null_mut(),
            0,
        )
    };
    data.truncate(size);
    (status == 0).then_some(data)
}

pub fn sysctl_text(name: &CStr) -> Option<String> {
    let data = sysctl_bytes(name)?;
    let text = CStr::from_bytes_until_nul(&data).ok()?.to_str().ok()?;
    (!text.is_empty()).then(|| text.to_owned())
}

fn sysctl_number(name: &CStr) -> Option<u64> {
    let data = sysctl_bytes(name)?;
    match data.len() {
        4 => Some(u32::from_ne_bytes(data.try_into().ok()?).into()),
        8 => Some(u64::from_ne_bytes(data.try_into().ok()?)),
        _ => None,
    }
}

pub fn logical_cpus() -> usize {
    sysctl_number(c"hw.logicalcpu").map_or(0, |n| n as usize)
}

/// Total and idle ticks since boot. The counters are 32-bit and wrap, which the
/// caller already treats as one unknown reading.
pub fn cpu() -> Option<(u64, u64)> {
    // SAFETY: the struct is plain integers, and `count` gives its size in words.
    let info = unsafe {
        let mut info: libc::host_cpu_load_info = mem::zeroed();
        let mut count = libc::HOST_CPU_LOAD_INFO_COUNT;
        let status = libc::host_statistics64(
            host(),
            libc::HOST_CPU_LOAD_INFO,
            (&raw mut info).cast(),
            &mut count,
        );
        (status == libc::KERN_SUCCESS).then_some(info)?
    };
    let total = info.cpu_ticks.iter().map(|n| u64::from(*n)).sum();
    Some((total, info.cpu_ticks[libc::CPU_STATE_IDLE as usize].into()))
}

/// Total and available bytes. macOS keeps memory full of files it can drop, so
/// "not free" says nothing. Used is what Activity Monitor calls used: app
/// memory, wired memory and the compressor.
pub fn memory() -> Option<(u64, u64)> {
    let total = sysctl_number(c"hw.memsize")?;
    let page = sysctl_number(c"hw.pagesize")?;
    // SAFETY: the struct is plain integers, and `count` gives its size in words.
    let stats = unsafe {
        let mut stats: libc::vm_statistics64 = mem::zeroed();
        let mut count = libc::HOST_VM_INFO64_COUNT;
        let status = libc::host_statistics64(
            host(),
            libc::HOST_VM_INFO64,
            (&raw mut stats).cast(),
            &mut count,
        );
        (status == libc::KERN_SUCCESS).then_some(stats)?
    };
    available(
        total,
        page,
        stats.internal_page_count.into(),
        stats.purgeable_count.into(),
        stats.wire_count.into(),
        stats.compressor_page_count.into(),
    )
}

fn available(
    total: u64,
    page: u64,
    internal: u64,
    purgeable: u64,
    wired: u64,
    compressor: u64,
) -> Option<(u64, u64)> {
    let pages = internal
        .saturating_sub(purgeable)
        .checked_add(wired)?
        .checked_add(compressor)?;
    let used = pages.checked_mul(page)?;
    // The counters are not read at one instant, so they can exceed the total.
    (total > 0).then(|| (total, total.saturating_sub(used)))
}

/// Every process this user may name, unsorted.
pub fn processes() -> Vec<(u32, String)> {
    // SAFETY: a null buffer only asks how many there are.
    let expected = unsafe { libc::proc_listallpids(ptr::null_mut(), 0) };
    let Ok(expected) = usize::try_from(expected) else {
        return Vec::new();
    };
    let mut pids = vec![0 as libc::pid_t; expected + 64];
    // SAFETY: the size passed is the buffer's own, in bytes.
    let count = unsafe {
        libc::proc_listallpids(
            pids.as_mut_ptr().cast(),
            mem::size_of_val(pids.as_slice()) as libc::c_int,
        )
    };
    pids.truncate(usize::try_from(count).unwrap_or(0));
    pids.into_iter()
        .filter_map(|pid| {
            let mut name = [0_u8; 256];
            // SAFETY: the size passed is the buffer's own.
            let length =
                unsafe { libc::proc_name(pid, name.as_mut_ptr().cast(), name.len() as u32) };
            let length = usize::try_from(length).ok().filter(|n| *n > 0)?;
            let name = String::from_utf8_lossy(name.get(..length)?).into_owned();
            Some((u32::try_from(pid).ok()?, name))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropped_caches_count_as_available() {
        // 1000 pages of 10 bytes: 300 app (50 purgeable), 100 wired, 50 compressed.
        assert_eq!(
            available(10_000, 10, 300, 50, 100, 50),
            Some((10_000, 6_000))
        );
        assert_eq!(available(1_000, 10, 300, 0, 100, 50), Some((1_000, 0)));
    }

    #[test]
    fn this_mac_answers() {
        let (total, free) = memory().unwrap();
        assert!(free > 0 && free < total);
        let (ticks, idle) = cpu().unwrap();
        assert!(idle > 0 && idle < ticks);
        assert!(logical_cpus() > 0);
        let own = std::process::id();
        assert!(processes().iter().any(|(pid, _)| *pid == own));
    }
}
