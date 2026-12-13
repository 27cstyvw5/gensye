use super::policy::Resources;

pub(super) fn snapshot() -> Resources {
    let logical = std::thread::available_parallelism().ok().map(usize::from);
    let (logical_cpus, cores) = cpu_capacity(logical);
    Resources {
        logical_cpus,
        cores,
        available_bytes: available_memory(),
    }
}

#[cfg(windows)]
fn cpu_capacity(logical: Option<usize>) -> (Option<usize>, Option<usize>) {
    use windows_sys::Win32::System::{
        SystemInformation::{
            GetLogicalProcessorInformation, RelationProcessorCore,
            SYSTEM_LOGICAL_PROCESSOR_INFORMATION,
        },
        Threading::{GetCurrentProcess, GetProcessAffinityMask},
    };

    let (mut process, mut system) = (0, 0);
    // Both output words are live for the duration of this call. The handle
    // is a pseudo-handle for this process and does not need closing.
    if unsafe { GetProcessAffinityMask(GetCurrentProcess(), &mut process, &mut system) } != 0
        && process != 0
    {
        let affinity = process.count_ones() as usize;
        let logical = logical.map_or(affinity, |count| count.min(affinity));
        let mut records = [SYSTEM_LOGICAL_PROCESSOR_INFORMATION::default(); 96];
        let mut length = size_of_val(&records) as u32;
        // The aligned fixed-size buffer covers common single-group hosts.
        // Larger or unsupported topologies fall back to the logical count.
        if unsafe { GetLogicalProcessorInformation(records.as_mut_ptr(), &mut length) } != 0
            && (length as usize).is_multiple_of(size_of::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION>())
            && let Some(entries) =
                records.get(..length as usize / size_of::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION>())
        {
            let cores = entries
                .iter()
                .filter(|info| {
                    info.Relationship == RelationProcessorCore && info.ProcessorMask & process != 0
                })
                .count();
            if cores != 0 {
                return (Some(logical), Some(cores.min(logical)));
            }
        }
        return (Some(logical), None);
    }
    (logical, None)
}

#[cfg(target_os = "macos")]
fn cpu_capacity(logical: Option<usize>) -> (Option<usize>, Option<usize>) {
    let mut cores: libc::c_uint = 0;
    let mut size = size_of_val(&cores);
    // SAFETY: the name is NUL terminated and the output buffer matches its size.
    let status = unsafe {
        libc::sysctlbyname(
            c"hw.physicalcpu".as_ptr(),
            (&mut cores as *mut libc::c_uint).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if status == 0 && size == size_of_val(&cores) && cores != 0 {
        return (logical, logical.map(|count| count.min(cores as usize)));
    }
    (logical, None)
}

#[cfg(not(any(windows, target_os = "macos")))]
fn cpu_capacity(logical: Option<usize>) -> (Option<usize>, Option<usize>) {
    (logical, None)
}

#[cfg(windows)]
fn available_memory() -> Option<usize> {
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetPerformanceInfo, PERFORMANCE_INFORMATION,
    };

    let mut info = PERFORMANCE_INFORMATION::default();
    // The writable buffer is exactly the size requested by the OS API.
    if unsafe { K32GetPerformanceInfo(&mut info, size_of::<PERFORMANCE_INFORMATION>() as u32) } == 0
        || info.PageSize == 0
    {
        return None;
    }
    info.PhysicalAvailable
        .min(info.CommitLimit.saturating_sub(info.CommitTotal))
        .checked_mul(info.PageSize)
}

#[cfg(target_os = "linux")]
fn available_memory() -> Option<usize> {
    let meminfo = read_bounded("/proc/meminfo", 8192)?;
    let physical = meminfo.lines().find_map(|line| {
        let value = line.strip_prefix("MemAvailable:")?;
        value
            .split_whitespace()
            .next()?
            .parse::<usize>()
            .ok()?
            .checked_mul(1024)
    })?;
    let cgroups = read_bounded("/proc/self/cgroup", 8192)?;
    let Some(relative) = cgroups.lines().find_map(|line| line.strip_prefix("0::")) else {
        // A v1 memory controller can have a lower limit than /proc/meminfo.
        return None;
    };
    let root = std::path::Path::new("/sys/fs/cgroup");
    let mut path = root.join(relative.strip_prefix('/')?);
    if path
        .components()
        .any(|part| part == std::path::Component::ParentDir)
    {
        return None;
    }
    let mut available = physical;
    loop {
        let max = read_bounded(path.join("memory.max"), 64);
        match max.as_deref().map(str::trim) {
            Some("max") => {}
            Some(value) => {
                let max = value.parse::<usize>().ok()?;
                let current = read_bounded(path.join("memory.current"), 64)?;
                available = available.min(max.saturating_sub(current.trim().parse().ok()?));
            }
            None if path == root => break,
            None => return None,
        }
        if path == root || !path.pop() {
            break;
        }
    }
    Some(available)
}

#[cfg(target_os = "linux")]
fn read_bounded(path: impl AsRef<std::path::Path>, limit: u64) -> Option<String> {
    use std::{fs::File, io::Read};

    let mut text = String::new();
    File::open(path)
        .ok()?
        .take(limit)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

#[cfg(target_os = "macos")]
#[allow(deprecated)] // libc retains these Darwin Mach port bindings.
fn available_memory() -> Option<usize> {
    unsafe extern "C" {
        fn mach_port_deallocate(
            task: libc::mach_port_t,
            name: libc::mach_port_t,
        ) -> libc::kern_return_t;
    }

    // SAFETY: sysconf takes a scalar and returns the system page size.
    let page_size = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).ok()?;
    let mut stats = std::mem::MaybeUninit::<libc::vm_statistics64>::zeroed();
    let mut count = libc::HOST_VM_INFO64_COUNT;
    // SAFETY: host_statistics64 gets a correctly aligned buffer with capacity
    // measured in integer words. Release the host port even on query failure.
    let status = unsafe {
        let host = libc::mach_host_self();
        let result = libc::host_statistics64(
            host,
            libc::HOST_VM_INFO64,
            stats.as_mut_ptr().cast(),
            &mut count,
        );
        mach_port_deallocate(libc::mach_task_self(), host);
        result
    };
    if status != libc::KERN_SUCCESS || count == 0 {
        return None;
    }
    // Older kernels return shorter revisions of this structure. The first
    // word is free_count in every revision.
    // SAFETY: a successful call returned at least one word, and free_count is
    // that first word. Read it without requiring the rest of the buffer.
    let free_count = unsafe { (&raw const (*stats.as_ptr()).free_count).read() };
    // Use free pages and keep the existing policy headroom. Reclaimable and
    // compressed pages may be unavailable to a new authorization worker.
    (free_count as usize).checked_mul(page_size)
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn available_memory() -> Option<usize> {
    None
}
