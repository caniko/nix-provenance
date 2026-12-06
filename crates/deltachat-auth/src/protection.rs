use super::{Failure, Result};

pub(super) fn acquire() -> Result<()> {
    let dumps = Failure::invalid("Cannot disable Delta Chat credential dumps");
    // The filter and core limit survive exec into the Core RPC server.
    std::fs::write("/proc/self/coredump_filter", "0\n").map_err(|_| dumps)?;
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: prctl takes integer arguments here; setrlimit reads a valid rlimit.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0
        || unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0
    {
        return Err(dumps);
    }

    let lock = Failure::invalid("Cannot lock credential memory; check the process memlock limit");
    // SAFETY: mlockall accepts flags and retains no pointer.
    if unsafe { libc::mlockall(libc::MCL_FUTURE | libc::MCL_ONFAULT) } != 0 {
        return Err(lock);
    }
    let maps = std::fs::read_to_string("/proc/self/maps").map_err(|_| lock)?;
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let range = fields.next().ok_or(lock)?;
        if !fields.next().ok_or(lock)?.contains('w') {
            continue;
        }
        let (start, end) = range.split_once('-').ok_or(lock)?;
        let start = usize::from_str_radix(start, 16).map_err(|_| lock)?;
        let end = usize::from_str_radix(end, 16).map_err(|_| lock)?;
        let length = end.checked_sub(start).ok_or(lock)?;
        // SAFETY: this is an existing writable mapping reported by the kernel;
        // the adapter is still single-threaded, and mlock retains no pointer.
        if unsafe { libc::mlock(start as *const libc::c_void, length) } != 0 {
            return Err(lock);
        }
    }
    Ok(())
}
