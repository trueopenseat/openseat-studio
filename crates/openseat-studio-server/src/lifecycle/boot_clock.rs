// From the Hub, `crates/openseat-store/src/hold.rs` (`lease_clock`) at
// 489131b37549fe6f0b7360abc048ff3f370f41a9.

//! The clock by which the holder of a lease counts.

use std::time::Duration;

/// The time since the machine started. It never jumps, and it goes on while
/// the machine is suspended, so that a limit counted by it is not reached
/// later than the lease ends in the store.
pub(super) fn boot_clock() -> Duration {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    Duration::new(
        u64::try_from(now.tv_sec).unwrap_or(0),
        u32::try_from(now.tv_nsec).unwrap_or(0),
    )
}
