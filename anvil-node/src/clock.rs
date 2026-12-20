//! The clock seam: the single home of every real clock read in the crate.
//!
//! - Consumers take `&impl Clock` and never touch `now()` themselves, so a
//!   test can inject a controlled clock and behavior stays replayable (the
//!   hermetic-testing contract).
//! - `RealClock` carries the sanctioned exemptions for the two reads the
//!   probe genuinely needs: the monotonic instant (deadlines, latency
//!   marks) and the wall clock (the version message's timestamp field).

use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Injectable clock for deadline arithmetic and the version timestamp.
pub trait Clock {
    /// The current monotonic instant, for deadlines and latency marks.
    fn monotonic_now(&self) -> Instant;

    /// Wall-clock Unix seconds for the version message's timestamp field;
    /// `None` when the system clock is set before the Unix epoch.
    fn unix_seconds(&self) -> Option<u64>;
}

/// The real clock: the crate's only sanctioned `now()` reads.
pub struct RealClock;

impl Clock for RealClock {
    #[cfg_attr(
        samlinter,
        expect(
            system_time_now,
            reason = "the sanctioned monotonic read: this crate's one clock seam"
        )
    )]
    fn monotonic_now(&self) -> Instant {
        Instant::now()
    }

    #[cfg_attr(
        samlinter,
        expect(
            system_time_now,
            reason = "the sanctioned wall-clock read: the version message's timestamp field"
        )
    )]
    fn unix_seconds(&self) -> Option<u64> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|since_epoch| since_epoch.as_secs())
    }
}
