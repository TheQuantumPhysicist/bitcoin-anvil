//! The clock seam: the single home of every real clock read in the crate.
//!
//! - Consumers take `&impl Clock` and never touch `now()` themselves, so a
//!   test can inject a controlled clock and behavior stays replayable (the
//!   hermetic-testing contract).
//! - `RealClock` carries the sanctioned exemption for the one read the
//!   client genuinely needs: the monotonic instant for the shared deadline.

use std::time::Instant;

/// Injectable clock for deadline arithmetic.
pub trait Clock {
    /// The current monotonic instant, for the shared deadline.
    fn monotonic_now(&self) -> Instant;
}

/// The real clock: the crate's only sanctioned `now()` read.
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
}
