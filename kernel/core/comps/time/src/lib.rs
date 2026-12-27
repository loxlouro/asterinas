// SPDX-License-Identifier: MPL-2.0

//! The system time of Asterinas.

#![no_std]
#![deny(unsafe_code)]

extern crate alloc;

use alloc::sync::Arc;
use core::time::Duration;

use component::{ComponentInitError, init_component};
use rtc::Driver;
use spin::Once;

// Set this crate's log prefix for `ostd::log`.
macro_rules! __log_prefix {
    () => {
        "time: "
    };
}

mod clocksource;
mod rtc;
mod system_time;
mod tsc;

pub use clocksource::{ClockSource, Instant};
pub use system_time::SystemTime;

pub static VDSO_DATA_HIGH_RES_UPDATE_FN: Once<fn(Instant, u64)> = Once::new();

static RTC_DRIVER: Once<Arc<dyn Driver + Send + Sync>> = Once::new();

#[init_component]
fn time_init() -> Result<(), ComponentInitError> {
    let rtc = rtc::init_rtc_driver();
    RTC_DRIVER.call_once(|| rtc);
    tsc::init();
    Ok(())
}

static START_TIME: Once<SystemTime> = Once::new();

/// Returns the start time, which is the system time when calibrating.
pub fn read_start_time() -> SystemTime {
    *START_TIME.get().unwrap()
}

/// Returns the monotonic time from the TSC clocksource.
pub fn read_monotonic_time() -> Duration {
    let instant = tsc::read_instant();
    Duration::new(instant.secs(), instant.nanos())
}

/// Returns the current system time.
pub fn read_system_time() -> SystemTime {
    let base = read_start_time().since_epoch() + read_monotonic_time();
    let offset = system_time::offset_nanos();
    if offset >= 0 {
        SystemTime::new(base + Duration::from_nanos(offset as u64))
    } else {
        SystemTime::new(base.saturating_sub(Duration::from_nanos((-offset) as u64)))
    }
}

/// Sets the current system time (requires `CAP_SYS_TIME`).
pub fn set_system_time(time: SystemTime) {
    let base = read_start_time().since_epoch() + read_monotonic_time();
    let target = time.since_epoch();
    let offset = target.as_nanos() as i128 - base.as_nanos() as i128;
    system_time::set_offset_nanos(offset);
}

/// Returns the default (TSC) clocksource.
pub fn default_clocksource() -> Arc<ClockSource> {
    tsc::CLOCK.get().unwrap().clone()
}
