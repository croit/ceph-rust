// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! utime_t / ceph_timespec / chrono-style times (spec section 6).

use crate::buf::BufMut;
use crate::dec::{Decode, Decoder};
use crate::enc::{Encode, Encoder};
use crate::error::Result;

/// utime_t == ceph_timespec == default encoding of real_time: u32 sec, u32 nsec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct UTime {
    pub sec: u32,
    pub nsec: u32,
}

impl UTime {
    pub const fn new(sec: u32, nsec: u32) -> Self {
        UTime { sec, nsec }
    }
    /// Carry nsec > 1e9 into sec, seconds capped at `u32::MAX` (classic `utime_t` normalization: exactly 1e9 nsec is
    /// left as is, a carry never wraps into the past).
    pub fn normalized(self) -> Self {
        if self.nsec > 1_000_000_000 {
            UTime {
                sec: self.sec.saturating_add(self.nsec / 1_000_000_000),
                nsec: self.nsec % 1_000_000_000,
            }
        } else {
            self
        }
    }
    /// `self + d` like classic `utime_t` addition: seconds saturate at `u32::MAX`, nsec add (wrapping like the u32
    /// field) and are then normalized.
    pub fn saturating_add(self, d: UTime) -> Self {
        UTime {
            sec: self.sec.saturating_add(d.sec),
            nsec: self.nsec.wrapping_add(d.nsec),
        }
        .normalized()
    }
    pub fn as_nanos(&self) -> u64 {
        self.sec as u64 * 1_000_000_000 + self.nsec as u64
    }
}

impl Encode for UTime {
    fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> Result<()> {
        e.u32(self.sec)?;
        e.u32(self.nsec)
    }
}
impl<'a> Decode<'a> for UTime {
    fn decode(d: &mut Decoder<'a>) -> Result<Self> {
        Ok(UTime {
            sec: d.u32()?,
            nsec: d.u32()?,
        })
    }
}

/// Internal 64-bit POSIX time: signed seconds plus nanoseconds. [`UTime`] stays
/// the unsigned Ceph wire type; [`Time::from_wire`] / [`Time::to_wire`] are its
/// only boundary. The on-disk layout is i64 sec + u32 nsec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Time {
    /// Seconds since the Unix epoch.
    pub sec: i64,
    /// Nanoseconds within `sec`.
    pub nsec: u32,
}

impl Time {
    /// Oldest representable stamp: "no ctime" in an MDS rstat delta.
    pub const MIN: Self = Self::new(i64::MIN, 0);

    pub const fn new(sec: i64, nsec: u32) -> Self {
        Time { sec, nsec }
    }

    /// POSIX time of a wire clock: the unsigned 32-bit seconds zero-extend.
    pub fn from_wire(w: UTime) -> Time {
        Time {
            sec: i64::from(w.sec),
            nsec: w.nsec,
        }
    }

    /// Ceph carries unsigned 32-bit seconds: saturate outside its range,
    /// preserving nanoseconds; never wrap the stored POSIX seconds.
    pub fn to_wire(self) -> UTime {
        UTime {
            sec: u32::try_from(self.sec.max(0)).unwrap_or(u32::MAX),
            nsec: self.nsec,
        }
    }

    /// Wall-clock seconds since the epoch now, 0 when the clock is before it (saturating).
    pub fn now_secs() -> u64 {
        u64::try_from(Time::now().sec).unwrap_or(0)
    }

    /// Wall-clock now. A clock before the epoch yields negative seconds.
    pub fn now() -> Time {
        match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(elapsed) => Time {
                sec: i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX),
                nsec: elapsed.subsec_nanos(),
            },
            Err(before) => {
                let d = before.duration();
                let nsec = d.subsec_nanos();
                let sec = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
                if nsec == 0 {
                    Time {
                        sec: sec.saturating_neg(),
                        nsec: 0,
                    }
                } else {
                    Time {
                        sec: sec.saturating_neg().saturating_sub(1),
                        nsec: 1_000_000_000 - nsec,
                    }
                }
            }
        }
    }
}

/// Gregorian date of `days` since 1970-01-01 (proleptic, UTC): Howard Hinnant's `civil_from_days`.
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// Day of the week of `days` since 1970-01-01: 0 = Sunday .. 6 = Saturday (that day was a Thursday).
pub fn weekday_from_days(days: i64) -> u32 {
    (days + 4).rem_euclid(7) as u32
}

/// On-disk guard shared by [`Time`]'s encode and decode.
fn valid_nsec(nsec: u32) -> Result<()> {
    if nsec >= 1_000_000_000 {
        Err(crate::error::Error::BadValue("nanoseconds"))
    } else {
        Ok(())
    }
}

impl Encode for Time {
    fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> Result<()> {
        valid_nsec(self.nsec)?;
        e.i64(self.sec)?;
        e.u32(self.nsec)
    }
}
impl<'a> Decode<'a> for Time {
    fn decode(d: &mut Decoder<'a>) -> Result<Self> {
        let t = Self {
            sec: d.i64()?,
            nsec: d.u32()?,
        };
        valid_nsec(t.nsec)?;
        Ok(t)
    }
}

/// timespan / duration default encoding: i32 sec, i32 nsec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Timespan {
    pub sec: i32,
    pub nsec: i32,
}
impl Encode for Timespan {
    fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> Result<()> {
        e.i32(self.sec)?;
        e.i32(self.nsec)
    }
}
impl<'a> Decode<'a> for Timespan {
    fn decode(d: &mut Decoder<'a>) -> Result<Self> {
        Ok(Timespan {
            sec: d.i32()?,
            nsec: d.i32()?,
        })
    }
}

#[cfg(test)]
mod time_tests {
    use super::*;

    #[test]
    fn from_wire_zero_extends_the_unsigned_seconds() {
        assert_eq!(Time::from_wire(UTime::new(0, 0)), Time { sec: 0, nsec: 0 });
        assert_eq!(Time::from_wire(UTime::new(u32::MAX, 7)).sec, 4_294_967_295);
        // 2038-01-19T03:14:08 + 1 s must not become negative.
        assert_eq!(
            Time::from_wire(UTime::new(2_147_483_648, 0)).sec,
            2_147_483_648
        );
    }

    #[test]
    fn to_wire_saturates_and_never_wraps() {
        // 2106 + 1 s.
        assert_eq!(
            Time {
                sec: 4_294_967_296,
                nsec: 5
            }
            .to_wire(),
            UTime::new(u32::MAX, 5)
        );
        assert_eq!(Time { sec: -1, nsec: 9 }.to_wire(), UTime::new(0, 9));
    }

    #[test]
    fn wire_roundtrip_in_range_and_now_is_wall_clock() {
        for w in [
            UTime::new(0, 0),
            UTime::new(1, 999_999_999),
            UTime::new(1_700_000_000, 1),
            UTime::new(u32::MAX, 7),
        ] {
            assert_eq!(Time::from_wire(w).to_wire(), w);
        }
        assert!(Time::now().sec > 1_700_000_000);
    }

    #[test]
    fn civil_dates_and_weekdays_are_pinned() {
        use super::{civil_from_days, weekday_from_days};
        // (unix seconds, year, month, day, weekday with 0 = Sunday)
        for (secs, y, m, d, wd) in [
            (0, 1970, 1, 1, 4),
            (1_709_164_800, 2024, 2, 29, 4),
            (1_735_689_599, 2024, 12, 31, 2),
            (1_735_689_600, 2025, 1, 1, 3),
            (1_772_334_245, 2026, 3, 1, 0),
            (1_794_312_000, 2026, 11, 10, 2),
        ] {
            let days = (secs / 86_400) as i64;
            assert_eq!(civil_from_days(days), (y, m, d), "unix {secs}");
            assert_eq!(weekday_from_days(days), wd, "unix {secs}");
        }
        // Days before the epoch stay proleptic.
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(weekday_from_days(-1), 3);
    }

    #[test]
    fn stored_layout_is_i64_sec_then_u32_nsec() {
        let t = Time::new(-1, 5);
        let mut e = Encoder::new();
        t.encode(&mut e).unwrap();
        let raw = e.into_vec();
        assert_eq!(
            raw,
            [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 5, 0, 0, 0]
        );
        assert_eq!(Time::decode(&mut Decoder::new(&raw)).unwrap(), t);
        // Out-of-range nanoseconds are refused on both sides.
        assert!(crate::to_vec(&Time::new(1, 1_000_000_000)).is_err());
        let mut bad = [0u8; 12];
        bad[8..].copy_from_slice(&1_000_000_000u32.to_le_bytes());
        assert!(Time::decode(&mut Decoder::new(&bad)).is_err());
    }
}
