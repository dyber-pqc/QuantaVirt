// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Copyright (c) 2024 Dyber, Inc.
//
// Minimal 5-field cron evaluator for protection-policy schedules.
//
//   ┌──────── minute        0-59
//   │ ┌────── hour          0-23
//   │ │ ┌──── day of month  1-31
//   │ │ │ ┌── month         1-12 or JAN-DEC
//   │ │ │ │ ┌ day of week   0-7 or SUN-SAT (0 and 7 are both Sunday)
//   * * * * *
//
// Each field accepts `*`, a value, a range `a-b`, a list `a,b,c` and a step
// (`*/n`, `a-b/n`, `a/n`). The usual macros are accepted too: @hourly,
// @daily/@midnight, @weekly, @monthly, @yearly/@annually.
//
// As in Vixie cron, when both day-of-month and day-of-week are restricted a
// day matches if EITHER matches; otherwise both must match.
//
// Schedules are evaluated in UTC.

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Datelike, Duration, NaiveDate, NaiveDateTime, Timelike, Utc};
use std::fmt;
use std::str::FromStr;

#[derive(Clone, PartialEq, Eq)]
pub struct CronSchedule {
    expr: String,
    minutes: u64, // bits 0..=59
    hours: u32,   // bits 0..=23
    dom: u32,     // bits 1..=31
    months: u16,  // bits 1..=12
    dow: u8,      // bits 0..=6 (Sunday = 0)
    dom_restricted: bool,
    dow_restricted: bool,
}

impl fmt::Debug for CronSchedule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CronSchedule({:?})", self.expr)
    }
}

impl fmt::Display for CronSchedule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.expr)
    }
}

const MONTH_NAMES: [&str; 12] = [
    "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
];
const DOW_NAMES: [&str; 7] = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];

/// Parse one field into a bitmask over `min..=max`. Returns (mask, restricted).
fn parse_field(
    field: &str,
    min: u32,
    max: u32,
    names: &[&str],
    name_base: u32,
) -> Result<(u64, bool)> {
    let lookup = |tok: &str| -> Result<u32> {
        if let Ok(n) = tok.parse::<u32>() {
            return Ok(n);
        }
        let upper = tok.to_ascii_uppercase();
        names
            .iter()
            .position(|n| *n == upper)
            .map(|i| i as u32 + name_base)
            .with_context(|| format!("invalid cron value {:?}", tok))
    };

    let mut mask = 0u64;
    let mut restricted = false;
    for part in field.split(',') {
        if part.is_empty() {
            bail!("empty element in cron field {:?}", field);
        }
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => {
                let step: u32 = s
                    .parse()
                    .with_context(|| format!("invalid cron step {:?}", s))?;
                if step == 0 {
                    bail!("cron step must be > 0 in {:?}", field);
                }
                (r, step)
            }
            None => (part, 1),
        };
        let (lo, hi) = if range == "*" {
            (min, max)
        } else if let Some((a, b)) = range.split_once('-') {
            restricted = true;
            (lookup(a)?, lookup(b)?)
        } else {
            restricted = true;
            let v = lookup(range)?;
            // `a/n` means "from a to max, every n".
            if step > 1 {
                (v, max)
            } else {
                (v, v)
            }
        };
        if range == "*" && step > 1 {
            restricted = true;
        }
        if lo < min || hi > max || lo > hi {
            bail!(
                "cron range {}-{} out of bounds {}-{} in {:?}",
                lo,
                hi,
                min,
                max,
                field
            );
        }
        let mut v = lo;
        while v <= hi {
            mask |= 1u64 << v;
            v += step;
        }
    }
    Ok((mask, restricted))
}

impl CronSchedule {
    pub fn parse(expr: &str) -> Result<Self> {
        let trimmed = expr.trim();
        let expanded = match trimmed.to_ascii_lowercase().as_str() {
            "@hourly" => "0 * * * *",
            "@daily" | "@midnight" => "0 0 * * *",
            "@weekly" => "0 0 * * 0",
            "@monthly" => "0 0 1 * *",
            "@yearly" | "@annually" => "0 0 1 1 *",
            other if other.starts_with('@') => bail!("unsupported cron macro {:?}", trimmed),
            _ => trimmed,
        };
        let fields: Vec<&str> = expanded.split_whitespace().collect();
        if fields.len() != 5 {
            bail!(
                "cron expression {:?} must have 5 fields (minute hour day-of-month month day-of-week)",
                expr
            );
        }
        let (minutes, _) = parse_field(fields[0], 0, 59, &[], 0)?;
        let (hours, _) = parse_field(fields[1], 0, 23, &[], 0)?;
        let (dom, dom_restricted) = parse_field(fields[2], 1, 31, &[], 0)?;
        let (months, _) = parse_field(fields[3], 1, 12, &MONTH_NAMES, 1)?;
        let (dow_raw, dow_restricted) = parse_field(fields[4], 0, 7, &DOW_NAMES, 0)?;
        // 7 is an alias for Sunday.
        let dow = ((dow_raw & 0x7f) | ((dow_raw >> 7) & 1)) as u8;

        Ok(Self {
            expr: trimmed.to_string(),
            minutes,
            hours: hours as u32,
            dom: dom as u32,
            months: months as u16,
            dow,
            dom_restricted,
            dow_restricted,
        })
    }

    pub fn expr(&self) -> &str {
        &self.expr
    }

    fn day_matches(&self, date: NaiveDate) -> bool {
        let dom_ok = self.dom & (1 << date.day()) != 0;
        let dow_ok = self.dow & (1 << date.weekday().num_days_from_sunday()) != 0;
        if self.dom_restricted && self.dow_restricted {
            dom_ok || dow_ok
        } else {
            dom_ok && dow_ok
        }
    }

    /// The first scheduled instant strictly after `after`, or `None` if the
    /// expression can never fire (e.g. `0 0 31 2 *`).
    pub fn next_after(&self, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
        // Start at the next whole minute.
        let base = after.naive_utc().with_second(0)?.with_nanosecond(0)?;
        let mut t: NaiveDateTime = base + Duration::minutes(1);
        // Bounded search: every iteration advances at least one minute and
        // whole non-matching months/days/hours are skipped, so 8 years of
        // calendar is covered in well under this many steps.
        for _ in 0..200_000 {
            if t.year() > after.year() + 8 {
                return None;
            }
            if self.months & (1 << t.month()) == 0 {
                let (y, m) = if t.month() == 12 {
                    (t.year() + 1, 1)
                } else {
                    (t.year(), t.month() + 1)
                };
                t = NaiveDate::from_ymd_opt(y, m, 1)?.and_hms_opt(0, 0, 0)?;
                continue;
            }
            if !self.day_matches(t.date()) {
                t = (t.date() + Duration::days(1)).and_hms_opt(0, 0, 0)?;
                continue;
            }
            if self.hours & (1 << t.hour()) == 0 {
                t = t.date().and_hms_opt(t.hour(), 0, 0)? + Duration::hours(1);
                continue;
            }
            if self.minutes & (1u64 << t.minute()) == 0 {
                t += Duration::minutes(1);
                continue;
            }
            return Some(DateTime::from_naive_utc_and_offset(t, Utc));
        }
        None
    }
}

impl FromStr for CronSchedule {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, mo, d, h, mi, 0).unwrap()
    }

    #[test]
    fn every_minute() {
        let c = CronSchedule::parse("* * * * *").unwrap();
        assert_eq!(
            c.next_after(at(2026, 1, 1, 0, 0)),
            Some(at(2026, 1, 1, 0, 1))
        );
    }

    #[test]
    fn next_is_strictly_after() {
        let c = CronSchedule::parse("30 2 * * *").unwrap();
        // Exactly on a slot: the next one is tomorrow.
        assert_eq!(
            c.next_after(at(2026, 3, 4, 2, 30)),
            Some(at(2026, 3, 5, 2, 30))
        );
        // Seconds into the slot minute also roll forward.
        let mid = at(2026, 3, 4, 2, 30) + Duration::seconds(10);
        assert_eq!(c.next_after(mid), Some(at(2026, 3, 5, 2, 30)));
        assert_eq!(
            c.next_after(at(2026, 3, 4, 1, 0)),
            Some(at(2026, 3, 4, 2, 30))
        );
    }

    #[test]
    fn steps_ranges_lists() {
        let c = CronSchedule::parse("*/15 9-17 * * MON-FRI").unwrap();
        // Saturday 2026-01-03 -> Monday 2026-01-05 09:00.
        assert_eq!(
            c.next_after(at(2026, 1, 3, 12, 0)),
            Some(at(2026, 1, 5, 9, 0))
        );
        assert_eq!(
            c.next_after(at(2026, 1, 5, 9, 0)),
            Some(at(2026, 1, 5, 9, 15))
        );
        assert_eq!(
            c.next_after(at(2026, 1, 5, 17, 45)),
            Some(at(2026, 1, 6, 9, 0))
        );

        let l = CronSchedule::parse("0 1,13 * * *").unwrap();
        assert_eq!(
            l.next_after(at(2026, 1, 1, 2, 0)),
            Some(at(2026, 1, 1, 13, 0))
        );
    }

    #[test]
    fn macros_and_sunday_alias() {
        let d = CronSchedule::parse("@daily").unwrap();
        assert_eq!(
            d.next_after(at(2026, 12, 31, 23, 59)),
            Some(at(2027, 1, 1, 0, 0))
        );
        let w7 = CronSchedule::parse("0 0 * * 7").unwrap();
        let w0 = CronSchedule::parse("@weekly").unwrap();
        // 2026-01-04 is a Sunday.
        assert_eq!(
            w7.next_after(at(2026, 1, 1, 0, 0)),
            Some(at(2026, 1, 4, 0, 0))
        );
        assert_eq!(
            w0.next_after(at(2026, 1, 1, 0, 0)),
            Some(at(2026, 1, 4, 0, 0))
        );
        let m = CronSchedule::parse("@monthly").unwrap();
        assert_eq!(
            m.next_after(at(2026, 1, 15, 0, 0)),
            Some(at(2026, 2, 1, 0, 0))
        );
    }

    #[test]
    fn dom_or_dow_when_both_restricted() {
        // The 1st of the month OR any Friday.
        let c = CronSchedule::parse("0 0 1 * FRI").unwrap();
        // 2026-01-02 is a Friday.
        assert_eq!(
            c.next_after(at(2026, 1, 1, 0, 0)),
            Some(at(2026, 1, 2, 0, 0))
        );
    }

    #[test]
    fn impossible_and_invalid() {
        assert_eq!(
            CronSchedule::parse("0 0 31 2 *")
                .unwrap()
                .next_after(at(2026, 1, 1, 0, 0)),
            None
        );
        // Leap day is found years ahead.
        assert_eq!(
            CronSchedule::parse("0 0 29 2 *")
                .unwrap()
                .next_after(at(2026, 1, 1, 0, 0)),
            Some(at(2028, 2, 29, 0, 0))
        );
        for bad in [
            "",
            "* * * *",
            "60 * * * *",
            "* 24 * * *",
            "*/0 * * * *",
            "5-1 * * * *",
            "@reboot",
            "x * * * *",
        ] {
            assert!(
                CronSchedule::parse(bad).is_err(),
                "{:?} should be rejected",
                bad
            );
        }
    }
}
