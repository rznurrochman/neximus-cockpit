//! Five-field cron schedules: matching (backup scheduler) and next run times (UI). Local time = UTC offset 0
//! of the server; the panel shows times in the browser's zone.
use chrono::{Datelike, Duration, TimeZone, Timelike, Utc};

struct Field(Vec<bool>);

fn parse_field(text: &str, min: u32, max: u32) -> Option<Field> {
    let mut set = vec![false; (max + 1) as usize];
    for part in text.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => (r, s.parse::<u32>().ok().filter(|s| *s > 0)?),
            None => (part, 1),
        };
        let (lo, hi) = if range == "*" {
            (min, max)
        } else if let Some((a, b)) = range.split_once('-') {
            (a.parse().ok()?, b.parse().ok()?)
        } else {
            let v: u32 = range.parse().ok()?;
            (v, if part.contains('/') { max } else { v })
        };
        if lo < min || hi > max || lo > hi {
            return None;
        }
        let mut v = lo;
        while v <= hi {
            set[v as usize] = true;
            v += step;
        }
    }
    Some(Field(set))
}

pub struct Schedule {
    min: Field,
    hour: Field,
    dom: Field,
    mon: Field,
    dow: Field,
    dom_any: bool,
    dow_any: bool,
}

pub fn parse(expr: &str) -> Option<Schedule> {
    let e = match expr.trim() {
        "@hourly" => "0 * * * *",
        "@daily" | "@midnight" => "0 0 * * *",
        "@weekly" => "0 0 * * 0",
        "@monthly" => "0 0 1 * *",
        "@yearly" | "@annually" => "0 0 1 1 *",
        other => other,
    };
    let f: Vec<&str> = e.split_whitespace().collect();
    if f.len() != 5 {
        return None;
    }
    let mut dow = parse_field(&f[4].replace('7', "0"), 0, 6)?;
    dow.0.truncate(7);
    Some(Schedule {
        min: parse_field(f[0], 0, 59)?,
        hour: parse_field(f[1], 0, 23)?,
        dom: parse_field(f[2], 1, 31)?,
        mon: parse_field(f[3], 1, 12)?,
        dow,
        dom_any: f[2] == "*",
        dow_any: f[4] == "*",
    })
}

impl Schedule {
    pub fn matches(&self, t: chrono::DateTime<Utc>) -> bool {
        let dom = self.dom.0[t.day() as usize];
        let dow = self.dow.0[t.weekday().num_days_from_sunday() as usize];
        let day = match (self.dom_any, self.dow_any) {
            (true, true) => true,
            (true, false) => dow,
            (false, true) => dom,
            (false, false) => dom || dow,
        };
        self.min.0[t.minute() as usize] && self.hour.0[t.hour() as usize] && self.mon.0[t.month() as usize] && day
    }

    /// Next `n` run times after `from` (unix seconds), searching at most a year ahead.
    pub fn next_runs(&self, from: i64, n: usize) -> Vec<i64> {
        let mut out = Vec::new();
        let Some(mut t) = Utc.timestamp_opt(from - from % 60 + 60, 0).single() else { return out };
        let end = t + Duration::days(366);
        while t < end && out.len() < n {
            if self.matches(t) {
                out.push(t.timestamp());
            }
            t += Duration::minutes(1);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedules() {
        let s = parse("*/15 2 * * *").unwrap();
        let runs = s.next_runs(0, 3);
        assert_eq!(runs, vec![7200, 8100, 9000]);
        assert!(parse("61 * * * *").is_none());
        assert!(parse("@daily").is_some());
        let mon = parse("0 0 * * 1").unwrap();
        // 1970-01-05 was a Monday
        assert_eq!(mon.next_runs(0, 1), vec![4 * 86400]);
    }
}
