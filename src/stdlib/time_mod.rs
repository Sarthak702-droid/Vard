use crate::runtime::{RuntimeError, Value};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// Howard Hinnant's exact civil-from-days / days-from-civil algorithms (proleptic Gregorian)
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe as i64 - 719468
}

pub fn format_epoch_iso(epoch_secs: i64) -> String {
    let days = epoch_secs.div_euclid(86400);
    let secs_of_day = epoch_secs.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

pub fn parse_iso_epoch(s: &str) -> Result<i64, String> {
    let trimmed = s.trim();
    let base = trimmed.strip_suffix('Z').unwrap_or(trimmed);
    let (date_part, time_part) = base.split_once('T').unwrap_or((base, "00:00:00"));
    let dp: Vec<&str> = date_part.split('-').collect();
    if dp.len() != 3 {
        return Err(format!("Invalid ISO-8601 date '{s}'"));
    }
    let y: i64 = dp[0].parse().map_err(|_| format!("Invalid year in '{s}'"))?;
    let m: u32 = dp[1].parse().map_err(|_| format!("Invalid month in '{s}'"))?;
    let d: u32 = dp[2].parse().map_err(|_| format!("Invalid day in '{s}'"))?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return Err(format!("Out-of-range calendar date in '{s}'"));
    }
    let tp: Vec<&str> = time_part.split(':').collect();
    let hh: i64 = tp.first().and_then(|x| x.parse().ok()).unwrap_or(0);
    let mm: i64 = tp.get(1).and_then(|x| x.parse().ok()).unwrap_or(0);
    let ss_raw = tp.get(2).copied().unwrap_or("0");
    let ss: i64 = ss_raw.split('.').next().and_then(|x| x.parse().ok()).unwrap_or(0);
    Ok(days_from_civil(y, m, d) * 86400 + hh * 3600 + mm * 60 + ss)
}

pub fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn now_iso() -> String {
    format_epoch_iso(now_epoch_ms() / 1000)
}

pub fn call_time(field: &str, args: &[Value]) -> Result<Value, RuntimeError> {
    match field {
        "now_ms" => Ok(Value::Int(now_epoch_ms())),
        "now_s" => Ok(Value::Int(now_epoch_ms() / 1000)),
        "iso_now" => Ok(Value::Text(now_iso())),
        "format_iso" => {
            let secs = match args.first() {
                Some(Value::Int(n)) => *n,
                _ => return Err(RuntimeError::err("type_error", "`time.format_iso` expects epoch seconds (Int)")),
            };
            Ok(Value::Text(format_epoch_iso(secs)))
        }
        "parse_iso" => {
            let raw = args.first().map(|a| a.display()).unwrap_or_default();
            parse_iso_epoch(&raw)
                .map(Value::Int)
                .map_err(|e| RuntimeError::err("parse_error", e))
        }
        "diff_s" => match (args.first(), args.get(1)) {
            (Some(Value::Int(a)), Some(Value::Int(b))) => Ok(Value::Int(b - a)),
            _ => Err(RuntimeError::err("type_error", "`time.diff_s` expects two Int timestamps")),
        },
        "add_seconds" => match (args.first(), args.get(1)) {
            (Some(Value::Int(ts)), Some(Value::Int(delta))) => Ok(Value::Int(ts + delta)),
            _ => Err(RuntimeError::err("type_error", "`time.add_seconds` expects (epoch_s, seconds)")),
        },
        "sleep_ms" => {
            let ms = match args.first() {
                Some(Value::Int(n)) if *n >= 0 => *n as u64,
                _ => 0,
            };
            std::thread::sleep(Duration::from_millis(ms));
            Ok(Value::Unit)
        }
        _ => Err(RuntimeError::err("undefined", format!("Unknown function 'time.{field}'"))),
    }
}
