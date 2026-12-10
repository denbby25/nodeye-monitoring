use chrono::{DateTime, Days, LocalResult, NaiveDate, NaiveDateTime, TimeZone, Utc};
use chrono_tz::{GapInfo, Tz};

pub fn display(instant: DateTime<Utc>, zone: Tz) -> String {
    instant
        .with_timezone(&zone)
        .format("%Y-%m-%d %H:%M:%S")
        .to_string()
}

pub fn local_instants(local: NaiveDateTime, zone: Tz) -> LocalResult<DateTime<Utc>> {
    zone.from_local_datetime(&local)
        .map(|instant| instant.to_utc())
}

pub fn retention_instant(local: NaiveDateTime, zone: Tz) -> Option<DateTime<Utc>> {
    local_instants(local, zone).latest().or_else(|| {
        // A skipped local time expires at the first valid instant after the clock change.
        GapInfo::new(&local, &zone)?
            .end
            .map(|instant| instant.to_utc())
    })
}

pub fn local_date(instant: DateTime<Utc>, zone: &str) -> NaiveDate {
    instant
        .with_timezone(&zone.parse().unwrap_or(Tz::UTC))
        .date_naive()
}

pub fn retention_cutoff(now: DateTime<Utc>, zone: &str, days: u32) -> Option<DateTime<Utc>> {
    let zone = zone.parse().unwrap_or(Tz::UTC);
    now.with_timezone(&zone)
        .naive_local()
        .checked_sub_days(Days::new(u64::from(days)))
        .and_then(|local| retention_instant(local, zone))
}

pub fn time_zones() -> impl Iterator<Item = &'static str> {
    chrono_tz::TZ_VARIANTS.iter().copied().map(Tz::name)
}

pub fn settings_zone(time_zone: &str, retention_days: i32) -> Option<Tz> {
    if !(1..=36500).contains(&retention_days) {
        return None;
    }
    time_zone.parse().ok()
}
