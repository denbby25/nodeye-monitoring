//! Enrollment states shared by the Cloud and local installation.

use chrono::{DateTime, TimeDelta, Utc};

pub const MAX_PREPARED_ENROLLMENTS: i64 = 64;

pub fn valid_name(name: &str) -> bool {
    !name.trim().is_empty() && name.chars().count() <= 80 && !name.chars().any(char::is_control)
}

pub fn expiry_cutoff(now: DateTime<Utc>) -> DateTime<Utc> {
    now - TimeDelta::hours(24)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Activation {
    Activate,
    AlreadySaved,
    NameConflict,
    Expired,
}

/// The row must stay locked until a new activation and its audit entry are committed.
pub fn activation(
    enrollment: Option<(bool, &str, DateTime<Utc>)>,
    name: &str,
    now: DateTime<Utc>,
) -> Activation {
    match enrollment {
        Some((true, saved, _)) if saved == name => Activation::AlreadySaved,
        Some((true, _, _)) => Activation::NameConflict,
        Some((false, _, enrolled_at)) if enrolled_at > expiry_cutoff(now) => Activation::Activate,
        _ => Activation::Expired,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activation_expires_after_one_day_and_is_idempotent_after_save() {
        let now = DateTime::from_timestamp(1_764_000_000, 0).unwrap();
        let cutoff = expiry_cutoff(now);
        assert_eq!(
            activation(Some((false, "", cutoff)), "Host", now),
            Activation::Expired
        );
        assert_eq!(
            activation(
                Some((false, "", cutoff + TimeDelta::milliseconds(1))),
                "Host",
                now
            ),
            Activation::Activate
        );
        assert_eq!(
            activation(Some((true, "Host", cutoff)), "Host", now),
            Activation::AlreadySaved
        );
        assert_eq!(
            activation(Some((true, "Host", cutoff)), "Other", now),
            Activation::NameConflict
        );
    }
}
