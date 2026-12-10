//! Fixtures used by the SQLite and PostgreSQL adapter tests.

pub const UPTIME_RESULTS: [(Option<u32>, i64, i64); 21] = [
    (Some(1), -16, 0),
    (None, -15, 0),
    (None, -14, 0),
    (None, -14, 0),
    (None, -13, 0),
    (None, -12, 1),
    (None, 0, 1),
    (Some(1), 1, 1),
    (Some(1), 2, 2),
    (Some(1), 2, 2),
    (None, 3, 2),
    (None, 4, 2),
    (None, 5, 3),
    (Some(1), 6, 3),
    (Some(1), 7, 4),
    (Some(1), 8, 4),
    (None, 9, 4),
    (None, 10, 4),
    (None, 11, 4),
    (Some(1), 12, 4),
    (Some(1), 13, 4),
];

pub const CERTIFICATE_RESULTS: [(i64, Option<u32>, i64); 8] = [
    (14, Some(90), 4),
    (15, Some(7), 5),
    (16, Some(6), 5),
    (17, None, 5),
    (18, Some(90), 6),
    (18, Some(90), 6),
    (19, Some(89), 6),
    (20, Some(7), 7),
];
