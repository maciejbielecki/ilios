//! Shared helpers for REST handlers: pagination, time ranges, buckets,
//! severity parsing. Reusable by every work package.

use chrono::{DateTime, Duration, DurationRound, Utc};
use ilios_core::Severity;
use serde::{Deserialize, Serialize};

use crate::error::ApiError;

/// Default and maximum page size (ARCHITECTURE.md §6).
pub const DEFAULT_LIMIT: i64 = 50;
pub const MAX_LIMIT: i64 = 500;

/// `?limit=&offset=` — extract with `Query<PageParams>` next to the
/// resource-specific query struct.
#[derive(Debug, Clone, Copy, Deserialize, Default)]
pub struct PageParams {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

impl PageParams {
    /// Clamped limit (1..=500, default 50).
    pub fn limit(&self) -> i64 {
        self.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT)
    }
    /// Non-negative offset.
    pub fn offset(&self) -> i64 {
        self.offset.unwrap_or(0).max(0)
    }
}

/// `{"items": [...], "total": n, "limit": l, "offset": o}`.
#[derive(Debug, Serialize)]
pub struct Paginated<T: Serialize> {
    pub items: Vec<T>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

impl<T: Serialize> Paginated<T> {
    pub fn new(items: Vec<T>, total: i64, p: &PageParams) -> Self {
        Paginated { items, total, limit: p.limit(), offset: p.offset() }
    }

    /// Paginate an in-memory list.
    pub fn from_vec(all: Vec<T>, p: &PageParams) -> Self {
        let total = all.len() as i64;
        let items = all.into_iter().skip(p.offset() as usize).take(p.limit() as usize).collect();
        Paginated { items, total, limit: p.limit(), offset: p.offset() }
    }
}

/// The spelling of an IANA time zone name that the database uses.
pub async fn check_time_zone(conn: &mut sqlx::PgConnection, field: &'static str, name: &str) -> Result<String, ApiError> {
    let found: Option<String> = sqlx::query_scalar(
        "SELECT name FROM pg_timezone_names WHERE lower(name) = lower($1) AND name !~ '^(posix|right)/' AND name <> 'localtime' LIMIT 1",
    )
    .bind(name.trim())
    .fetch_optional(conn)
    .await?;
    found.ok_or_else(|| ApiError::validation(field, "unknown time zone (use a name like Europe/Warsaw)"))
}

/// `HH:MM`, 00:00 to 23:59.
pub fn parse_time(field: &'static str, s: &str) -> Result<chrono::NaiveTime, ApiError> {
    let ok = s.len() == 5 && s.is_ascii();
    ok.then(|| chrono::NaiveTime::parse_from_str(s, "%H:%M").ok())
        .flatten()
        .ok_or_else(|| ApiError::validation(field, format!("{field} must be a time like 22:30")))
}

/// Parse a duration such as `15m`, `1h`, `24h`, `7d`, `30s`, `2w` or a bare
/// number of seconds.
pub fn parse_duration(s: &str) -> Option<Duration> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    // Longer spans make no sense and would overflow when subtracted from a date.
    let sane = |d: Option<Duration>| d.filter(|d| *d <= Duration::days(36_500));
    if let Ok(n) = s.parse::<i64>() {
        return sane(Duration::try_seconds(n).filter(|_| n > 0));
    }
    let unit = s.chars().last()?;
    let n: i64 = s.strip_suffix(unit)?.parse().ok().filter(|n| *n > 0)?;
    sane(match unit {
        's' => Duration::try_seconds(n),
        'm' => Duration::try_minutes(n),
        'h' => Duration::try_hours(n),
        'd' => Duration::try_days(n),
        'w' => Duration::try_weeks(n),
        _ => None,
    })
}

/// The values REST.md lists for `range`.
pub const RANGES: [&str; 6] = ["15m", "1h", "6h", "24h", "7d", "30d"];

/// Maximum span of a query window.
pub const MAX_SPAN_DAYS: i64 = 400;

/// Resolve `range` or `from`/`to` into a half-open window `[from, to)`
/// (REST "Shared rules": `from` inclusive, `to` exclusive; `from`/`to` win).
/// `range` must be one of [`RANGES`] (or any duration like `90m`), `to`
/// defaults to now, `from` to `to - default`.
pub fn time_window(
    range: Option<&str>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    default: Duration,
) -> Result<(DateTime<Utc>, DateTime<Utc>), ApiError> {
    let now = Utc::now();
    let to_v = to.unwrap_or(now);
    let from_v = match (from, range) {
        (Some(f), _) => f,
        (None, Some(r)) if !r.is_empty() => {
            let d = parse_duration(r)
                .ok_or_else(|| ApiError::validation("range", format!("invalid range {r:?} (use one of {})", RANGES.join(", "))))?;
            to_v - d
        }
        _ => to_v - default,
    };
    if from_v >= to_v {
        return Err(ApiError::validation("from", "from must be earlier than to"));
    }
    if to_v - from_v > Duration::days(MAX_SPAN_DAYS) {
        return Err(ApiError::validation("from", format!("the time window must not exceed {MAX_SPAN_DAYS} days")));
    }
    Ok((from_v, to_v))
}

/// Choose / validate a bucket width for a window: explicit `bucket`
/// (duration syntax, or seconds) or ~48 buckets; at most 2000 buckets.
pub fn bucket_width(bucket: Option<&str>, from: DateTime<Utc>, to: DateTime<Utc>) -> Result<Duration, ApiError> {
    let span = to - from;
    let w = match bucket {
        Some(b) if !b.is_empty() => parse_duration(b).ok_or_else(|| ApiError::validation("bucket", format!("invalid bucket {b:?}")))?,
        _ => {
            const STEPS: [i64; 12] = [60, 300, 600, 900, 1800, 3600, 3 * 3600, 6 * 3600, 12 * 3600, 86400, 2 * 86400, 7 * 86400];
            let target = span.num_seconds() / 48;
            Duration::seconds(*STEPS.iter().find(|s| **s >= target).unwrap_or(&(7 * 86400)))
        }
    };
    if w.num_seconds() < 1 {
        return Err(ApiError::validation("bucket", "bucket must be at least 1 second"));
    }
    if span.num_seconds() / w.num_seconds() > 2000 {
        return Err(ApiError::validation("bucket", "too many buckets for this time window (max 2000)"));
    }
    Ok(w)
}

/// Bucket start timestamps aligned to the unix epoch, covering `[from, to]`.
pub fn bucket_starts(from: DateTime<Utc>, to: DateTime<Utc>, width: Duration) -> Vec<DateTime<Utc>> {
    let mut out = Vec::new();
    let Ok(mut t) = from.duration_trunc(width) else { return out };
    while t < to {
        out.push(t);
        t += width;
    }
    out
}

/// Parse a severity filter (`info|low|medium|high|critical` or 0..4).
pub fn parse_severity(field: &str, s: &str) -> Result<Severity, ApiError> {
    if let Ok(n) = s.parse::<i16>()
        && (0..=4).contains(&n)
    {
        return Ok(Severity::from_i16(n));
    }
    s.parse::<Severity>().map_err(|_| ApiError::validation(field, format!("invalid severity {s:?} (info, low, medium, high, critical)")))
}

/// Severity string of a smallint column.
pub fn severity_str(v: i16) -> &'static str {
    Severity::from_i16(v).as_str()
}

/// Split a comma list, trimming empty entries.
pub fn comma_list(s: Option<&str>) -> Vec<String> {
    s.map(|s| s.split(',').map(str::trim).filter(|x| !x.is_empty()).map(str::to_string).collect()).unwrap_or_default()
}

/// Escape `%`, `_` and `\` for a `LIKE`/`ILIKE` pattern.
pub fn like_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        if matches!(c, '%' | '_' | '\\') {
            o.push('\\');
        }
        o.push(c);
    }
    o
}

/// Trim and bound a free-text field; `Err` when longer than `max` characters.
pub fn bounded(field: &str, s: &str, max: usize) -> Result<String, ApiError> {
    let t = s.trim();
    if t.chars().count() > max {
        return Err(ApiError::validation(field, format!("{field} must be at most {max} characters")));
    }
    if t.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err(ApiError::validation(field, format!("{field} must not contain control characters")));
    }
    Ok(t.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("15m"), Some(Duration::minutes(15)));
        assert_eq!(parse_duration("7d"), Some(Duration::days(7)));
        assert_eq!(parse_duration("60"), Some(Duration::seconds(60)));
        assert_eq!(parse_duration("0"), None);
        assert_eq!(parse_duration("x"), None);
        assert_eq!(parse_duration("5y"), None);
        for hostile in ["9223372036854775807", "9223372036854775807w", "99999999d", "1ż", "ż", "-5m"] {
            assert_eq!(parse_duration(hostile), None, "{hostile}");
        }
    }

    #[test]
    fn windows_and_buckets() {
        let (f, t) = time_window(Some("24h"), None, None, Duration::hours(1)).unwrap();
        assert_eq!((t - f).num_hours(), 24);
        assert!(time_window(Some("bogus"), None, None, Duration::hours(1)).is_err());
        let now = Utc::now();
        assert!(time_window(None, Some(now), Some(now - Duration::hours(1)), Duration::hours(1)).is_err());
        let w = bucket_width(None, f, t).unwrap();
        assert_eq!(w, Duration::minutes(30)); // ~48 buckets
        assert_eq!(bucket_width(Some("1h"), f, t).unwrap(), Duration::hours(1));
        assert_eq!(bucket_width(Some("60"), f, t).unwrap(), Duration::seconds(60)); // bare seconds (metrics)
        assert!(bucket_width(Some("1s"), f, t).is_err());
        let b = bucket_starts(f, t, w);
        assert!(b.len() == 48 || b.len() == 49);
        assert!(b[0] <= f && *b.last().unwrap() < t);
    }

    #[test]
    fn pagination() {
        let p = PageParams { limit: Some(10_000), offset: Some(-3) };
        assert_eq!((p.limit(), p.offset()), (500, 0));
        let pg = Paginated::from_vec((0..10).collect::<Vec<_>>(), &PageParams { limit: Some(3), offset: Some(8) });
        assert_eq!(pg.items, vec![8, 9]);
        assert_eq!(pg.total, 10);
    }

    #[test]
    fn misc() {
        assert_eq!(like_escape("50%_a\\"), "50\\%\\_a\\\\");
        assert_eq!(comma_list(Some("a, b,,c")), vec!["a", "b", "c"]);
        assert_eq!(parse_severity("s", "HIGH").unwrap(), Severity::High);
        assert_eq!(parse_severity("s", "2").unwrap(), Severity::Medium);
        assert!(parse_severity("s", "9").is_err());
        assert!(bounded("n", "  ok ", 5).is_ok());
        assert!(bounded("n", "toolong", 3).is_err());
    }
}
