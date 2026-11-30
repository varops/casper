//! The user's time zone: `timezone` in the configuration (an IANA name
//! such as `Europe/Berlin`, or `UTC`), else the system's.

use chrono_tz::Tz;

/// The system's zone (from `/etc/localtime` or `TZ`), or UTC when it
/// cannot be told.
pub fn system_zone() -> Tz {
    iana_time_zone::get_timezone()
        .ok()
        .and_then(|name| name.parse::<Tz>().ok())
        .unwrap_or(Tz::UTC)
}

/// The zone for `configured` (`None`, empty, `system` or `local`: the
/// system's), or why the name is not one.
pub fn zone(configured: Option<&str>) -> Result<Tz, String> {
    match configured.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(system_zone()),
        Some(name) if name.eq_ignore_ascii_case("system") || name.eq_ignore_ascii_case("local") => {
            Ok(system_zone())
        }
        Some(name) if name.eq_ignore_ascii_case("utc") || name.eq_ignore_ascii_case("z") => {
            Ok(Tz::UTC)
        }
        Some(name) => name.parse::<Tz>().map_err(|_| {
            format!("timezone `{name}` is not an IANA zone name (e.g. Europe/Berlin, America/New_York, UTC)")
        }),
    }
}

/// A job's own zone (its `timezone` setting) when it names one, else
/// `default`.
pub fn zone_or(own: Option<&str>, default: Tz) -> Tz {
    match own.map(str::trim).filter(|s| !s.is_empty()) {
        Some(name) => zone(Some(name)).unwrap_or(default),
        None => default,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_job_zone_falls_back_to_the_default() {
        assert_eq!(zone_or(Some("Asia/Tokyo"), Tz::UTC), Tz::Asia__Tokyo);
        assert_eq!(zone_or(None, Tz::Europe__Berlin), Tz::Europe__Berlin);
        assert_eq!(zone_or(Some("nowhere"), Tz::UTC), Tz::UTC);
    }

    #[test]
    fn names_and_defaults() {
        assert_eq!(zone(Some("Europe/Berlin")).unwrap(), Tz::Europe__Berlin);
        assert_eq!(zone(Some("utc")).unwrap(), Tz::UTC);
        assert_eq!(zone(None).unwrap(), system_zone());
        assert_eq!(zone(Some(" system ")).unwrap(), system_zone());
        assert!(zone(Some("Mars/Olympus")).unwrap_err().contains("IANA"));
    }
}
