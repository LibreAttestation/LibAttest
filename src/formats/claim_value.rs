//! [`ClaimValue`], the format-independent value of a claim, and its conversions to and from Rust's
//! standard types.

/// General abstract data types supported by attestation formats.
/// Not all types will be supported by all
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimValue {
    String(String),
    Bytes(Vec<u8>),
    Bool(bool),
    Int(i64),

    /// A time value, represented in Unix format: seconds since the Unix epoch (UTC).
    /// Whole seconds only: there is no sub-second precision, and no times before 1970.
    /// This is the library-wide standard; some formats may need to convert this into a different
    /// datetime representation.
    ///
    /// This is a plain integer rather than `SystemTime` or a `chrono` type so that the data model
    /// has no dependency on `std` or on a date-time crate, and matches the `u64` seconds taken by
    /// the verifier.
    Time(u64),

    Array(Vec<ClaimValue>),

    /// The exact semantic of a NULL will vary depending on the format being encoded.
    /// Buc generally this is a dummy value to be used when a claim is a flag,
    /// IE it carries no value.
    Null,
}

impl ClaimValue {
    /// The text of a [`ClaimValue::String`], and `None` for any other value.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            ClaimValue::String(value) => Some(value),
            _ => None,
        }
    }
}

impl From<&str> for ClaimValue {
    fn from(value: &str) -> Self {
        Self::String(value.to_string())
    }
}

impl From<String> for ClaimValue {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

/// A [`ClaimValue::Time`] could not be converted to or from a `SystemTime` or `chrono` time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeConversionError(&'static str);

impl std::fmt::Display for TimeConversionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "cannot convert the time: {}", self.0)
    }
}

impl std::error::Error for TimeConversionError {}

// Conversions between `ClaimValue::Time` and the standard Rust time types.
//
// These are `TryFrom`, not `From`: a `SystemTime` or `DateTime` before 1970 has no
// `ClaimValue::Time`, and a `ClaimValue` that is not `Time` has no time. A caller therefore writes
// `SystemTime::now().try_into()?`, since `add_claim_by_name` and friends take
// `impl Into<ClaimValue>`. Sub-second precision is dropped (rounded down).
//
// TODO: these use `std::time::SystemTime` and `chrono`, so they will need to be feature-gated out
//       of the future `no_std` build. `ClaimValue::Time` itself is a plain `u64` and stays. For
//       `chrono`, that build will also need `default-features = false`.

impl TryFrom<std::time::SystemTime> for ClaimValue {
    type Error = TimeConversionError;

    fn try_from(time: std::time::SystemTime) -> Result<Self, Self::Error> {
        let since_epoch = time
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| TimeConversionError("the time is before 1970"))?;
        Ok(Self::Time(since_epoch.as_secs()))
    }
}

impl TryFrom<&ClaimValue> for std::time::SystemTime {
    type Error = TimeConversionError;

    fn try_from(value: &ClaimValue) -> Result<Self, Self::Error> {
        match value {
            ClaimValue::Time(seconds) => std::time::UNIX_EPOCH
                .checked_add(std::time::Duration::from_secs(*seconds))
                .ok_or(TimeConversionError("the time is out of range of SystemTime")),
            _ => Err(TimeConversionError("the value is not a Time")),
        }
    }
}

impl TryFrom<chrono::DateTime<chrono::Utc>> for ClaimValue {
    type Error = TimeConversionError;

    fn try_from(time: chrono::DateTime<chrono::Utc>) -> Result<Self, Self::Error> {
        u64::try_from(time.timestamp())
            .map(Self::Time)
            .map_err(|_| TimeConversionError("the time is before 1970"))
    }
}

impl TryFrom<&ClaimValue> for chrono::DateTime<chrono::Utc> {
    type Error = TimeConversionError;

    fn try_from(value: &ClaimValue) -> Result<Self, Self::Error> {
        match value {
            ClaimValue::Time(seconds) => i64::try_from(*seconds)
                .ok()
                .and_then(|seconds| chrono::DateTime::from_timestamp(seconds, 0))
                .ok_or(TimeConversionError("the time is out of range of DateTime")),
            _ => Err(TimeConversionError("the value is not a Time")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_convert_to_and_from_system_time_and_chrono() {
        use std::time::{Duration, SystemTime, UNIX_EPOCH};
        use chrono::{DateTime, Utc};

        let value = ClaimValue::Time(1_763_726_400);
        let system_time = SystemTime::try_from(&value).unwrap();
        assert_eq!(system_time, UNIX_EPOCH + Duration::from_secs(1_763_726_400));
        assert_eq!(ClaimValue::try_from(system_time).unwrap(), value);
        // Sub-second precision is dropped.
        assert_eq!(ClaimValue::try_from(system_time + Duration::from_millis(999)).unwrap(), value);

        let date_time = DateTime::<Utc>::try_from(&value).unwrap();
        assert_eq!(date_time.to_rfc3339(), "2025-11-21T12:00:00+00:00");
        assert_eq!(ClaimValue::try_from(date_time).unwrap(), value);

        // Before 1970 has no `Time`; a value that is not a `Time` has no time.
        assert!(ClaimValue::try_from(UNIX_EPOCH - Duration::from_secs(1)).is_err());
        assert!(ClaimValue::try_from(DateTime::<Utc>::from_timestamp(-1, 0).unwrap()).is_err());
        assert!(SystemTime::try_from(&ClaimValue::Int(5)).is_err());
        assert!(DateTime::<Utc>::try_from(&ClaimValue::Null).is_err());
        // Beyond what `DateTime` holds.
        assert!(DateTime::<Utc>::try_from(&ClaimValue::Time(u64::MAX)).is_err());
    }
}
