#![allow(clippy::module_name_repetitions)]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serializer};

pub mod time {
    use super::{Deserialize, Deserializer, Duration, Serializer, SystemTime, UNIX_EPOCH};

    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub fn serialize<S>(time: &SystemTime, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let seconds = time
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        serializer.serialize_u64(seconds)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<SystemTime, D::Error>
    where
        D: Deserializer<'de>,
    {
        let seconds = u64::deserialize(deserializer)?;
        // `UNIX_EPOCH + duration` panics when the sum is not representable.
        UNIX_EPOCH
            .checked_add(Duration::from_secs(seconds))
            .ok_or_else(|| serde::de::Error::custom("timestamp is out of range"))
    }
}

#[cfg(test)]
mod tests {
    use crate::PolicyDocument;

    #[test]
    fn out_of_range_timestamp_is_an_error_not_a_panic() {
        let document = |published_at: u64| {
            serde_json::from_value::<PolicyDocument>(serde_json::json!({
                "version": "1",
                "description": "fixture",
                "published_at": published_at,
                "rules": [],
            }))
        };
        assert!(document(1_700_000_000).is_ok());
        let error = document(u64::MAX).expect_err("out of range");
        assert!(error.to_string().contains("out of range"), "{error}");
    }
}
