use std::env;

/// Strict kip politikasını temsil eder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrictMode {
    /// Klasik/PQC karışık mod; fallback kabul edilir.
    Relaxed,
    /// Fail-fast mod; PQC bulunmazsa işlem reddedilir.
    Strict,
}

impl StrictMode {
    /// Ortam değişkeninden strict kipini okur.
    ///
    /// `1`, `true`, `yes`, `on` strict kipi açar; değişkenin yokluğu, boş değer, `0`,
    /// `false`, `no`, `off` kapatır (büyük/küçük harf ve çevredeki boşluk önemsizdir).
    /// Tanınmayan bir değer strict sayılır: yanlış yazılmış bir bayrak korumayı sessizce
    /// kapatmamalı, sunucu ve KMS de aynı değeri yapılandırma hatası olarak reddeder.
    #[must_use]
    pub fn from_env() -> Self {
        match env::var("AUNSORM_STRICT") {
            Ok(value) => Self::from_flag(&value),
            Err(env::VarError::NotPresent) => Self::Relaxed,
            Err(env::VarError::NotUnicode(_)) => Self::Strict,
        }
    }

    fn from_flag(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "0" | "false" | "no" | "off" => Self::Relaxed,
            _ => Self::Strict,
        }
    }

    /// Strict kipin etkin olup olmadığını döndürür.
    #[must_use]
    pub const fn is_strict(self) -> bool {
        matches!(self, Self::Strict)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::sync::{Mutex, MutexGuard};

    use super::StrictMode;

    static STRICT_ENV_LOCK: Mutex<()> = Mutex::new(());

    struct StrictEnvGuard {
        _lock: MutexGuard<'static, ()>,
        previous: Option<OsString>,
    }

    impl StrictEnvGuard {
        fn acquire() -> Self {
            let lock = STRICT_ENV_LOCK.lock().expect("strict environment lock");
            Self {
                _lock: lock,
                previous: std::env::var_os("AUNSORM_STRICT"),
            }
        }
    }

    impl Drop for StrictEnvGuard {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => std::env::set_var("AUNSORM_STRICT", value),
                None => std::env::remove_var("AUNSORM_STRICT"),
            }
        }
    }

    #[test]
    fn strict_mode_respects_missing_env() {
        let _environment = StrictEnvGuard::acquire();
        std::env::remove_var("AUNSORM_STRICT");
        assert!(matches!(StrictMode::from_env(), StrictMode::Relaxed));
        std::env::remove_var("AUNSORM_STRICT");
    }

    #[test]
    fn strict_mode_accepts_boolean_variants() {
        let _environment = StrictEnvGuard::acquire();
        std::env::set_var("AUNSORM_STRICT", "true");
        assert!(matches!(StrictMode::from_env(), StrictMode::Strict));
        std::env::set_var("AUNSORM_STRICT", "TRUE");
        assert!(matches!(StrictMode::from_env(), StrictMode::Strict));
        std::env::set_var("AUNSORM_STRICT", "on");
        assert!(matches!(StrictMode::from_env(), StrictMode::Strict));
        std::env::set_var("AUNSORM_STRICT", "ON");
        assert!(matches!(StrictMode::from_env(), StrictMode::Strict));
        std::env::remove_var("AUNSORM_STRICT");
    }

    #[test]
    fn strict_mode_rejects_other_values() {
        let _environment = StrictEnvGuard::acquire();
        std::env::set_var("AUNSORM_STRICT", "0");
        assert!(matches!(StrictMode::from_env(), StrictMode::Relaxed));
        std::env::set_var("AUNSORM_STRICT", "false");
        assert!(matches!(StrictMode::from_env(), StrictMode::Relaxed));
        std::env::remove_var("AUNSORM_STRICT");
    }

    #[test]
    fn strict_flag_matches_the_server_spellings_and_fails_closed() {
        for value in ["", "  ", "0", "false", "FALSE", "no", "Off", " off "] {
            assert_eq!(
                StrictMode::from_flag(value),
                StrictMode::Relaxed,
                "{value:?}"
            );
        }
        for value in ["1", "true", "TRUE", " yes ", "YES", "on", "ON\n"] {
            assert_eq!(
                StrictMode::from_flag(value),
                StrictMode::Strict,
                "{value:?}"
            );
        }
        // A misspelt flag must not silently turn the protection off.
        for value in ["enabled", "2", "strict", "tru", "y"] {
            assert_eq!(
                StrictMode::from_flag(value),
                StrictMode::Strict,
                "{value:?}"
            );
        }
    }
}
