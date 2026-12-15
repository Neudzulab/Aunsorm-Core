use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CoreError;

/// KDF ve koordinat türetiminde kullanılan salt seti.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, Zeroize, ZeroizeOnDrop,
)]
#[serde(try_from = "SaltsInput")]
pub struct Salts {
    calibration: Vec<u8>,
    chain: Vec<u8>,
    coord: Vec<u8>,
}

// Keep the existing Serde struct name, field names and field order.
#[derive(serde::Deserialize)]
#[serde(rename = "Salts")]
struct SaltsInput {
    calibration: Vec<u8>,
    chain: Vec<u8>,
    coord: Vec<u8>,
}

impl TryFrom<SaltsInput> for Salts {
    type Error = CoreError;

    fn try_from(input: SaltsInput) -> Result<Self, Self::Error> {
        Self::new(input.calibration, input.chain, input.coord)
    }
}

impl Salts {
    /// Yeni bir salt seti oluşturur.
    ///
    /// # Errors
    /// Salt uzunlukları 8 bayttan kısa olduğunda `CoreError::SaltTooShort` döner.
    pub fn new(calibration: Vec<u8>, chain: Vec<u8>, coord: Vec<u8>) -> Result<Self, CoreError> {
        let candidate = Self {
            calibration,
            chain,
            coord,
        };
        if candidate.calibration.len() < 8 {
            return Err(CoreError::salt_too_short(
                "calibration salt must be >= 8 bytes",
            ));
        }
        if candidate.chain.len() < 8 {
            return Err(CoreError::salt_too_short("chain salt must be >= 8 bytes"));
        }
        if candidate.coord.len() < 8 {
            return Err(CoreError::salt_too_short("coord salt must be >= 8 bytes"));
        }
        Ok(candidate)
    }

    /// Dilimleri kopyalayarak yeni bir salt seti oluşturur.
    ///
    /// Bu yardımcı fonksiyon, güvenilir referanslardan elde edilen tuzların
    /// kolayca `Salts` tipine dönüştürülmesini sağlar.
    ///
    /// # Errors
    /// Dilim uzunlukları 8 bayttan kısa olduğunda `CoreError::SaltTooShort`
    /// döner.
    ///
    /// # Örnek
    /// ```
    /// use aunsorm_core::Salts;
    ///
    /// # fn main() -> Result<(), aunsorm_core::CoreError> {
    /// let salts = Salts::from_slices(b"calib-salt", b"chain-salt", b"coord-salt")?;
    /// assert_eq!(salts.calibration(), b"calib-salt");
    /// assert_eq!(salts.chain(), b"chain-salt");
    /// assert_eq!(salts.coord(), b"coord-salt");
    /// # Ok(())
    /// # }
    /// ```
    pub fn from_slices(calibration: &[u8], chain: &[u8], coord: &[u8]) -> Result<Self, CoreError> {
        Self::new(calibration.to_vec(), chain.to_vec(), coord.to_vec())
    }

    /// Kalibrasyon tuzu.
    #[must_use]
    pub fn calibration(&self) -> &[u8] {
        &self.calibration
    }

    /// Zincir tuzu.
    #[must_use]
    pub fn chain(&self) -> &[u8] {
        &self.chain
    }

    /// Koordinat türetimi için kullanılan tuz.
    #[must_use]
    pub fn coord(&self) -> &[u8] {
        &self.coord
    }

    /// Koordinat türetimi için HKDF tuz karmasını hesaplar.
    ///
    /// Kalibrasyon kimliği, tuz bileşenleri ile birlikte karmaya dahil edilir;
    /// böylece aynı tuzlar kullanılsa bile farklı kimlikler farklı sonuçlar
    /// üretir. Bu davranış koordinat türetiminin domain ayracını korur.
    pub(crate) fn digest_for_coord(&self, calibration_id: &str) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"Aunsorm/1.01/coord-salt");
        hasher.update(calibration_id.as_bytes());
        hasher.update(&self.calibration);
        hasher.update(&self.chain);
        hasher.update(&self.coord);
        hasher.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroize;

    #[test]
    fn rejects_short_salts() {
        assert!(Salts::new(vec![0; 7], vec![0; 8], vec![0; 8]).is_err());
        assert!(Salts::new(vec![0; 8], vec![0; 7], vec![0; 8]).is_err());
        assert!(Salts::new(vec![0; 8], vec![0; 8], vec![0; 7]).is_err());
    }

    #[test]
    fn serde_preserves_existing_salt_fields_and_derivation() {
        let fixture = serde_json::json!({
            "calibration": vec![1_u8; 8],
            "chain": vec![2_u8; 9],
            "coord": vec![3_u8; 10],
        });
        let expected = Salts::new(vec![1; 8], vec![2; 9], vec![3; 10]).unwrap();
        let decoded: Salts = serde_json::from_value(fixture.clone()).unwrap();
        assert_eq!(decoded, expected);
        assert_eq!(
            decoded.digest_for_coord("fixture"),
            expected.digest_for_coord("fixture")
        );
        assert_eq!(serde_json::to_value(decoded).unwrap(), fixture);
    }

    #[test]
    fn serde_checks_the_constructor_minimum_for_each_salt() {
        let valid = Salts::new(vec![1; 8], vec![2; 8], vec![3; 8]).unwrap();
        let fixture = serde_json::to_value(valid).unwrap();
        for field in ["calibration", "chain", "coord"] {
            let mut invalid = fixture.clone();
            invalid[field] = serde_json::json!(vec![1_u8; 7]);
            let error = serde_json::from_value::<Salts>(invalid).unwrap_err();
            assert!(error.to_string().contains(field));
        }
    }

    #[test]
    fn from_slices_copies_inputs() {
        let source_calibration = b"12345678";
        let source_chain = b"abcdefgh";
        let source_coord = b"ABCDEFGH";
        let salts = Salts::from_slices(source_calibration, source_chain, source_coord).unwrap();
        assert_eq!(salts.calibration(), source_calibration);
        assert_eq!(salts.chain(), source_chain);
        assert_eq!(salts.coord(), source_coord);
    }

    #[test]
    fn digest_depends_on_inputs() {
        let salts_a = Salts::new(vec![1; 8], vec![2; 8], vec![3; 8]).unwrap();
        let salts_b = Salts::new(vec![1; 8], vec![2; 8], vec![4; 8]).unwrap();
        assert_ne!(
            salts_a.digest_for_coord("id"),
            salts_b.digest_for_coord("id")
        );
    }

    #[test]
    fn digest_changes_with_calibration_id() {
        let salts = Salts::new(vec![1; 8], vec![2; 8], vec![3; 8]).unwrap();
        let digest_a = salts.digest_for_coord("alpha");
        let digest_b = salts.digest_for_coord("beta");
        assert_ne!(digest_a, digest_b);
    }

    #[test]
    fn zeroize_wipes_memory() {
        let mut salts = Salts::new(vec![1; 8], vec![2; 8], vec![3; 8]).unwrap();
        salts.zeroize();
        assert!(salts.calibration().iter().all(|&byte| byte == 0));
        assert!(salts.chain().iter().all(|&byte| byte == 0));
        assert!(salts.coord().iter().all(|&byte| byte == 0));
    }
}
