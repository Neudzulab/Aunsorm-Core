//! Out-of-band V2 context assertions. Not a packet selector or access token.

use std::borrow::Cow;
use std::fs::File;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use aunsorm_jwt::calibration_v2::ExpectedCalibrationV2;
use aunsorm_jwt::{Ed25519PublicKey, Jwk};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::{decode_org_salt, CliError, CliResult};

#[derive(clap::Args)]
pub struct Args {
    /// Önceden güvenilen ve yalnızca bu amaç için ayrılmış Ed25519 public JWK
    #[arg(long)]
    issuer_key: PathBuf,
    /// Güvenilen Ed25519 açık anahtarının 32 ham baytının SHA-256 özeti (64 hex karakter)
    #[arg(long)]
    issuer_key_sha256: Option<String>,
    /// Güvenilen imzalayıcı kimliği
    #[arg(long)]
    issuer: String,
    /// Beklenen kiracı kimliği (kanonik, dolgusuz `Base64URL`)
    #[arg(long)]
    tenant: String,
    /// Ayrı yapılandırmadan alınan kuruluş tuzu (standart Base64)
    #[arg(
        long,
        conflicts_with = "org_salt_file",
        required_unless_present = "org_salt_file"
    )]
    org_salt: Option<String>,
    /// Kuruluş tuzunu içeren, erişimi kısıtlı dosya (standart Base64)
    #[arg(
        long,
        conflicts_with = "org_salt",
        required_unless_present = "org_salt"
    )]
    org_salt_file: Option<PathBuf>,
    /// Beklenen kalibrasyon metni
    #[arg(
        long,
        conflicts_with = "calib_file",
        required_unless_present = "calib_file"
    )]
    calib_text: Option<String>,
    /// Beklenen kalibrasyon metni dosyası
    #[arg(
        long,
        conflicts_with = "calib_text",
        required_unless_present = "calib_text"
    )]
    calib_file: Option<PathBuf>,
    /// İmzalı, kısa ömürlü bağlam beyanı (JWT)
    #[arg(long)]
    assertion: PathBuf,
}

fn invalid(message: &'static str) -> CliError {
    io::Error::new(io::ErrorKind::InvalidData, message).into()
}

fn read_bounded(path: &Path, limit: u64) -> CliResult<Vec<u8>> {
    if !path.metadata()?.is_file() {
        return Err(invalid("V2 assertion inputs require regular files"));
    }
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(invalid("V2 assertion input exceeds its size limit"));
    }
    Ok(bytes)
}

#[derive(Serialize)]
struct VerifiedContext {
    version: u8,
    context_commitment: String,
}

pub fn verify(args: &Args) -> CliResult<()> {
    let verified = check(args, SystemTime::now())?;
    println!("{}", serde_json::to_string(&verified)?);
    Ok(())
}

fn check(args: &Args, now: SystemTime) -> CliResult<VerifiedContext> {
    if args.issuer.trim().is_empty() || args.tenant.len() > 342 {
        return Err(invalid("expected issuer or tenant is invalid"));
    }
    let tenant = URL_SAFE_NO_PAD.decode(&args.tenant)?;
    if URL_SAFE_NO_PAD.encode(&tenant) != args.tenant {
        return Err(invalid("tenant must be canonical unpadded Base64URL"));
    }
    let org_salt = if let Some(path) = args.org_salt_file.as_deref() {
        // V2 allows at most 4096 decoded bytes. Allow bounded line endings as well.
        let encoded = Zeroizing::new(read_bounded(path, 5504)?);
        let value = std::str::from_utf8(&encoded)
            .map_err(|_| invalid("V2 organization salt file must be UTF-8"))?;
        Zeroizing::new(
            decode_org_salt(value).map_err(|_| invalid("V2 organization salt file is invalid"))?,
        )
    } else {
        Zeroizing::new(decode_org_salt(
            args.org_salt
                .as_deref()
                .ok_or(CliError::MissingParam("org_salt"))?,
        )?)
    };
    // Bound file input before normalization, as with the core V2 API.
    let note = if let Some(path) = args.calib_file.as_deref() {
        Cow::Owned(
            String::from_utf8(read_bounded(path, 8192)?)
                .map_err(|_| invalid("V2 calibration text must be UTF-8"))?,
        )
    } else {
        Cow::Borrowed(
            args.calib_text
                .as_deref()
                .ok_or(CliError::MissingParam("calib_text"))?,
        )
    };
    let expected = ExpectedCalibrationV2::new(&args.issuer, &tenant, &org_salt, &note)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    let jwk: Jwk = serde_json::from_slice(&read_bounded(&args.issuer_key, 4096)?)?;
    let key =
        Ed25519PublicKey::from_jwk(&jwk).map_err(|_| invalid("invalid V2 assertion issuer key"))?;
    if let Some(pin) = args.issuer_key_sha256.as_deref() {
        let mut expected_pin = [0_u8; 32];
        hex::decode_to_slice(pin, &mut expected_pin)
            .map_err(|_| invalid("V2 issuer key SHA-256 pin must be 64 hex characters"))?;
        let actual_pin: [u8; 32] = Sha256::digest(key.verifying_key().as_bytes()).into();
        if expected_pin != actual_pin {
            return Err(invalid(
                "V2 issuer key does not match the configured SHA-256 pin",
            ));
        }
    }
    let bytes = read_bounded(&args.assertion, 8192)?;
    let token = std::str::from_utf8(&bytes).map_err(|_| invalid("V2 assertion must be UTF-8"))?;
    let verified = expected
        .verify_assertion(&key, token.trim_end_matches(['\r', '\n']), now)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    Ok(VerifiedContext {
        version: 2,
        context_commitment: URL_SAFE_NO_PAD.encode(verified.commitment()),
    })
}
