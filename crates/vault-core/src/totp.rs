use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use url::Url;

use crate::error::{Result, VaultError};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "UPPERCASE")]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TotpConfig {
    pub secret_base32: String,
    pub digits: u32,
    pub period: u64,
    pub algorithm: TotpAlgorithm,
}

impl Default for TotpConfig {
    fn default() -> Self {
        Self {
            secret_base32: String::new(),
            digits: 6,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        }
    }
}

/// Computes a TOTP code according to RFC 6238.
pub fn compute_totp(config: &TotpConfig, unix_timestamp_secs: u64) -> Result<String> {
    if !(6..=8).contains(&config.digits) {
        return Err(VaultError::Totp("digits must be between 6 and 8".into()));
    }
    if config.period == 0 {
        return Err(VaultError::Totp("period must be > 0".into()));
    }

    let cleaned: String = config
        .secret_base32
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=' && *c != '-')
        .flat_map(|c| c.to_uppercase())
        .collect();

    if cleaned.is_empty() {
        return Err(VaultError::Totp("missing base32 secret".into()));
    }
    let key = BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|e| VaultError::Totp(format!("invalid base32 secret: {e}")))?;

    let counter = unix_timestamp_secs / config.period;
    let counter_bytes = counter.to_be_bytes();

    let hmac_result: Vec<u8> = match config.algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(&key)
                .map_err(|_| VaultError::Totp("invalid key".into()))?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key)
                .map_err(|_| VaultError::Totp("invalid key".into()))?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&key)
                .map_err(|_| VaultError::Totp("invalid key".into()))?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
    };

    let offset = (hmac_result[hmac_result.len() - 1] & 0x0f) as usize;
    let binary = ((hmac_result[offset] as u32 & 0x7f) << 24)
        | ((hmac_result[offset + 1] as u32 & 0xff) << 16)
        | ((hmac_result[offset + 2] as u32 & 0xff) << 8)
        | (hmac_result[offset + 3] as u32 & 0xff);

    let modulo = 10_u32.pow(config.digits);
    let code = binary % modulo;
    Ok(format!("{:0width$}", code, width = config.digits as usize))
}

pub fn parse_otpauth_uri(uri: &str) -> Result<TotpConfig> {
    let parsed = Url::parse(uri).map_err(|e| VaultError::Totp(e.to_string()))?;
    if parsed.scheme() != "otpauth" || parsed.host_str() != Some("totp") {
        return Err(VaultError::Totp("expected otpauth://totp/... URI".into()));
    }
    let mut cfg = TotpConfig::default();
    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "secret" => cfg.secret_base32 = v.into_owned(),
            "digits" => {
                cfg.digits = v
                    .parse::<u32>()
                    .map_err(|_| VaultError::Totp("invalid digits".into()))?;
            }
            "period" => {
                cfg.period = v
                    .parse::<u64>()
                    .map_err(|_| VaultError::Totp("invalid period".into()))?;
            }
            "algorithm" => {
                cfg.algorithm = match v.to_uppercase().as_str() {
                    "SHA1" => TotpAlgorithm::Sha1,
                    "SHA256" => TotpAlgorithm::Sha256,
                    "SHA512" => TotpAlgorithm::Sha512,
                    _ => return Err(VaultError::Totp("unsupported algorithm".into())),
                };
            }
            _ => {}
        }
    }
    if cfg.secret_base32.is_empty() {
        return Err(VaultError::Totp("missing secret parameter".into()));
    }
    Ok(cfg)
}
