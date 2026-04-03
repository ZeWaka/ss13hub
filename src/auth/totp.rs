use totp_rs::{Algorithm, Secret, TOTP};

const ISSUER: &str = "SS13Hub";
const DIGITS: usize = 6;
const STEP: u64 = 30;

/// Generate a new TOTP secret and return (base32_secret, otpauth_uri).
pub fn generate_secret(username: &str) -> anyhow::Result<(String, String)> {
    let secret = Secret::generate_secret();
    let totp = TOTP::new(
        Algorithm::SHA1,
        DIGITS,
        1, // skew (allow 1 step tolerance)
        STEP,
        secret.to_bytes().map_err(|e| anyhow::anyhow!("{e}"))?,
        Some(ISSUER.into()),
        username.into(),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    let uri = totp.get_url();
    let b32 = secret.to_encoded().to_string();

    Ok((b32, uri))
}

/// Verify a TOTP code against a base32-encoded secret.
pub fn verify_code(secret_b32: &str, code: &str) -> bool {
    let Ok(secret) = Secret::Encoded(secret_b32.to_string()).to_bytes() else {
        return false;
    };
    let Ok(totp) = TOTP::new(
        Algorithm::SHA1,
        DIGITS,
        1,
        STEP,
        secret,
        None,
        String::new(),
    ) else {
        return false;
    };
    totp.check_current(code).unwrap_or(false)
}
