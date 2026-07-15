//! RFC 5802 SCRAM client for MongoDB upstream auth (SCRAM-SHA-256 and
//! SCRAM-SHA-1). No channel binding (gs2 "n,,"). Mechanism-specific
//! credential rules: SHA-256 SASLpreps the password (RFC 4013); SHA-1 uses
//! MongoDB's md5("user:mongo:password") hex digest as the password.
//! Verified against the RFC 5802/7677 test vectors in the tests below.

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mechanism {
    Sha1,
    Sha256,
}

impl Mechanism {
    pub fn as_str(&self) -> &'static str {
        match self {
            Mechanism::Sha1 => "SCRAM-SHA-1",
            Mechanism::Sha256 => "SCRAM-SHA-256",
        }
    }
}

/// MongoDB's SCRAM-SHA-1 credential rule.
pub(crate) fn mongo_sha1_password(user: &str, password: &str) -> String {
    let mut h = Md5::new();
    h.update(format!("{user}:mongo:{password}").as_bytes());
    hex::encode(h.finalize())
}

pub struct ScramClient {
    mechanism: Mechanism,
    user_escaped: String,
    password: String,
    client_nonce: String,
    /// Set by handle_server_first; consumed by verify_server_final.
    server_signature_b64: Option<String>,
}

impl ScramClient {
    pub fn new(mechanism: Mechanism, user: &str, password: &str) -> Result<ScramClient> {
        let nonce: String = {
            use rand::Rng;
            let mut rng = rand::thread_rng();
            (0..24)
                .map(|_| {
                    // printable, excluding ',' per RFC 5802
                    let c = rng.gen_range(0x21u8..=0x7E);
                    if c == b',' {
                        '-'
                    } else {
                        c as char
                    }
                })
                .collect()
        };
        Self::build(mechanism, user, password, nonce, true)
    }

    #[cfg(test)]
    fn with_nonce_raw_password(
        mechanism: Mechanism,
        user: &str,
        password: &str,
        nonce: &str,
    ) -> Result<ScramClient> {
        // Raw: skip the mechanism credential rule so RFC vectors apply as-is.
        Self::build(mechanism, user, password, nonce.to_string(), false)
    }

    fn build(
        mechanism: Mechanism,
        user: &str,
        password: &str,
        client_nonce: String,
        apply_credential_rule: bool,
    ) -> Result<ScramClient> {
        let password = if !apply_credential_rule {
            password.to_string()
        } else {
            match mechanism {
                Mechanism::Sha1 => mongo_sha1_password(user, password),
                Mechanism::Sha256 => stringprep::saslprep(password)
                    .context("password fails SASLprep")?
                    .into_owned(),
            }
        };
        let user_escaped = user.replace('=', "=3D").replace(',', "=2C");
        Ok(ScramClient {
            mechanism,
            user_escaped,
            password,
            client_nonce,
            server_signature_b64: None,
        })
    }

    pub fn client_first(&self) -> String {
        format!("n,,{}", self.client_first_bare())
    }

    fn client_first_bare(&self) -> String {
        format!("n={},r={}", self.user_escaped, self.client_nonce)
    }

    pub fn handle_server_first(&mut self, server_first: &str) -> Result<String> {
        let mut r = None;
        let mut s = None;
        let mut i = None;
        for part in server_first.split(',') {
            match part.split_once('=') {
                Some(("r", v)) => r = Some(v.to_string()),
                Some(("s", v)) => s = Some(v.to_string()),
                Some(("i", v)) => i = Some(v.to_string()),
                _ => {} // extensions ignored per RFC
            }
        }
        let (combined_nonce, salt_b64, iter_str) = match (r, s, i) {
            (Some(r), Some(s), Some(i)) => (r, s, i),
            _ => bail!("malformed server-first message {server_first:?}"),
        };
        if !combined_nonce.starts_with(&self.client_nonce) {
            bail!("server nonce does not extend the client nonce");
        }
        let salt = B64.decode(&salt_b64).context("server salt is not base64")?;
        let iterations: u32 = iter_str.parse().context("iteration count")?;
        if iterations < 4096 {
            bail!("server iteration count {iterations} below the RFC 5802 minimum");
        }

        let client_final_no_proof = format!("c=biws,r={combined_nonce}");
        let auth_message = format!(
            "{},{server_first},{client_final_no_proof}",
            self.client_first_bare()
        );

        let (proof, server_sig) = match self.mechanism {
            Mechanism::Sha1 => scram_proof::<Sha1, Hmac<Sha1>>(
                &self.password,
                &salt,
                iterations,
                &auth_message,
                20,
            ),
            Mechanism::Sha256 => scram_proof::<Sha256, Hmac<Sha256>>(
                &self.password,
                &salt,
                iterations,
                &auth_message,
                32,
            ),
        };
        self.server_signature_b64 = Some(B64.encode(server_sig));
        Ok(format!("{client_final_no_proof},p={}", B64.encode(proof)))
    }

    pub fn verify_server_final(&self, server_final: &str) -> Result<()> {
        if let Some(err) = server_final.strip_prefix("e=") {
            bail!("server rejected SCRAM authentication: {err}");
        }
        let v = server_final
            .split(',')
            .find_map(|p| p.strip_prefix("v="))
            .ok_or_else(|| anyhow::anyhow!("server-final has no verifier"))?;
        let expected = self
            .server_signature_b64
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("verify called before handle_server_first"))?;
        if v != expected {
            bail!("server signature mismatch — the upstream is not who it claims to be");
        }
        Ok(())
    }
}

/// The RFC 5802 dance: SaltedPassword = Hi(password, salt, i);
/// ClientKey = HMAC(SaltedPassword, "Client Key"); StoredKey = H(ClientKey);
/// ClientProof = ClientKey XOR HMAC(StoredKey, AuthMessage);
/// ServerSignature = HMAC(HMAC(SaltedPassword, "Server Key"), AuthMessage).
fn scram_proof<D, M>(
    password: &str,
    salt: &[u8],
    iterations: u32,
    auth_message: &str,
    key_len: usize,
) -> (Vec<u8>, Vec<u8>)
where
    D: Digest,
    M: Mac + hmac::digest::KeyInit + hmac::digest::FixedOutput + Clone + Sync,
{
    let mut salted = vec![0u8; key_len];
    pbkdf2::pbkdf2::<M>(password.as_bytes(), salt, iterations, &mut salted)
        .expect("pbkdf2 output length is fixed");
    let hmac_over = |key: &[u8], data: &[u8]| -> Vec<u8> {
        let mut mac = <M as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
        Mac::update(&mut mac, data);
        mac.finalize().into_bytes().to_vec()
    };
    let client_key = hmac_over(&salted, b"Client Key");
    let stored_key = D::digest(&client_key).to_vec();
    let client_sig = hmac_over(&stored_key, auth_message.as_bytes());
    let proof: Vec<u8> = client_key
        .iter()
        .zip(client_sig.iter())
        .map(|(a, b)| a ^ b)
        .collect();
    let server_key = hmac_over(&salted, b"Server Key");
    let server_sig = hmac_over(&server_key, auth_message.as_bytes());
    (proof, server_sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5802 §5 example (SCRAM-SHA-1, user "user", pass "pencil").
    /// MongoDB's SHA-1 credential rule is bypassed via raw_password below —
    /// the RFC vector exercises the SCRAM core itself.
    #[test]
    fn rfc5802_sha1_vector() {
        let mut c = ScramClient::with_nonce_raw_password(
            Mechanism::Sha1,
            "user",
            "pencil",
            "fyko+d2lbbFgONRv9qkxdawL",
        )
        .unwrap();
        assert_eq!(c.client_first(), "n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL");
        let final_msg = c
            .handle_server_first(
                "r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096",
            )
            .unwrap();
        assert_eq!(
            final_msg,
            "c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts="
        );
        c.verify_server_final("v=rmF9pqV8S7suAoZWja4dJRkFsKQ=")
            .unwrap();
        assert!(c
            .verify_server_final("v=AAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .is_err());
        assert!(c.verify_server_final("e=other-error").is_err());
    }

    /// RFC 7677 §3 example (SCRAM-SHA-256, user "user", pass "pencil").
    #[test]
    fn rfc7677_sha256_vector() {
        let mut c = ScramClient::with_nonce_raw_password(
            Mechanism::Sha256,
            "user",
            "pencil",
            "rOprNGfwEbeRWgbNEkqO",
        )
        .unwrap();
        assert_eq!(c.client_first(), "n,,n=user,r=rOprNGfwEbeRWgbNEkqO");
        let final_msg = c
            .handle_server_first(
                "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
            )
            .unwrap();
        assert_eq!(
            final_msg,
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );
        c.verify_server_final("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")
            .unwrap();
    }

    /// MongoDB's SHA-1 credential rule: password := hex(md5("user:mongo:pass")).
    #[test]
    fn mongodb_sha1_credential_rule() {
        assert_eq!(
            mongo_sha1_password("user", "pencil"),
            "1c33006ec1ffd90f9cadcbcc0e118200" // md5("user:mongo:pencil")
        );
    }

    #[test]
    fn username_escaping_and_nonce_rules() {
        // '=' and ',' in usernames are escaped per RFC 5802 §5.1.
        let c =
            ScramClient::with_nonce_raw_password(Mechanism::Sha256, "a=b,c", "x", "NONCE").unwrap();
        assert_eq!(c.client_first(), "n,,n=a=3Db=2Cc,r=NONCE");
        // Server nonce must extend the client nonce (prefix check).
        let mut c =
            ScramClient::with_nonce_raw_password(Mechanism::Sha256, "u", "x", "abc").unwrap();
        assert!(c
            .handle_server_first("r=zzz-not-a-prefix,s=QSXCR+Q6sek8bf92,i=4096")
            .is_err());
        // Random nonces differ across clients.
        let a = ScramClient::new(Mechanism::Sha256, "u", "x")
            .unwrap()
            .client_first();
        let b = ScramClient::new(Mechanism::Sha256, "u", "x")
            .unwrap()
            .client_first();
        assert_ne!(a, b);
    }
}
