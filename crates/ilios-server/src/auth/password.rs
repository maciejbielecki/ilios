//! Argon2id password hashing (PHC strings) and the password policy.

use std::sync::{Arc, LazyLock};

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

/// Minimum password length (characters).
pub const MIN_LEN: usize = 10;
/// Maximum password length (bytes) — bounds hashing cost.
pub const MAX_LEN: usize = 1024;

fn hasher() -> Argon2<'static> {
    // OWASP baseline: m = 19 MiB, t = 2, p = 1.
    let params = Params::new(19 * 1024, 2, 1, None).unwrap_or_default();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Check the password policy. Returns a user-facing message on failure.
pub fn check_policy(password: &str, username: &str) -> Result<(), String> {
    if password.chars().count() < MIN_LEN {
        return Err(format!("password must be at least {MIN_LEN} characters long"));
    }
    if password.len() > MAX_LEN {
        return Err(format!("password must be at most {MAX_LEN} bytes long"));
    }
    if !username.is_empty() && password.to_lowercase().contains(&username.to_lowercase()) {
        return Err("password must not contain the username".into());
    }
    if password.chars().all(|c| c == password.chars().next().unwrap_or(' ')) {
        return Err("password must not consist of a single repeated character".into());
    }
    Ok(())
}

/// Hash a password (blocking, CPU heavy — call through `spawn_blocking`).
pub fn hash_blocking(password: &str) -> Result<String, String> {
    let mut salt_bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|e| e.to_string())?;
    hasher().hash_password(password.as_bytes(), &salt).map(|h| h.to_string()).map_err(|e| e.to_string())
}

/// Verify a password against a PHC string (blocking).
pub fn verify_blocking(password: &str, phc: &str) -> bool {
    match PasswordHash::new(phc) {
        Ok(parsed) => hasher().verify_password(password.as_bytes(), &parsed).is_ok(),
        Err(_) => false,
    }
}

/// Hash computations running at once: each takes 19 MiB and one core, and
/// anybody can cause one with a login attempt. More than this wait their turn.
fn slots() -> Arc<Semaphore> {
    static SLOTS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| {
        let cores = std::thread::available_parallelism().map_or(2, |n| n.get());
        Arc::new(Semaphore::new(cores.clamp(2, 8)))
    });
    SLOTS.clone()
}

/// Run `f` on a blocking thread in one of the [`slots`]. The slot belongs to
/// the computation, not to the caller: a request that is given up keeps it
/// until the hash is done.
async fn in_slot<T: Send + 'static>(slots: Arc<Semaphore>, f: impl FnOnce() -> T + Send + 'static) -> anyhow::Result<T> {
    let slot = slots.acquire_owned().await?;
    Ok(tokio::task::spawn_blocking(move || {
        let _slot = slot;
        f()
    })
    .await?)
}

/// Async wrapper around [`hash_blocking`].
pub async fn hash(password: &str) -> anyhow::Result<String> {
    let pw = Zeroizing::new(password.to_string());
    in_slot(slots(), move || hash_blocking(&pw)).await?.map_err(|e| anyhow::anyhow!("password hashing failed: {e}"))
}

/// In `users.password_hash`: the account has no password (it logs in through
/// a provider). Not a hash, so nothing matches it.
pub const NO_PASSWORD: &str = "!";

/// Async wrapper around [`verify_blocking`]. With `phc = None` a dummy hash is
/// verified so that unknown users take as long as known ones; the same goes
/// for accounts without a password.
pub async fn verify(password: &str, phc: Option<String>) -> bool {
    let pw = Zeroizing::new(password.to_string());
    in_slot(slots(), move || match phc.filter(|p| p != NO_PASSWORD) {
        Some(p) => verify_blocking(&pw, &p),
        None => {
            // same cost as a real verification, never succeeds
            let _ = verify_blocking(&pw, dummy_hash());
            false
        }
    })
    .await
    .unwrap_or(false)
}

/// Argon2id hash of a random string, used to equalize timing for unknown users.
fn dummy_hash() -> &'static str {
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    DUMMY.get_or_init(|| hash_blocking(&crate::crypto::random_token(24)).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify() {
        let h = hash_blocking("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(verify_blocking("correct horse battery", &h));
        assert!(!verify_blocking("wrong", &h));
        assert!(!verify_blocking("x", "not a hash"));
    }

    #[test]
    fn policy() {
        assert!(check_policy("short", "bob").is_err());
        assert!(check_policy("aaaaaaaaaaaa", "bob").is_err());
        assert!(check_policy("my-bob-password", "bob").is_err());
        assert!(check_policy("a long enough passphrase", "bob").is_ok());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn computations_are_bounded_even_when_abandoned() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;
        let (running, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let slots = Arc::new(Semaphore::new(2));
        let mut callers = Vec::new();
        for _ in 0..8 {
            let (r, p, s) = (running.clone(), peak.clone(), slots.clone());
            callers.push(tokio::spawn(async move {
                let job = in_slot(s, move || {
                    p.fetch_max(r.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(60));
                    r.fetch_sub(1, Ordering::SeqCst);
                });
                // every caller gives up before its computation is done
                let _ = tokio::time::timeout(Duration::from_millis(30), job).await;
            }));
        }
        for c in callers {
            c.await.unwrap();
        }
        let _all = tokio::time::timeout(Duration::from_secs(5), slots.acquire_many(2)).await.unwrap().unwrap();
        assert!((1..=2).contains(&peak.load(Ordering::SeqCst)));
    }

    #[tokio::test]
    async fn dummy_never_verifies() {
        assert!(!verify("anything", None).await);
        assert!(!verify(NO_PASSWORD, Some(NO_PASSWORD.into())).await);
    }
}
