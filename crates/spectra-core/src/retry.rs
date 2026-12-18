//! Exponential backoff with jitter, bounded by a deadline (DESIGN §12.5, D16).

use std::future::Future;
use std::time::Duration;

use tokio::time::Instant;

use crate::error::CoreError;

#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    pub initial: Duration,
    pub max: Duration,
}

impl Default for RetryPolicy {
    /// 1 s → 2 → 4 … ≤ 30 s.
    fn default() -> Self {
        Self {
            initial: Duration::from_secs(1),
            max: Duration::from_secs(30),
        }
    }
}

impl RetryPolicy {
    /// Next delay after `current`: doubled, capped.
    pub fn next(&self, current: Duration) -> Duration {
        current.saturating_mul(2).min(self.max)
    }
}

/// Uniform jitter in [d/2, d] so many clients do not retry in lockstep.
pub fn jittered(delay: Duration) -> Duration {
    let unit = crate::random_bytes::<4>()
        .map(|b| f64::from(u32::from_le_bytes(b)) / f64::from(u32::MAX))
        .unwrap_or(1.0);
    delay.mul_f64(0.5 + unit / 2.0)
}

/// Runs `op` until it succeeds, fails with a non-retryable error, or the next
/// attempt would start after `deadline` (then the last error is returned).
pub async fn retry<T, F, Fut>(
    policy: &RetryPolicy,
    deadline: Instant,
    mut op: F,
) -> Result<T, CoreError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, CoreError>>,
{
    let mut backoff = policy.initial;
    loop {
        match op().await {
            Ok(value) => return Ok(value),
            Err(error) if error.is_retryable() => {
                let delay = error.retry_after().unwrap_or_else(|| jittered(backoff));
                if Instant::now() + delay > deadline {
                    return Err(error);
                }
                tokio::time::sleep(delay).await;
                backoff = policy.next(backoff);
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn server_error() -> CoreError {
        CoreError::Status {
            status: 503,
            retry_after: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn retries_until_success() {
        let calls = AtomicU32::new(0);
        let deadline = Instant::now() + Duration::from_secs(60);
        let result = retry(&RetryPolicy::default(), deadline, || async {
            if calls.fetch_add(1, Ordering::SeqCst) < 3 {
                Err(server_error())
            } else {
                Ok(7)
            }
        })
        .await;
        assert_eq!(result.unwrap(), 7);
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn stops_at_deadline_and_on_permanent_errors() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let calls = AtomicU32::new(0);
        let result: Result<(), _> = retry(&RetryPolicy::default(), deadline, || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(server_error())
        })
        .await;
        assert!(result.is_err());
        assert!(Instant::now() <= deadline);
        assert!(
            calls.load(Ordering::SeqCst) >= 3,
            "1 + 2 (+4 would pass the deadline)"
        );

        let calls = AtomicU32::new(0);
        let result: Result<(), _> = retry(&RetryPolicy::default(), deadline, || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(CoreError::Status {
                status: 404,
                retry_after: None,
            })
        })
        .await;
        assert!(result.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1, "4xx is not retried");
    }

    #[tokio::test(start_paused = true)]
    async fn honours_retry_after() {
        let start = Instant::now();
        let calls = AtomicU32::new(0);
        retry(
            &RetryPolicy::default(),
            start + Duration::from_secs(120),
            || async {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(CoreError::Status {
                        status: 429,
                        retry_after: Some(42),
                    })
                } else {
                    Ok(())
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(Instant::now() - start, Duration::from_secs(42));
    }

    #[test]
    fn backoff_doubles_and_caps() {
        let p = RetryPolicy::default();
        assert_eq!(p.next(Duration::from_secs(1)), Duration::from_secs(2));
        assert_eq!(p.next(Duration::from_secs(20)), Duration::from_secs(30));
        let j = jittered(Duration::from_secs(10));
        assert!(j >= Duration::from_secs(5) && j <= Duration::from_secs(10));
    }
}
