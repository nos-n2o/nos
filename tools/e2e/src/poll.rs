//! The one place a phase polls STATE (REST view, kernel read-back, an external
//! collector's output) until a condition holds (#2035). The wait is a failure
//! bound, never a pass condition: the closure answers from state, so the phase
//! passes the moment the state is right and does not depend on elapsed time.
//! The interval only sets how often the state is read.

use std::future::Future;
use std::time::Duration;

/// Calls `f` until it returns `Some`, at most `secs` seconds; the error names `what`.
pub async fn until<T, Fut>(secs: u64, what: &str, mut f: impl FnMut() -> Fut) -> anyhow::Result<T>
where
    Fut: Future<Output = anyhow::Result<Option<T>>>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(v) = f().await? {
            return Ok(v);
        }
        if tokio::time::Instant::now() >= deadline {
            anyhow::bail!("{what}: not true within {secs}s");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn returns_as_soon_as_the_state_is_right_and_fails_at_the_bound() {
        let mut n = 0;
        let got = until(5, "third try", || {
            n += 1;
            let v = n;
            async move { Ok((v == 3).then_some(v)) }
        })
        .await
        .unwrap();
        assert_eq!(got, 3);
        let err = until(1, "never", || async { Ok(None::<()>) }).await;
        assert!(err
            .unwrap_err()
            .to_string()
            .contains("never: not true within 1s"));
    }
}
