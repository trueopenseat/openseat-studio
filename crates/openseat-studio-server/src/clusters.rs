//! What the active server does with its clusters beside the sessions: it says
//! at the start which of them it cannot serve (KINS-01), and it tries the
//! admission boundary of directory mode again and again (KUBE-04). A launch
//! counts on the newest try, and only the instance that launches needs one.

use openseat_studio_auth::identity::MappedGroups;
use openseat_studio_launch::{Backends, Launcher};
use openseat_studio_types::error::{Error, ErrorCode, Result};
use openseat_studio_types::id::UserId;
use openseat_studio_types::launcher::BoxFuture;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// From one try to the next.
const EVERY: Duration = Duration::from_secs(10 * 60);
/// The pause where a cluster gave no answer. A try counts for 15 minutes, so
/// one that is missed is made up for before launches are refused.
const AGAIN: Duration = Duration::from_secs(60);
/// An open boundary is asked about again for up to 90 seconds.
const LIMIT: Duration = Duration::from_secs(2 * 60);

/// The time to read an owner mapping, inside that of the whole identity of a
/// start (KUBE-05, step 2).
const MAPPING_LIMIT: Duration = Duration::from_secs(8);

/// The owner mappings of the clusters, for the people whose sign-in says
/// their uid and not their groups (SIGN-12).
pub struct Mappings(pub Backends);

impl MappedGroups for Mappings {
    fn groups(&self, backend: String, owner: UserId) -> BoxFuture<'_, Result<Vec<u32>>> {
        Box::pin(async move {
            let (_, launcher) = self
                .0
                .kubernetes()
                .find(|(name, _)| *name == backend)
                .ok_or_else(|| Error::of(ErrorCode::LauncherUnavailable))?;
            let deadline = Instant::now() + MAPPING_LIMIT;
            launcher.mapped_groups(owner, deadline).await
        })
    }
}

/// Watches each cluster while this instance is the active one. It ends only
/// where there is none.
pub async fn watch(backends: Backends, active: watch::Receiver<bool>) {
    let all = backends.kubernetes().map(|(name, launcher)| {
        let active = active.clone();
        async move {
            greet(name, launcher, active.clone()).await;
            keep_trying(active, || async move {
                let tried = launcher.probe_admission(Instant::now() + LIMIT).await;
                if let Err(error) = &tried {
                    tracing::warn!(backend = name, %error, "the admission boundary could not be tried");
                }
                tried
            })
            .await;
        }
    });
    futures_util::future::join_all(all).await;
}

/// Says once why no session starts on a cluster that is away or too old. Each
/// launch is refused for the same reason, so nothing else follows from it.
async fn greet(name: &str, launcher: &impl Launcher, mut active: watch::Receiver<bool>) {
    if active.wait_for(|is| *is).await.is_err() {
        return;
    }
    let asked = tokio::time::timeout(LIMIT, launcher.capabilities()).await;
    let answer = asked.unwrap_or_else(|_| Err(Error::of(ErrorCode::LauncherUnavailable)));
    if let Err(error) = answer {
        let reason = error.detail.get("reason").and_then(|r| r.as_str());
        tracing::error!(backend = name, %error, reason, "no session can start on this cluster now");
    }
}

/// Tries at once when the instance becomes the active one, then at the
/// interval, and not at all while it is another one's turn.
async fn keep_trying<F>(mut active: watch::Receiver<bool>, attempt: impl Fn() -> F)
where
    F: Future<Output = Result<()>>,
{
    // The sender lives as long as the lifecycle.
    while active.wait_for(|is| *is).await.is_ok() {
        let turn = async {
            loop {
                let pause = if attempt().await.is_ok() {
                    EVERY
                } else {
                    AGAIN
                };
                tokio::time::sleep(pause).await;
            }
        };
        let mut over = active.clone();
        tokio::select! {
            () = turn => {}
            _ = over.wait_for(|is| !*is) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// KUBE-04: at once, every ten minutes, and sooner after no answer. A
    /// standby tries nothing.
    #[tokio::test(start_paused = true)]
    async fn the_active_one_tries_at_once_and_every_ten_minutes() {
        let (turn, active) = watch::channel(false);
        let tries = Arc::new(AtomicU32::new(0));
        let counted = tries.clone();
        let task = tokio::spawn(keep_trying(active, move || {
            let number = counted.fetch_add(1, Ordering::SeqCst);
            async move {
                // The third has no answer.
                match number {
                    2 => Err(Error::of(ErrorCode::LauncherUnavailable)),
                    _ => Ok(()),
                }
            }
        }));
        let after = async |seconds| {
            tokio::time::sleep(Duration::from_secs(seconds)).await;
            tries.load(Ordering::SeqCst)
        };
        assert_eq!(after(3600).await, 0);
        turn.send_replace(true);
        assert_eq!(after(1).await, 1);
        assert_eq!(after(598).await, 1);
        assert_eq!(after(2).await, 2);
        assert_eq!(after(600).await, 3);
        assert_eq!(after(60).await, 4);
        turn.send_replace(false);
        assert_eq!(after(3600).await, 4);
        turn.send_replace(true);
        assert_eq!(after(1).await, 5);
        task.abort();
    }
}
