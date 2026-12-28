use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

#[derive(Debug, Default)]
struct State {
    cancelled: AtomicBool,
    notify: Notify,
}

#[derive(Debug, Clone, Default)]
pub struct Cancel {
    state: Arc<State>,
    deadline: Option<Instant>,
}

impl Cancel {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.state.cancelled.store(true, Ordering::SeqCst);
        self.state.notify.notify_waiters();
    }

    pub fn is_cancelled(&self) -> bool {
        self.state.cancelled.load(Ordering::SeqCst)
            || self
                .deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
    }

    pub fn with_time_limit(&self, limit: Duration) -> Self {
        let end = Instant::now().checked_add(limit);
        Self {
            state: Arc::clone(&self.state),
            deadline: self.deadline.into_iter().chain(end).min(),
        }
    }

    pub async fn cancelled(&self) {
        let mut notified = pin!(self.state.notify.notified());
        notified.as_mut().enable();
        if self.is_cancelled() {
            return;
        }
        match self.deadline {
            Some(deadline) => {
                let _ = tokio::time::timeout_at(deadline, notified).await;
            }
            None => notified.await,
        }
    }

    pub async fn sleep(&self, duration: Duration) -> bool {
        tokio::select! {
            () = tokio::time::sleep(duration) => true,
            () = self.cancelled() => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_time_limit_stops_its_own_part_and_nothing_else() {
        let whole = Cancel::new();
        let part = whole.with_time_limit(Duration::from_millis(30));
        assert!(!part.is_cancelled());
        assert!(!part.sleep(Duration::from_secs(60)).await);
        assert!(part.is_cancelled());
        assert!(!whole.is_cancelled());
        let longer = part.with_time_limit(Duration::from_secs(60));
        assert!(longer.is_cancelled());
        let other = whole.with_time_limit(Duration::from_secs(60));
        assert!(!other.is_cancelled());
        whole.cancel();
        assert!(other.is_cancelled());
    }

    #[tokio::test]
    async fn cancelling_wakes_waiters_and_sleepers() {
        let cancel = Cancel::new();
        assert!(!cancel.is_cancelled());
        assert!(cancel.sleep(Duration::from_millis(1)).await);
        let waiter = {
            let cancel = cancel.clone();
            tokio::spawn(async move { cancel.sleep(Duration::from_secs(60)).await })
        };
        tokio::task::yield_now().await;
        cancel.cancel();
        let finished = tokio::time::timeout(Duration::from_secs(5), waiter).await;
        assert!(matches!(finished, Ok(Ok(false))));
        assert!(cancel.is_cancelled());
        tokio::time::timeout(Duration::from_secs(1), cancel.cancelled())
            .await
            .unwrap();
    }
}
