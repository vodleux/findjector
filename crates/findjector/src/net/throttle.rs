use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::config::ThrottleSettings;

const SLOWEST_INTERVAL: Duration = Duration::from_secs(2);
const LONGEST_PAUSE: Duration = Duration::from_secs(30);
const RECOVERY_STREAK: u32 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Overloaded { retry_after: Option<Duration> },
    TransportFailure,
}

struct Pacing {
    base_interval: Duration,
    interval: Duration,
    next_slot: Instant,
    pause_until: Option<Instant>,
    success_streak: u32,
    failure_streak: u32,
    overload_streak: u32,
}

struct HostGate {
    semaphore: Arc<Semaphore>,
    pacing: Mutex<Pacing>,
}

pub struct Throttle {
    base_interval: Duration,
    max_concurrency: usize,
    gates: Mutex<HashMap<String, Arc<HostGate>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Throttle {
    pub fn new(settings: &ThrottleSettings) -> Self {
        let base_interval = Duration::from_secs(1)
            .checked_div(settings.requests_per_second.max(1))
            .unwrap_or(Duration::from_secs(1));
        Self {
            base_interval,
            max_concurrency: settings.max_concurrency.max(1),
            gates: Mutex::new(HashMap::new()),
        }
    }

    fn gate(&self, host: &str) -> Arc<HostGate> {
        let mut gates = lock(&self.gates);
        if let Some(existing) = gates.get(host) {
            return Arc::clone(existing);
        }
        let gate = Arc::new(HostGate {
            semaphore: Arc::new(Semaphore::new(self.max_concurrency)),
            pacing: Mutex::new(Pacing {
                base_interval: self.base_interval,
                interval: self.base_interval,
                next_slot: Instant::now(),
                pause_until: None,
                success_streak: 0,
                failure_streak: 0,
                overload_streak: 0,
            }),
        });
        gates.insert(host.to_owned(), Arc::clone(&gate));
        gate
    }

    pub async fn acquire(&self, host: &str) -> Option<OwnedSemaphorePermit> {
        let gate = self.gate(host);
        let permit = Arc::clone(&gate.semaphore).acquire_owned().await.ok()?;
        let wait = reserve_slot(&mut lock(&gate.pacing), Instant::now());
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
        Some(permit)
    }

    pub fn record(&self, host: &str, outcome: Outcome) {
        let gate = self.gate(host);
        apply_outcome(&mut lock(&gate.pacing), outcome, Instant::now());
    }

    pub fn failure_streak(&self, host: &str) -> u32 {
        let gate = self.gate(host);
        lock(&gate.pacing).failure_streak
    }

    pub fn overload_streak(&self, host: &str) -> u32 {
        let gate = self.gate(host);
        lock(&gate.pacing).overload_streak
    }
}

fn reserve_slot(pacing: &mut Pacing, now: Instant) -> Duration {
    let mut slot = pacing.next_slot.max(now);
    if let Some(pause_until) = pacing.pause_until {
        if pause_until > slot {
            slot = pause_until;
        } else {
            pacing.pause_until = None;
        }
    }
    pacing.next_slot = slot.checked_add(pacing.interval).unwrap_or(slot);
    slot.saturating_duration_since(now)
}

fn apply_outcome(pacing: &mut Pacing, outcome: Outcome, now: Instant) {
    match outcome {
        Outcome::Success => {
            pacing.failure_streak = 0;
            pacing.overload_streak = 0;
            pacing.success_streak = pacing.success_streak.saturating_add(1);
            if pacing.success_streak >= RECOVERY_STREAK && pacing.interval > pacing.base_interval {
                let faster = pacing.interval.checked_div(2).unwrap_or(pacing.interval);
                pacing.interval = faster.max(pacing.base_interval);
                pacing.success_streak = 0;
            }
        }
        Outcome::Overloaded { retry_after } => {
            pacing.success_streak = 0;
            pacing.overload_streak = pacing.overload_streak.saturating_add(1);
            pacing.interval = pacing.interval.saturating_mul(2).min(SLOWEST_INTERVAL);
            let pause = retry_after.unwrap_or(pacing.interval).min(LONGEST_PAUSE);
            pacing.pause_until = pacing.pause_until.max(now.checked_add(pause));
        }
        Outcome::TransportFailure => {
            pacing.success_streak = 0;
            pacing.failure_streak = pacing.failure_streak.saturating_add(1);
            let slower = pacing
                .interval
                .saturating_mul(3)
                .checked_div(2)
                .unwrap_or(pacing.interval);
            pacing.interval = slower.min(SLOWEST_INTERVAL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pacing(interval_ms: u64, now: Instant) -> Pacing {
        Pacing {
            base_interval: Duration::from_millis(interval_ms),
            interval: Duration::from_millis(interval_ms),
            next_slot: now,
            pause_until: None,
            success_streak: 0,
            failure_streak: 0,
            overload_streak: 0,
        }
    }

    #[test]
    fn slots_are_spaced_by_the_interval() {
        let now = Instant::now();
        let mut state = pacing(100, now);
        assert_eq!(reserve_slot(&mut state, now), Duration::ZERO);
        assert_eq!(reserve_slot(&mut state, now), Duration::from_millis(100));
        assert_eq!(reserve_slot(&mut state, now), Duration::from_millis(200));
    }

    #[test]
    fn overload_doubles_interval_and_honours_bounded_retry_after() {
        let now = Instant::now();
        let mut state = pacing(100, now);
        apply_outcome(
            &mut state,
            Outcome::Overloaded {
                retry_after: Some(Duration::from_secs(3_600)),
            },
            now,
        );
        assert_eq!(state.interval, Duration::from_millis(200));
        assert_eq!(reserve_slot(&mut state, now), LONGEST_PAUSE);
    }

    #[test]
    fn interval_never_exceeds_the_slowest_setting() {
        let now = Instant::now();
        let mut state = pacing(100, now);
        for _ in 0..20 {
            apply_outcome(&mut state, Outcome::Overloaded { retry_after: None }, now);
        }
        assert_eq!(state.interval, SLOWEST_INTERVAL);
        assert_eq!(state.overload_streak, 20);
        assert_eq!(state.failure_streak, 0);
    }

    #[test]
    fn sustained_success_recovers_towards_base_rate() {
        let now = Instant::now();
        let mut state = pacing(100, now);
        apply_outcome(&mut state, Outcome::Overloaded { retry_after: None }, now);
        for _ in 0..(RECOVERY_STREAK * 10) {
            apply_outcome(&mut state, Outcome::Success, now);
        }
        assert_eq!(state.interval, Duration::from_millis(100));
        assert_eq!(state.overload_streak, 0);
    }

    #[test]
    fn recovery_from_the_slowest_rate_takes_a_bounded_number_of_successes() {
        let now = Instant::now();
        let mut state = pacing(100, now);
        for _ in 0..20 {
            apply_outcome(&mut state, Outcome::Overloaded { retry_after: None }, now);
        }
        let mut successes = 0_u32;
        while state.interval > Duration::from_millis(100) {
            apply_outcome(&mut state, Outcome::Success, now);
            successes = successes.saturating_add(1);
            assert!(successes < 100);
        }
        assert!(successes <= RECOVERY_STREAK * 5);
    }

    #[test]
    fn transport_failures_slow_down_gently() {
        let now = Instant::now();
        let mut state = pacing(100, now);
        apply_outcome(&mut state, Outcome::TransportFailure, now);
        assert_eq!(state.interval, Duration::from_millis(150));
    }

    #[test]
    fn a_later_answer_never_shortens_a_requested_pause() {
        let now = Instant::now();
        let mut state = pacing(100, now);
        let asked = Outcome::Overloaded {
            retry_after: Some(Duration::from_secs(20)),
        };
        apply_outcome(&mut state, asked, now);
        apply_outcome(&mut state, Outcome::Overloaded { retry_after: None }, now);
        assert_eq!(state.pause_until, Some(now + Duration::from_secs(20)));
        assert_eq!(reserve_slot(&mut state, now), Duration::from_secs(20));
    }
}
