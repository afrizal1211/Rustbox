//! Reconnect backoff policy and session-state machine (pure logic).

use std::time::Duration;

/// First reconnect delay.
pub const INITIAL_BACKOFF: Duration = Duration::from_millis(500);
/// Longest reconnect delay.
pub const MAX_BACKOFF: Duration = Duration::from_secs(15);
/// Reconnect attempts before giving up for good.
pub const MAX_ATTEMPTS: u32 = 12;

/// Delay before reconnect attempt `attempt` (1-based), exponential from
/// 500 ms, doubling each time and capped at 15 s.
pub fn backoff_delay(attempt: u32) -> Duration {
    if attempt == 0 {
        return INITIAL_BACKOFF;
    }
    let shift = attempt.saturating_sub(1).min(16);
    let millis = INITIAL_BACKOFF.as_millis() as u64;
    let scaled = millis.saturating_mul(1u64 << shift);
    Duration::from_millis(scaled).min(MAX_BACKOFF)
}

/// Lifecycle of the L3 API session as shown to the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionState {
    /// Disconnected; the loader is showing.
    Disconnected,
    /// First connection attempt in flight.
    Connecting,
    /// Connected and authenticated.
    Connected,
    /// Waiting to retry; `attempt` is the attempt that just failed and
    /// `retry_after` is the delay before the next try.
    Reconnecting {
        /// Number of failures so far.
        attempt: u32,
        /// Delay before the next attempt.
        retry_after: Duration,
    },
    /// Gave up after too many attempts, or the user cancelled.
    Dead {
        /// Last error text.
        reason: String,
    },
}

impl SessionState {
    /// True while the UI should show the Cancel button.
    pub fn is_reconnecting(&self) -> bool {
        matches!(self, SessionState::Reconnecting { .. })
    }
}

/// State machine driving reconnect decisions.
#[derive(Debug, Clone)]
pub struct ReconnectPolicy {
    attempt: u32,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl ReconnectPolicy {
    /// Fresh policy with zero attempts.
    pub fn new() -> Self {
        Self { attempt: 0 }
    }

    /// Current attempt count.
    pub fn attempt(&self) -> u32 {
        self.attempt
    }

    /// Record a failed connection attempt.
    ///
    /// Returns the next state: `Reconnecting` while attempts remain,
    /// otherwise `Dead`.
    pub fn on_failure(&mut self, reason: &str) -> SessionState {
        self.attempt += 1;
        if self.attempt > MAX_ATTEMPTS {
            SessionState::Dead {
                reason: reason.to_string(),
            }
        } else {
            SessionState::Reconnecting {
                attempt: self.attempt,
                retry_after: backoff_delay(self.attempt),
            }
        }
    }

    /// Record a successful (re)connection.
    pub fn on_connected(&mut self) -> SessionState {
        self.attempt = 0;
        SessionState::Connected
    }

    /// User asked to cancel reconnecting.
    pub fn on_cancel(&mut self) -> SessionState {
        self.attempt = 0;
        SessionState::Dead {
            reason: String::from("cancelled by user"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_and_caps() {
        assert_eq!(backoff_delay(1), Duration::from_millis(500));
        assert_eq!(backoff_delay(2), Duration::from_millis(1000));
        assert_eq!(backoff_delay(3), Duration::from_secs(2));
        assert_eq!(backoff_delay(4), Duration::from_secs(4));
        assert_eq!(backoff_delay(5), Duration::from_secs(8));
        assert_eq!(backoff_delay(6), Duration::from_secs(15));
        assert_eq!(backoff_delay(50), Duration::from_secs(15));
        assert_eq!(backoff_delay(0), Duration::from_millis(500));
    }

    #[test]
    fn policy_walks_through_states() {
        let mut policy = ReconnectPolicy::new();
        assert_eq!(policy.on_connected(), SessionState::Connected);

        let state = policy.on_failure("connection refused");
        assert_eq!(
            state,
            SessionState::Reconnecting {
                attempt: 1,
                retry_after: Duration::from_millis(500)
            }
        );
        assert!(state.is_reconnecting());

        let state = policy.on_failure("timeout");
        assert_eq!(
            state,
            SessionState::Reconnecting {
                attempt: 2,
                retry_after: Duration::from_secs(1)
            }
        );

        assert_eq!(policy.on_connected(), SessionState::Connected);
        assert_eq!(policy.attempt(), 0);
    }

    #[test]
    fn policy_dies_after_max_attempts() {
        let mut policy = ReconnectPolicy::new();
        for _ in 0..MAX_ATTEMPTS {
            assert!(policy.on_failure("down").is_reconnecting());
        }
        assert!(matches!(
            policy.on_failure("down"),
            SessionState::Dead { .. }
        ));
    }

    #[test]
    fn cancel_resets_policy() {
        let mut policy = ReconnectPolicy::new();
        policy.on_failure("down");
        let state = policy.on_cancel();
        assert!(matches!(state, SessionState::Dead { .. }));
        assert_eq!(policy.attempt(), 0);
    }
}
