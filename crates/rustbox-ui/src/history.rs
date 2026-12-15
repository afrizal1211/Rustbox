//! Bounded render samples for interface traffic sparklines.

use std::collections::VecDeque;

/// Capacity of the rolling traffic buffer: about one minute of samples.
pub const TRAFFIC_CAPACITY: usize = 60;

/// Bounded Tx/Rx history for one interface.
#[derive(Debug)]
pub struct TrafficHistory {
    samples: VecDeque<(u64, u64)>,
}

impl Default for TrafficHistory {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficHistory {
    /// Empty history.
    pub fn new() -> Self {
        Self {
            samples: VecDeque::with_capacity(TRAFFIC_CAPACITY),
        }
    }

    /// Push one `(rx_bps, tx_bps)` sample, dropping the oldest beyond capacity.
    pub fn push(&mut self, rx_bps: u64, tx_bps: u64) {
        self.samples.push_back((rx_bps, tx_bps));
        while self.samples.len() > TRAFFIC_CAPACITY {
            self.samples.pop_front();
        }
    }

    /// Sample count.
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    /// True when no sample exists yet.
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// Receive series, oldest first.
    pub fn rx(&self) -> Vec<f32> {
        self.samples.iter().map(|(rx, _)| *rx as f32).collect()
    }

    /// Transmit series, oldest first.
    pub fn tx(&self) -> Vec<f32> {
        self.samples.iter().map(|(_, tx)| *tx as f32).collect()
    }

    /// Highest observed transmit rate.
    pub fn peak_tx(&self) -> u64 {
        self.samples.iter().map(|(_, tx)| *tx).max().unwrap_or(0)
    }

    /// Highest observed receive rate.
    pub fn peak_rx(&self) -> u64 {
        self.samples.iter().map(|(rx, _)| *rx).max().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_is_bounded_at_sixty_samples() {
        let mut history = TrafficHistory::new();
        for value in 0..200 {
            history.push(value, value * 2);
        }
        assert_eq!(history.len(), TRAFFIC_CAPACITY);
        assert_eq!(history.rx().first().copied(), Some(140.0));
        assert_eq!(history.peak_rx(), 199);
        assert_eq!(history.peak_tx(), 398);
    }

    #[test]
    fn empty_history_peaks_are_zero() {
        let history = TrafficHistory::new();
        assert!(history.is_empty());
        assert_eq!(history.peak_rx(), 0);
        assert_eq!(history.peak_tx(), 0);
    }
}
