use std::collections::{HashMap, VecDeque};

#[derive(Debug, Clone)]
pub struct RateLimiter {
    max_events: usize,
    window_ms: u64,
    buckets: HashMap<String, VecDeque<u64>>,
}

impl RateLimiter {
    pub fn new(max_events: usize, window_ms: u64) -> Self {
        Self {
            max_events: max_events.max(1),
            window_ms: window_ms.max(100),
            buckets: HashMap::new(),
        }
    }

    pub fn check_and_record(&mut self, key: &str, now_ms: u64) -> Result<(), u64> {
        let queue = self.buckets.entry(key.to_lowercase()).or_default();
        let cutoff = now_ms.saturating_sub(self.window_ms);
        while let Some(&ts) = queue.front() {
            if ts <= cutoff {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= self.max_events {
            let oldest = *queue.front().unwrap_or(&now_ms);
            let retry_after_ms = oldest.saturating_add(self.window_ms).saturating_sub(now_ms);
            return Err(retry_after_ms.max(1));
        }
        queue.push_back(now_ms);
        Ok(())
    }
}
