//! Tiny fixed-window rate limiter keyed by string (IP address, username).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct Limiter {
    max: u32,
    window: Duration,
    map: Mutex<HashMap<String, (Instant, u32)>>,
}

impl Limiter {
    pub fn new(max: u32, window: Duration) -> Self {
        Self {
            max,
            window,
            map: Mutex::new(HashMap::new()),
        }
    }

    /// Record a hit; returns false if the key is over its limit.
    pub fn hit(&self, key: &str) -> bool {
        let mut map = self.map.lock().unwrap();
        let now = Instant::now();
        if map.len() > 10_000 {
            map.retain(|_, (t, _)| now.duration_since(*t) < self.window);
        }
        let e = map.entry(key.to_string()).or_insert((now, 0));
        if now.duration_since(e.0) >= self.window {
            *e = (now, 0);
        }
        e.1 += 1;
        e.1 <= self.max
    }

    pub fn is_limited(&self, key: &str) -> bool {
        let map = self.map.lock().unwrap();
        map.get(key)
            .is_some_and(|(t, n)| Instant::now().duration_since(*t) < self.window && *n >= self.max)
    }

    pub fn reset(&self, key: &str) {
        self.map.lock().unwrap().remove(key);
    }
}
