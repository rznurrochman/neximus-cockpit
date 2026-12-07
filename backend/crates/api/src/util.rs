//! Small helpers.
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// JSON array column → Vec<String>.
pub fn json_list(s: &str) -> Vec<String> {
    serde_json::from_str(s).unwrap_or_default()
}

pub fn to_json_list(v: &[String]) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "[]".into())
}

/// Lowercase, trim, dedupe domain names in order.
pub fn clean_domains(v: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for d in v {
        let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
        if !d.is_empty() && !out.contains(&d) {
            out.push(d);
        }
    }
    out
}

/// A slug from free text ("Blog Saya" → "blog-saya", "example.com" → "example-com").
pub fn slugify(s: &str) -> String {
    let mut out = String::new();
    for c in s.to_ascii_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let out = out.trim_matches('-').to_string();
    out.chars().take(50).collect::<String>().trim_matches('-').to_string()
}

/// Fixed-window limiter by key (login attempts per IP and per username).
#[derive(Clone, Default)]
pub struct RateLimiter {
    inner: Arc<Mutex<HashMap<String, (Instant, u32)>>>,
}

impl RateLimiter {
    /// true when `key` is still under `max` hits in `window`; counts this hit.
    pub fn hit(&self, key: &str, max: u32, window: Duration) -> bool {
        let mut m = self.inner.lock();
        let now = Instant::now();
        if m.len() > 10_000 {
            m.retain(|_, (t, _)| now.duration_since(*t) < window);
        }
        let e = m.entry(key.to_string()).or_insert((now, 0));
        if now.duration_since(e.0) >= window {
            *e = (now, 0);
        }
        e.1 += 1;
        e.1 <= max
    }

    pub fn reset(&self, key: &str) {
        self.inner.lock().remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs() {
        assert_eq!(slugify("example.com"), "example-com");
        assert_eq!(slugify("  Blog Saya!! "), "blog-saya");
        assert_eq!(clean_domains(&["A.com.".into(), "a.com".into()]), vec!["a.com".to_string()]);
    }
}
