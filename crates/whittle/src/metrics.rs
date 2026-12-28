//! Process-local Prometheus counters and text exposition.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// Atomic counters for the metrics endpoint.
#[derive(Debug, Default)]
pub struct Metrics {
    issued_total: AtomicU64,
    exchanges_total: AtomicU64,
    exchange_denied_total: AtomicU64,
    introspections_active: AtomicU64,
    introspections_inactive: AtomicU64,
    revocations_total: AtomicU64,
    http_requests: Mutex<BTreeMap<(String, u16), u64>>,
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_issued(&self) {
        self.issued_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_exchange(&self) {
        self.exchanges_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_exchange_denied(&self) {
        self.exchange_denied_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_introspection(&self, active: bool) {
        if active {
            self.introspections_active.fetch_add(1, Ordering::Relaxed);
        } else {
            self.introspections_inactive.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_revocations(&self, count: u64) {
        self.revocations_total.fetch_add(count, Ordering::Relaxed);
    }

    pub fn record_http_request(&self, endpoint: &str, status: u16) {
        if let Ok(mut requests) = self.http_requests.lock() {
            *requests.entry((endpoint.to_string(), status)).or_insert(0) += 1;
        }
    }

    /// Render counters in Prometheus text exposition format (0.0.4).
    pub fn render(&self, active_tokens: u64) -> String {
        let issued = self.issued_total.load(Ordering::Relaxed);
        let exchanges = self.exchanges_total.load(Ordering::Relaxed);
        let exchange_denied = self.exchange_denied_total.load(Ordering::Relaxed);
        let introspections_active = self.introspections_active.load(Ordering::Relaxed);
        let introspections_inactive = self.introspections_inactive.load(Ordering::Relaxed);
        let revocations = self.revocations_total.load(Ordering::Relaxed);
        let mut output = format!(
            "# HELP whittle_issued_total Root tokens issued.\n\
             # TYPE whittle_issued_total counter\n\
             whittle_issued_total {issued}\n\
             # HELP whittle_exchanges_total Successful token exchanges.\n\
             # TYPE whittle_exchanges_total counter\n\
             whittle_exchanges_total {exchanges}\n\
             # HELP whittle_exchange_denied_total Denied or invalid token exchanges.\n\
             # TYPE whittle_exchange_denied_total counter\n\
             whittle_exchange_denied_total {exchange_denied}\n\
             # HELP whittle_introspections_total Token introspection requests by result.\n\
             # TYPE whittle_introspections_total counter\n\
             whittle_introspections_total{{active=\"true\"}} {introspections_active}\n\
             whittle_introspections_total{{active=\"false\"}} {introspections_inactive}\n\
             # HELP whittle_revocations_total Tokens newly revoked.\n\
             # TYPE whittle_revocations_total counter\n\
             whittle_revocations_total {revocations}\n\
             # HELP whittle_tokens_active Currently valid, unrevoked tokens.\n\
             # TYPE whittle_tokens_active gauge\n\
             whittle_tokens_active {active_tokens}\n\
             # HELP whittle_http_requests_total HTTP requests by matched endpoint and status.\n\
             # TYPE whittle_http_requests_total counter\n"
        );
        if let Ok(requests) = self.http_requests.lock() {
            for ((endpoint, status), count) in requests.iter() {
                let endpoint = endpoint.replace('\\', "\\\\").replace('"', "\\\"");
                output.push_str(&format!(
                    "whittle_http_requests_total{{endpoint=\"{endpoint}\",status=\"{status}\"}} {count}\n"
                ));
            }
        }
        output
    }
}
