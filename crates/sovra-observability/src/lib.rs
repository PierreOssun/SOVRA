//! Shared tracing setup for both binaries: one `init_tracing` call installs
//! an env-filtered subscriber writing to stdout through a non-blocking
//! appender — JSON when `SOVRA_LOG_JSON` is set (log aggregators), pretty
//! otherwise (local dev), level from `RUST_LOG`.
//!
//! Why a crate instead of five lines in each `main`: the two processes must
//! log identically for the shared correlation id to be greppable across
//! them. The returned [`TracingGuard`] must be held for the process lifetime
//! — dropping it flushes and stops the background writer, so an early drop
//! silently swallows logs. Pattern: shared bootstrap module; RAII guard for
//! flush-on-exit.

use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

pub struct TracingGuard {
    _inner: WorkerGuard,
}

pub struct TracingConfig {
    // true = JSON (production), false = pretty (dev)
    pub json: bool,
    pub level: String,
}

impl Default for TracingConfig {
    fn default() -> Self {
        Self {
            json: std::env::var("SOVRA_LOG_JSON").is_ok(),
            level: std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()),
        }
    }
}

/// Render an error with its causes for the operator. Display alone hides them
/// for some libraries (reqwest says "builder error" and keeps the reason in
/// `source()`), while our own errors often already embed the source — so a
/// cause is appended only when the text doesn't contain it yet.
pub fn error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut msg = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        let text = cause.to_string();
        if !msg.contains(&text) {
            msg.push_str(": ");
            msg.push_str(&text);
        }
        source = cause.source();
    }
    msg
}

pub fn init_tracing(config: TracingConfig) -> TracingGuard {
    // Wrap a stdout in a non-blocking writer.
    let (non_blocking, guard) = tracing_appender::non_blocking(std::io::stdout());

    let filter = EnvFilter::try_new(&config.level).unwrap_or_else(|_| EnvFilter::new("info"));

    if config.json {
        // suitable for log aggregators
        tracing_subscriber::registry()
            .with(filter)
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_writer(non_blocking),
            )
            .init();
    } else {
        // colored output for local dev
        tracing_subscriber::registry()
            .with(filter)
            .with(
                tracing_subscriber::fmt::layer()
                    .pretty()
                    .with_writer(non_blocking),
            )
            .init();
    }

    TracingGuard { _inner: guard }
}
