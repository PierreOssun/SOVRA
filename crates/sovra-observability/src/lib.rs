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

#[cfg(test)]
mod tests {
    use std::{error::Error, fmt};

    use super::error_chain;

    #[derive(Debug)]
    struct Layer(&'static str, Option<Box<Layer>>);

    impl fmt::Display for Layer {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
    }

    impl Error for Layer {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            self.1.as_deref().map(|e| e as _)
        }
    }

    #[test]
    fn error_chain_adds_hidden_causes_without_repeating_shown_ones() {
        let root = || Some(Box::new(Layer("no such file", None)));
        let hidden = Layer("builder error", Some(Box::new(Layer("bad cert", root()))));
        assert_eq!(
            error_chain(&hidden),
            "builder error: bad cert: no such file"
        );
        let embedded = Layer("policy.toml: no such file", root());
        assert_eq!(error_chain(&embedded), "policy.toml: no such file");
        assert_eq!(error_chain(&Layer("alone", None)), "alone");
    }
}
