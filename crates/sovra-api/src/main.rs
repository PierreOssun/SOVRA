//! Binary entry point: install tracing (guard held for the process lifetime
//! so buffered logs flush on exit), then hand off to [`sovra_api::run::run`].
//! Kept minimal so everything testable lives in the library crate.

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let _guard = sovra_observability::init_tracing(Default::default());
    match sovra_api::run::run().await {
        Ok(()) => ExitCode::SUCCESS,
        // Display, not the Debug dump a returned `Err` would print: the
        // startup errors carry operator remedies that only Display renders.
        Err(e) => {
            eprintln!("Error: {}", sovra_observability::error_chain(e.as_ref()));
            ExitCode::FAILURE
        }
    }
}
