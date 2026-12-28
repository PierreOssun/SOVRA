//! The backend selection seam: which `PartyRunner` implementation this
//! cosigner drives. The entire sl-dkls23 → 0xCarbon migration lands on the
//! handlers as this one alias — a future backend swap touches this file and
//! nothing else in the crate.

/// Reported on `GET /roster` so the pre-flight can spot a mixed-version fleet.
pub use sovra_mpc_dkls23_carbon::CEREMONY_VERSION;

/// The active MPC backend. Stateless (a ZST): handlers construct it with
/// `ActiveRunner::default()`.
pub type ActiveRunner = sovra_mpc_dkls23_carbon::CarbonRunner;
