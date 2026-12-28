//! One MPC party's on-disk persistence: a single key shard (`shard.bin`)
//! plus public metadata (`metadata.json`) per signer id, under
//! `<root>/<signer_id>/`.
//!
//! Why this shape: metadata is plaintext JSON because the public key is
//! public; shard bytes route through the [`ShardSealer`] seam ([`Passthrough`]
//! or [`XChaChaSealer`]) so at-rest protection can change without touching
//! callers. All writes are atomic (temp file + rename) with 0600/0700 modes,
//! and metadata is written before the shard — which is why `load_active`
//! treats metadata-without-shard as a distinct `PartialState` error instead
//! of "not found": it's crash evidence, and the operator must decide.
//! Signer ids are path-checked to prevent traversal. Knows nothing about MPC
//! or HTTP. Pattern: repository over the filesystem, with a strategy seam
//! for sealing.

#[cfg(test)]
mod tests;
mod types;

use std::{
    io::Write,
    path::{Path, PathBuf},
};

use sovra_types::{KeyShare, PubkeySec1, SignerId, SignerMetadata};
pub use types::*;

const METADATA_FILE: &str = "metadata.json";
const SHARD_FILE: &str = "shard.bin";

/// One party's on-disk store: exactly one shard per signer, plus metadata.
/// Each cosigner opens its own under `data_dir`; the in-process test backend
/// opens one root per party.
pub struct SignerStore {
    root: PathBuf,
    sealer: Box<dyn ShardSealer>,
}

impl SignerStore {
    /// Open (creating the root if needed) with the default `Passthrough` sealer.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, StateError> {
        Self::open_with_sealer(root, Box::new(Passthrough))
    }

    /// Open with a custom at-rest sealer
    pub fn open_with_sealer(
        root: impl Into<PathBuf>,
        sealer: Box<dyn ShardSealer>,
    ) -> Result<Self, StateError> {
        let root = root.into();
        std::fs::create_dir_all(&root).at(&root)?;
        Ok(Self { root, sealer })
    }

    fn signer_dir(&self, id: &SignerId) -> Result<PathBuf, StateError> {
        let s = id.as_str();
        let safe = !s.is_empty()
            && s != "."
            && s != ".."
            && !s.contains('/')
            && !s.contains('\\')
            && !s.contains('\0');
        if !safe {
            return Err(StateError::InvalidSignerId(id.clone()));
        }
        Ok(self.root.join(s))
    }

    /// Persist this party's single shard plus the signer metadata. Idempotent:
    /// re-saving the same signer overwrites both files.
    pub fn save_shard(&self, meta: &SignerMetadata, shard: &KeyShare) -> Result<(), StateError> {
        let dir = self.signer_dir(&meta.signer_id)?;
        std::fs::create_dir_all(&dir).at(&dir)?;
        set_mode(&dir, 0o700)?;

        // Metadata: plaintext JSON (the public key is public).
        let meta_bytes = serde_json::to_vec_pretty(meta)?;
        write_atomic(&dir.join(METADATA_FILE), &meta_bytes)?;

        // Shard: routed through the sealer (Passthrough = plaintext).
        let sealed = self.sealer.seal(shard.as_bytes())?;
        write_atomic(&dir.join(SHARD_FILE), &sealed)?;

        Ok(())
    }

    /// Load this party's shard for a signer.
    pub fn load_shard(&self, id: &SignerId) -> Result<KeyShare, StateError> {
        let path = self.signer_dir(id)?.join(SHARD_FILE);
        let sealed = read_or_not_found(&path, id)?;
        let plaintext = self.sealer.open(&sealed)?;
        Ok(KeyShare::from(plaintext))
    }

    /// Load a signer's metadata.
    pub fn load_metadata(&self, id: &SignerId) -> Result<SignerMetadata, StateError> {
        let path = self.signer_dir(id)?.join(METADATA_FILE);
        let bytes = read_or_not_found(&path, id)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Find the signer whose stored metadata matches `public_key`.
    /// Scans the per-signer metadata files; first match wins.
    pub fn find_by_public_key(&self, public_key: &PubkeySec1) -> Result<SignerId, StateError> {
        let entries = std::fs::read_dir(&self.root).at(&self.root)?;

        for entry in entries {
            let entry = entry.at(&self.root)?;
            let meta_path = entry.path().join(METADATA_FILE);

            let bytes = match std::fs::read(&meta_path) {
                Ok(b) => b,
                // Not a signer dir (no metadata.json) — skip, don't fail the scan.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(source) => {
                    return Err(StateError::Io {
                        path: meta_path,
                        source,
                    });
                }
            };

            let meta: SignerMetadata = serde_json::from_slice(&bytes)?;
            if &meta.public_key == public_key {
                return Ok(meta.signer_id);
            }
        }

        Err(StateError::PubkeyNotFound(*public_key))
    }

    /// Public key of a FULLY persisted generation: metadata and shard must both
    /// exist. save_shard writes metadata before the shard, so a crash between
    /// the two leaves metadata-only — that half-state is an error, not a
    /// generation.
    pub fn load_active(&self, id: &SignerId) -> Result<Option<PubkeySec1>, StateError> {
        let meta = match self.load_metadata(id) {
            Ok(meta) => meta,
            Err(StateError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        match self.load_shard(id) {
            Ok(_) => Ok(Some(meta.public_key)),
            Err(StateError::NotFound(_)) => Err(StateError::PartialState(meta.public_key)),
            Err(e) => Err(e),
        }
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), StateError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).at(path)
}
#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<(), StateError> {
    Ok(())
}

fn read_or_not_found(path: &Path, id: &SignerId) -> Result<Vec<u8>, StateError> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(StateError::NotFound(id.clone())),
        Err(source) => Err(StateError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), StateError> {
    write_atomic_mode(path, bytes, 0o600)
}

/// [`write_atomic`] for PUBLIC material (certificates, CSRs): world-readable,
/// so a container running as a different uid than the provisioner can still
/// load it. Never use for keys or shards.
pub fn write_atomic_public(path: &Path, bytes: &[u8]) -> Result<(), StateError> {
    write_atomic_mode(path, bytes, 0o644)
}

fn write_atomic_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<(), StateError> {
    let dir = path.parent().expect("file path must have a parent");
    let tmp = dir.join(format!(
        ".tmp-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("f")
    ));
    // Restrictive from creation and again before any byte is written (a stale
    // temp file keeps its old mode), so a secret is never world-readable.
    let mut file = create_with_mode(&tmp, mode).at(&tmp)?;
    set_mode(&tmp, mode)?;
    file.write_all(bytes).at(&tmp)?;
    // Without this a power loss can persist the rename but not the bytes,
    // replacing a good shard with an empty file.
    file.sync_all().at(&tmp)?;
    std::fs::rename(&tmp, path).at(path)
}

fn create_with_mode(path: &Path, mode: u32) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    #[cfg(not(unix))]
    let _ = mode;
    options.open(path)
}
