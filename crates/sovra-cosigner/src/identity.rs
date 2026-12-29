//! Process identity: the ed25519 key a cosigner signs its relay envelopes with
//! (every peer pins the matching verifying key).
//!
//! Why load-or-generate with a refuse-to-regenerate guard: the peer's config
//! pins this key, so silently minting a new one on a corrupt/truncated file
//! would break the pairing in a way that only surfaces as opaque MPC
//! failures — better to error loudly. Raw 32 bytes on disk (0600, written
//! atomically via `sovra_state::write_atomic`) because there is exactly one
//! key and no metadata to justify a container format.
//! Pattern: lazy initialization with fail-loud invariant protection.

use std::path::Path;

use ed25519_dalek::SigningKey;
use sovra_state::{IoResultExt, write_atomic};

use crate::errors::CosignerError;

const IDENTITY_FILE: &str = "identity.key";

/// Stable process identity: 32 raw bytes at `data_dir/identity.key`.
/// First run generates and persists (0600, atomic); later runs load the same key:
/// the verifying key the peer has pinned must never change behind its back.
pub fn load_or_generate(data_dir: &Path) -> Result<SigningKey, CosignerError> {
    let path = data_dir.join(IDENTITY_FILE);
    if path.exists() {
        let bytes = std::fs::read(&path).at(&path)?;
        let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
            CosignerError::Identity(format!(
                "{} is {} bytes, expected 32 — refusing to regenerate a pinned identity",
                path.display(),
                bytes.len(),
            ))
        })?;
        Ok(SigningKey::from_bytes(&arr))
    } else {
        std::fs::create_dir_all(data_dir).at(data_dir)?;
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        write_atomic(&path, key.as_bytes())?;
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_minted_once_then_stable() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("not/yet/created");
        let first = load_or_generate(&data_dir).unwrap();
        let second = load_or_generate(&data_dir).unwrap();
        assert_eq!(first.to_bytes(), second.to_bytes());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let path = data_dir.join(IDENTITY_FILE);
            let mode = std::fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    /// Every peer pins this key, so a damaged file must stop the process and
    /// be left as found: silently minting a new one breaks the whole roster.
    #[test]
    fn a_damaged_identity_is_refused_and_left_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(IDENTITY_FILE);
        for len in [0, 31, 33] {
            std::fs::write(&path, vec![7u8; len]).unwrap();
            let err = load_or_generate(dir.path()).unwrap_err();
            assert!(err.to_string().contains("refusing to regenerate"), "{err}");
            assert_eq!(std::fs::read(&path).unwrap(), vec![7u8; len]);
        }
    }
}
